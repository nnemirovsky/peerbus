package adapter

import (
	"context"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Claude channel adapter (--adapter=cc): a stdio MCP server that is a
// claude/channel. With push on (Config.Push) it follows the session's event
// stream and pushes every surfaced message into the Claude Code session as a
// notification. With push off it is the generic adapter under the session
// rules of this one: it attaches nothing, acks nothing by itself, sends no
// notification and serves bus_drain. Claude Code drops a push without a word
// when the session did not load the server as a channel, so the caller turns
// push on only when it knows the session did (see DecidePush).

// ModeCC is the --adapter token of the Claude channel adapter.
const ModeCC = "cc"

// maxNameRotations is how many times a minted session name is replaced when
// the broker says it exists already.
const maxNameRotations = 6

// followStopTimeout bounds the wait for the follower to end once the MCP
// loop has, and the removal of a minted session after that.
const followStopTimeout = 5 * time.Second

// mintName makes a fresh session name. It is a variable so a test can force a
// collision.
var mintName = channel.UniqueName

func init() { Register(ModeCC, newCC) }

// ccMode is the running Claude channel adapter.
type ccMode struct {
	cfg  Config
	link *link
	// bus is the bus with bus_drain of a mode with push off; nil with push on.
	bus *genericBus
	// mint is the session name the mode is making up for itself. It belongs
	// to connect, and to Run once connect has ended.
	mint minting
}

// minting is a minted session name on its way to being a session. It is kept
// across the tries to reach the broker: a create whose answer was lost may
// have been carried out, and a try under another name would leave that
// session behind with nobody to remove it.
type minting struct {
	// name is the name being created. It is empty before the first try and
	// after a rotation.
	name string
	// lost is when the first create of name began whose answer did not
	// arrive (the broker was not reached, a server error, an answer that
	// could not be read). It is zero while every create of name was answered.
	lost time.Time
}

func newCC(cfg Config) (Mode, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	m := &ccMode{cfg: cfg, link: newLink()}
	if !cfg.Push {
		m.bus = newGenericBus(cfg, m.link)
	}
	return m, nil
}

// Name returns "cc".
func (m *ccMode) Name() string { return ModeCC }

// minted reports whether the session name is the adapter's own invention and
// not one the user configured.
func (m *ccMode) minted() bool { return m.cfg.Session == "" }

// ensureSession makes sure the session exists and returns its name. A
// configured name is ensured as it is and never rotated. Without one the mode
// mints a friendly name and creates it with create_only, minting another one
// when the broker reports a collision.
//
// A minted name is minted once and tried again as it is while the broker
// cannot be reached (connect calls this again after every such failure). The
// try that failed may have created the session, so the next one can find the
// name taken by this very run: see createdHere.
func (m *ccMode) ensureSession(ctx context.Context) (string, error) {
	if !m.minted() {
		if _, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: m.cfg.Session}); err != nil {
			return "", err
		}
		return m.cfg.Session, nil
	}
	for range maxNameRotations + 1 {
		if m.mint.name == "" {
			m.mint = minting{name: mintName()}
		}
		name := m.mint.name
		began := time.Now()
		_, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: name, CreateOnly: true})
		switch {
		case err == nil:
			return name, nil
		case wire.IsCode(err, wire.CodeSessionExists):
			ours, err := m.createdHere(ctx)
			if err != nil {
				return "", err
			}
			if ours {
				return name, nil
			}
			m.mint = minting{} // somebody else's session: another name
		default:
			if !refused(err) && m.mint.lost.IsZero() {
				m.mint.lost = began
			}
			return "", err
		}
	}
	return "", fmt.Errorf("no free session name after %d tries", maxNameRotations+1)
}

// createdHere reports whether the session that exists under the name being
// minted was created by this run, with a create whose answer was lost.
//
// It was not when every create of the name was answered. Otherwise the
// broker is asked about the session, with an ensure that is not create_only:
// it touches the session and returns when it was created and when it was
// last seen, both by the broker's clock, so their difference is the age of
// the session at this moment whatever the two clocks say. A session that is
// no older than the first unanswered create of this run, and that no stream
// follows, is the one that create made. An older one, or one that is in use,
// is somebody else's and the name is rotated as for any collision.
//
// What this cannot tell apart is another process of the same login that
// minted the very same name inside that same span of time: one name in about
// 1.86 billion (channel.UniqueName), within the seconds of one retry.
func (m *ccMode) createdHere(ctx context.Context) (bool, error) {
	if m.mint.lost.IsZero() {
		return false, nil
	}
	reply, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: m.mint.name})
	if err != nil {
		return false, err
	}
	if reply.Created {
		return true, nil // it was removed in between, and is this run's now
	}
	age := reply.Session.LastSeenAt.Sub(reply.Session.CreatedAt)
	return !reply.Session.Attached && age >= 0 && age <= time.Since(m.mint.lost), nil
}

// connect reaches the broker and ensures the session; from then on the tools
// work and the stream may be followed.
func (m *ccMode) connect(ctx context.Context) error {
	session, self, err := m.cfg.connect(ctx, m.link, m.ensureSession)
	if err != nil {
		return err
	}
	if m.bus != nil {
		// a direct record addressed to anybody else is invalid
		m.bus.rcv.Self = self
	}
	m.link.up(session, self)
	return nil
}

// Run serves MCP over stdio in the foreground, connects to the broker next to
// it and, with push on, follows the stream from the moment both the connection
// is there and the host has sent notifications/initialized. With push off it
// follows nothing and serves bus_drain, and acks nothing on the way out (see
// generic.go). It returns when the host closes the pipe or ctx ends, and then
// detaches the stream. A session whose
// name the adapter minted is removed on the way out: nobody can come back to
// a name that was never shown outside this run, and left behind it would sit
// in every peer list until its TTL ran out, taking direct messages nobody
// reads.
func (m *ccMode) Run(ctx context.Context) error {
	in, out := m.cfg.stdio()
	if m.bus != nil {
		srv := mcp.NewServer(m.bus, in, out,
			mcp.WithServerName(channel.ServerName), mcp.WithInstructions(framing.InstructionsNoPush))
		err := serveConnected(ctx, m.connect, srv.Serve)
		m.removeMinted()
		return err
	}
	srv := channel.NewServer(newAPIBus(m.cfg, m.link), in, out, mcp.WithInstructions(framing.Instructions))

	followCtx, stopFollow := context.WithCancel(ctx)
	defer stopFollow()
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		// Claude Code drops a notification that arrives before it has
		// sent initialized, and a dropped push must not be acked, so the
		// stream is not attached before that.
		for _, wait := range []<-chan struct{}{m.link.ready, srv.Initialized()} {
			select {
			case <-wait:
			case <-followCtx.Done():
				return
			}
		}
		m.follow(followCtx, srv)
	}()

	err := serveConnected(ctx, m.connect, srv.Serve)
	stopFollow()
	select {
	case <-followed:
	case <-time.After(followStopTimeout):
		m.cfg.logger().Warn("the follower did not stop in time")
	}
	m.removeMinted()
	return err
}

// follow keeps the stream of the session attached and pushes what arrives,
// until ctx ends or delivery ends for good, which it tells the Claude session
// with a notice: without one the session would go quiet and nobody would know
// why.
func (m *ccMode) follow(ctx context.Context, srv *channel.Server) {
	log := m.cfg.logger()
	session, self := m.link.session, m.link.self
	f := &client.Follower{
		Client:    m.cfg.Client,
		Session:   session,
		HeldPause: m.cfg.HeldPause,
		Receiver: &client.Receiver{
			Self:      self,
			Verifiers: m.cfg.Verifiers,
			Accept:    m.cfg.Accept,
			Dedupe:    client.NewDedupe(),
			Logger:    log,
		},
		// a push is consumed only when the write succeeded
		Handler: func(_ context.Context, s trust.Surfaced) error { return srv.Deliver(s) },
		OnConnect: func() {
			if err := srv.AnnounceSelf(self); err != nil {
				log.Warn("could not announce the connection", "err", err)
			}
		},
		OnReplaced: func() {
			if err := srv.AnnounceReplaced(self); err != nil {
				log.Warn("could not announce the takeover", "err", err)
			}
		},
	}
	for {
		err := f.Run(ctx)
		if err == nil || ctx.Err() != nil {
			return // replaced (announced by OnReplaced), or the adapter ends
		}
		if wire.IsCode(err, wire.CodeUnknownSession) {
			// The session was removed on the broker (session rm, or it ran
			// out). The adapter is configured to be that session, so it
			// makes it again and follows on; what it was subscribed to is
			// gone, and the Claude session is told.
			if err = m.recreate(ctx, session); err == nil {
				f.Receiver.ForgetAll()
				if err := srv.AnnounceRecreated(self); err != nil {
					log.Warn("could not announce the new session", "err", err)
				}
				continue
			}
			if ctx.Err() != nil {
				return
			}
			// it cannot be made again: that is why delivery ends
		}
		log.Error("the stream ended, no more messages are pushed", "err", err)
		announce := srv.AnnounceStopped
		if wire.IsCode(err, wire.CodeWebhookActive) {
			announce = func(self, _ string) error { return srv.AnnounceWebhookActive(self) }
		}
		if err := announce(self, err.Error()); err != nil {
			log.Warn("could not announce the end of delivery", "err", err)
		}
		return
	}
}

// recreate makes the session again after the broker said it is gone, trying
// again while the broker cannot be reached.
func (m *ccMode) recreate(ctx context.Context, session string) error {
	return m.cfg.retry(ctx, m.link, func(ctx context.Context) error {
		_, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: session})
		return err
	})
}

// removeMinted deletes the session when its name was minted by this run and
// the adapter got as far as creating it. It runs after connect has ended and
// after the context of Run may have, so it has a context of its own.
//
// An adapter that ends before it was connected may have created the session
// all the same, with a create whose answer was lost. That one is looked for
// and removed as well.
func (m *ccMode) removeMinted() {
	if !m.minted() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), followStopTimeout)
	defer cancel()
	var name string
	select {
	case <-m.link.ready:
		name = m.link.session
	default:
		if name = m.unanswered(ctx); name == "" {
			return
		}
	}
	err := m.cfg.Client.SessionDelete(ctx, wire.SessionRequest{Session: name})
	if err != nil && !wire.IsCode(err, wire.CodeUnknownSession) {
		m.cfg.logger().Warn("could not remove the session this run had minted; it stays until its TTL runs out",
			"session", name, "err", err)
	}
}

// unanswered returns the minted name when a create of it, whose answer was
// lost, did make the session, and "" otherwise. The session is looked for
// before createdHere asks about it, because that question would create one
// that is not there.
func (m *ccMode) unanswered(ctx context.Context) string {
	if m.mint.lost.IsZero() {
		return ""
	}
	name := m.mint.name
	_, err := m.cfg.Client.Subscriptions(ctx, wire.SessionRequest{Session: name})
	if wire.IsCode(err, wire.CodeUnknownSession) {
		return "" // the create never reached the broker
	}
	var ours bool
	if err == nil {
		ours, err = m.createdHere(ctx)
	}
	if err != nil {
		m.cfg.logger().Warn("could not tell whether this run created the session it had minted; if it did, the session stays until its TTL runs out",
			"session", name, "err", err)
	}
	if !ours {
		return ""
	}
	return name
}
