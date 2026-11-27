package adapter

import (
	"context"
	"errors"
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
// claude/channel. It follows the session's event stream and pushes every
// surfaced message into the Claude Code session as a notification.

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
}

func newCC(cfg Config) (Mode, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &ccMode{cfg: cfg, link: newLink()}, nil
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
func (m *ccMode) ensureSession(ctx context.Context) (string, error) {
	if !m.minted() {
		if _, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: m.cfg.Session}); err != nil {
			return "", err
		}
		return m.cfg.Session, nil
	}
	for range maxNameRotations + 1 {
		name := mintName()
		_, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: name, CreateOnly: true})
		if err == nil {
			return name, nil
		}
		if !isCode(err, wire.CodeSessionExists) {
			return "", err
		}
	}
	return "", fmt.Errorf("no free session name after %d tries", maxNameRotations+1)
}

// connect reaches the broker and ensures the session; from then on the tools
// work and the stream may be followed.
func (m *ccMode) connect(ctx context.Context) error {
	session, self, err := m.cfg.connect(ctx, m.link, m.ensureSession)
	if err != nil {
		return err
	}
	m.link.up(session, self)
	return nil
}

// Run serves MCP over stdio in the foreground, connects to the broker next to
// it and follows the stream from the moment both the connection is there and
// the host has sent notifications/initialized. It returns when the host
// closes the pipe or ctx ends, and then detaches the stream. A session whose
// name the adapter minted is removed on the way out: nobody can come back to
// a name that was never shown outside this run, and left behind it would sit
// in every peer list until its TTL ran out, taking direct messages nobody
// reads.
func (m *ccMode) Run(ctx context.Context) error {
	in, out := m.cfg.stdio()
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
		Client:  m.cfg.Client,
		Session: session,
		Receiver: &client.Receiver{
			Self:      self,
			Verifiers: m.cfg.Verifiers,
			Dedupe:    client.NewDedupe(),
			Log:       log,
		},
		// a push is consumed only when the write succeeded
		Handler: func(_ context.Context, s trust.Surfaced) error { return srv.Deliver(s) },
		OnConnect: func() {
			if err := srv.AnnounceSelf(self); err != nil {
				log.Warn("could not announce the connection", "error", err)
			}
		},
		OnReplaced: func() {
			if err := srv.AnnounceReplaced(self); err != nil {
				log.Warn("could not announce the takeover", "error", err)
			}
		},
	}
	for {
		err := f.Run(ctx)
		if err == nil || ctx.Err() != nil {
			return // replaced (announced by OnReplaced), or the adapter ends
		}
		if isCode(err, wire.CodeUnknownSession) && m.recreate(ctx, session) {
			// The session was removed on the broker (session rm, or it ran
			// out). The adapter is configured to be that session, so it
			// makes it again and follows on; what it was subscribed to is
			// gone, and the Claude session is told.
			f.Receiver.ForgetAll()
			if err := srv.AnnounceRecreated(self); err != nil {
				log.Warn("could not announce the new session", "error", err)
			}
			continue
		}
		log.Error("the stream ended, no more messages are pushed", "error", err)
		if err := srv.AnnounceStopped(self, err.Error()); err != nil {
			log.Warn("could not announce the end of delivery", "error", err)
		}
		return
	}
}

// recreate makes the session again after the broker said it is gone, trying
// again while the broker cannot be reached. It reports whether the session
// is there.
func (m *ccMode) recreate(ctx context.Context, session string) bool {
	err := m.cfg.retry(ctx, m.link, func(ctx context.Context) error {
		_, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: session})
		return err
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		m.cfg.logger().Warn("could not create the session again", "session", session, "error", err)
	}
	return err == nil
}

// removeMinted deletes the session when its name was minted by this run and
// the adapter got as far as creating it. It runs after the context of Run may
// have ended, so it has one of its own.
func (m *ccMode) removeMinted() {
	if !m.minted() {
		return
	}
	select {
	case <-m.link.ready:
	default:
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), followStopTimeout)
	defer cancel()
	err := m.cfg.Client.SessionDelete(ctx, wire.SessionDeleteRequest{Session: m.link.session})
	if err != nil && !isCode(err, wire.CodeUnknownSession) {
		m.cfg.logger().Warn("could not remove the session this run had minted; it stays until its TTL runs out",
			"session", m.link.self, "error", err)
	}
}
