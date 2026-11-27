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
// loop has.
const followStopTimeout = 5 * time.Second

// mintName makes a fresh session name. It is a variable so a test can force a
// collision.
var mintName = channel.UniqueName

func init() { Register(ModeCC, newCC) }

// ccMode is the running Claude channel adapter.
type ccMode struct {
	cfg   Config
	login string
}

func newCC(cfg Config) (Mode, error) {
	login, err := cfg.validateLogin()
	if err != nil {
		return nil, err
	}
	if cfg.Session != "" {
		if err := wire.ValidateSessionName(cfg.Session); err != nil {
			return nil, fmt.Errorf("adapter: %w", err)
		}
	}
	return &ccMode{cfg: cfg, login: login}, nil
}

// Name returns "cc".
func (m *ccMode) Name() string { return ModeCC }

// ensureSession makes sure the session exists and returns its name. A
// configured name is ensured as it is and never rotated. Without one the mode
// mints a friendly name and creates it with create_only, minting another one
// when the broker reports a collision.
func (m *ccMode) ensureSession(ctx context.Context) (string, error) {
	if m.cfg.Session != "" {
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
		var we *wire.Error
		if !errors.As(err, &we) || we.Code != wire.CodeSessionExists {
			return "", err
		}
	}
	return "", fmt.Errorf("no free session name after %d tries", maxNameRotations+1)
}

// Run ensures the session, serves MCP over stdio in the foreground and
// follows the stream from the moment the host has sent
// notifications/initialized. It returns when the host closes the pipe or ctx
// ends, and then detaches the stream.
func (m *ccMode) Run(ctx context.Context) error {
	session, err := m.ensureSession(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("ensure the session: %w", err)
	}
	cfg := m.cfg
	cfg.Session = session
	self := wire.PeerName(m.login, session)
	log := cfg.logger()

	in, out := cfg.stdio()
	srv := channel.NewServer(newAPIBus(cfg, self), in, out, mcp.WithInstructions(framing.Instructions))

	followCtx, stopFollow := context.WithCancel(ctx)
	defer stopFollow()
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		// Claude Code drops a notification that arrives before it has
		// sent initialized, and a dropped push must not be acked, so the
		// stream is not attached before that.
		select {
		case <-srv.Initialized():
		case <-followCtx.Done():
			return
		}
		f := &client.Follower{
			Client:  cfg.Client,
			Session: session,
			Receiver: &client.Receiver{
				Self:      self,
				Verifiers: cfg.Verifiers,
				Dedupe:    client.NewDedupe(cfg.DedupeSize),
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
		if err := f.Run(followCtx); err != nil && followCtx.Err() == nil {
			log.Error("the stream ended, no more messages are pushed; the tools still work", "error", err)
		}
	}()

	serveErr := serve(ctx, srv)
	stopFollow()
	select {
	case <-followed:
	case <-time.After(followStopTimeout):
		log.Warn("the follower did not stop in time")
	}
	return serveErr
}
