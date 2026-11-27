package adapter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Reaching the broker when a mode starts.
//
// An MCP host starts its servers once and does not start a failed one again,
// so an adapter that gave up because the broker was restarting at that moment
// would leave its session without the bus until somebody restarted it by
// hand. A mode therefore serves MCP at once and connects next to it: it asks
// the broker who the caller is, ensures the session, and tries again for as
// long as the broker cannot be reached. A tool call that arrives in between
// waits for the connection. Only an answer that will not change (a refused
// token, a bad name) ends the adapter.

const (
	// defaultRetryMin and defaultRetryMax bound the jittered, doubling
	// pause between two tries to reach the broker.
	defaultRetryMin = 200 * time.Millisecond
	defaultRetryMax = 30 * time.Second
	// defaultConnectWait is how long a tool call waits for the connection.
	defaultConnectWait = 15 * time.Second
)

// link is the adapter's standing with the broker: nothing until connect has
// succeeded, then the session it works as and its peer name.
type link struct {
	ready chan struct{} // closed once session and self are set

	mu   sync.Mutex
	last error // why the latest try to connect failed

	// session and self are written once, before ready is closed.
	session string
	self    string
}

func newLink() *link { return &link{ready: make(chan struct{})} }

// failing records why the latest try to reach the broker failed.
func (l *link) failing(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = err
}

// up records the session and the peer name and lets the waiting calls go.
func (l *link) up(session, self string) {
	l.session, l.self = session, self
	close(l.ready)
}

// await returns once the adapter is connected. It gives up after wait, with
// the reason the connection is failing, and when ctx ends.
func (l *link) await(ctx context.Context, wait time.Duration) error {
	select {
	case <-l.ready:
		return nil
	default:
	}
	if wait <= 0 {
		wait = defaultConnectWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-l.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
	}
	l.mu.Lock()
	last := l.last
	l.mu.Unlock()
	if last == nil {
		return errors.New("peerbus is still connecting to the broker; call again in a moment")
	}
	return fmt.Errorf("peerbus has not reached the broker yet and keeps trying, call again in a moment (%w)", last)
}

// retry runs op until it succeeds, fails for good or ctx ends. A failure is
// tried again only when the broker could not be reached or answered with a
// server error (client.Retryable); the pause doubles from retryMin to
// retryMax, with jitter.
func (c Config) retry(ctx context.Context, l *link, op func(ctx context.Context) error) error {
	backoff := client.NewBackoff(c.retryMin, c.retryMax, defaultRetryMin, defaultRetryMax)
	for {
		err := op(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !client.Retryable(err) {
			return err
		}
		l.failing(err)
		pause := backoff.Next()
		c.logger().Warn("cannot reach the broker, trying again", "err", err, "in", pause)
		if err := client.Sleep(ctx, pause); err != nil {
			return err
		}
	}
}

// connect asks the broker who the caller is and ensures the session through
// ensure, which returns the session's name. Both are tried again while the
// broker cannot be reached. It returns the session name and the peer name.
//
// The login is the broker's answer, never the stored one: a stored login that
// no longer matches the token (a static token that was given to another
// login, an edited file) would make every direct message look as if it were
// addressed to somebody else, and every send a sender mismatch.
func (c Config) connect(ctx context.Context, l *link, ensure func(ctx context.Context) (string, error)) (session, self string, err error) {
	var login string
	var differs bool
	err = c.retry(ctx, l, func(ctx context.Context) error {
		var err error
		if login, differs, err = c.Client.BrokerLogin(ctx, c.Login); err != nil {
			return fmt.Errorf("cannot tell who you are: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if err := wire.ValidateLogin(login); err != nil {
		return "", "", fmt.Errorf("the broker named an unusable login: %w", err)
	}
	if differs {
		c.logger().Warn("the stored login is not the one the broker knows this token as; working as the broker's",
			"stored", wire.NormalizeLogin(c.Login), "broker", login)
	}
	err = c.retry(ctx, l, func(ctx context.Context) error {
		name, err := ensure(ctx)
		if err != nil {
			return fmt.Errorf("ensure the session: %w", err)
		}
		session = name
		return nil
	})
	if err != nil {
		return "", "", err
	}
	return session, wire.PeerName(login, session), nil
}

// serveConnected runs connect next to serve, which is the MCP loop of the
// mode, and returns when serve has returned and connect has ended. A connect
// that fails for good ends serve and is what serveConnected returns.
//
// A connect that is still under way when serve returns loses its context and
// is waited for: every call it makes ends with the context, and what it left
// on the broker (a session whose create was on its way) is the caller's to
// settle, which it can only do once nothing changes that any more.
func serveConnected(ctx context.Context, connect func(ctx context.Context) error, serve func(ctx context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if err := connect(ctx); err != nil && ctx.Err() == nil {
			failed <- err
			cancel()
		}
	}()
	err := serve(ctx)
	cancel()
	<-ended
	select {
	case cerr := <-failed:
		return cerr
	default:
		return err
	}
}
