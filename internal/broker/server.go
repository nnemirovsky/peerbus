package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	// readHeaderTimeout is how long a client may take to send the header of
	// a request.
	readHeaderTimeout = 10 * time.Second
	// idleTimeout is how long a connection may stay open between two
	// requests. It is longer than the 90 seconds after which the HTTP client
	// of Go drops an idle connection, so the client closes first and no
	// request runs into a connection the broker is closing.
	idleTimeout = 2 * time.Minute
	// shutdownGrace is how long a shutdown waits for the requests that are
	// being served before it closes their connections.
	shutdownGrace = 10 * time.Second
)

// ListenAndServe binds addr (host:port) and serves the HTTP API there until
// ctx is done: see Serve.
func (s *Service) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("broker: listen on %s: %w", addr, err)
	}
	return s.Serve(ctx, ln)
}

// httpServer returns the HTTP server of the API. Every request runs under
// base.
//
// The server limits the time a client may take over a request header and
// the time a connection may sit idle between two requests. It has no read
// and no write timeout for a whole request, because an event stream is one
// reply that never ends: the handlers set a deadline per request body, per
// reply and per write to a stream instead (readBody, writeJSON,
// eventWriter).
func (s *Service) httpServer(base context.Context) *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(net.Listener) context.Context { return context.WithValue(base, serverBaseKey{}, base) },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// serverBaseKey is the context key under which a request carries the base
// context of its server, which the shutdown cancels.
type serverBaseKey struct{}

// detach returns a context for work that a caller going away must not cut
// short (once a provider granted a login its handle or code is spent, so a
// poll or an exchange stopped half way would lose a login the user approved).
// It keeps the values of ctx, ends after bound, and still ends with the
// shutdown of the server that serves the request, so it never holds a
// shutdown up.
func detach(ctx context.Context, bound time.Duration) (context.Context, context.CancelFunc) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bound)
	base, ok := ctx.Value(serverBaseKey{}).(context.Context)
	if !ok {
		return dctx, cancel
	}
	stop := context.AfterFunc(base, cancel)
	return dctx, func() {
		stop()
		cancel()
	}
}

// Serve serves the HTTP API on ln until ctx is done, then shuts down and
// returns nil. It closes ln. An error is a failure to serve.
//
// The shutdown first ends every event stream (Shutdown), so that their
// handlers return, then stops accepting connections, cancels the context of
// the requests that are still being served and waits for them. A request
// that outlasts the grace period loses its connection. The Service cannot
// serve again afterwards: a broker that is started again builds a new one.
func (s *Service) Serve(ctx context.Context, ln net.Listener) error {
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := s.httpServer(base)
	// Shutdown calls this once the listener is closed.
	srv.RegisterOnShutdown(cancel)

	s.log.Info("broker listening", "addr", ln.Addr().String())
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return fmt.Errorf("broker: serve: %w", err)
	case <-ctx.Done():
	}

	// http.Server.Shutdown waits for every handler, and the handler of an
	// event stream returns only when the stream ends.
	s.Shutdown()
	grace, stop := context.WithTimeout(context.Background(), shutdownGrace)
	defer stop()
	if err := srv.Shutdown(grace); err != nil {
		s.log.Warn("requests outlasted the shutdown, closing their connections", "err", err)
		_ = srv.Close()
	}
	if err := <-failed; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("broker: serve: %w", err)
	}
	s.log.Info("broker stopped")
	return nil
}
