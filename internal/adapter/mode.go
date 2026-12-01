// Package adapter holds the --adapter mode registry. The modes themselves are
// layered on top of it, on the shared client library (internal/client).
package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// --adapter mode dispatch: an additive registry, not a switch.
//
// The broker never knows the adapter mode. Each mode is one behaviour of the
// binary, selected by --adapter=<mode>. A mode registers itself with Register
// from an init() in its own file, so adding one never edits a central switch.
// This file owns only the registry mechanism, never a per-mode entry.

// ErrNoSession is the error of a constructor whose mode cannot work without a
// configured session (Config.Session). The binary tells the user how to name
// one, for whichever mode returns it.
var ErrNoSession = errors.New("needs a session")

// Mode is a running adapter instance. The binary starts it with Run and exits
// when Run returns.
type Mode interface {
	// Run drives the adapter until ctx is cancelled or a fatal error.
	Run(ctx context.Context) error
	// Name is the mode's --adapter token (for diagnostics).
	Name() string
}

// Config is what the binary hands to a mode's constructor.
type Config struct {
	// Client is the broker client, carrying the caller's token.
	Client *client.Client
	// Session is the caller's own session name (without the login). The cc
	// mode mints one when it is empty.
	Session string
	// Login is the login the credentials file names for the token, or
	// empty. A mode asks the broker who the caller is when it starts and
	// works under that login; this one is only compared with it, and a
	// difference is logged.
	Login string
	// Signer signs outgoing messages. Nil sends them unsigned.
	Signer trust.Signer
	// Verifiers check the signatures of incoming messages.
	Verifiers []trust.Verifier
	// Accept is what the receivers of the adapter let through: AcceptAny (the
	// zero value) surfaces attested messages, AcceptSigned drops them and
	// holds back what it cannot check.
	Accept client.Accept
	// Stdin and Stdout carry the MCP traffic. Nil means os.Stdin and
	// os.Stdout.
	Stdin  io.Reader
	Stdout io.Writer
	// Push is the push mode of the cc adapter, decided once by the caller
	// (see DecidePush). On, the adapter attaches the stream of the session,
	// pushes what arrives and acks it. Off, it attaches nothing, acks nothing
	// and serves bus_drain like the generic adapter. The generic adapter
	// ignores it.
	Push bool
	// Logger receives the adapter's diagnostics. It must not write to
	// stdout, which is the MCP channel. Nil means none are written.
	Logger *slog.Logger
	// HeldPause is the shortest pause before the cc adapter reads a log it
	// holds back again (client.Follower.HeldPause). Zero means
	// client.DefaultHeldPause; tests in other packages shorten it.
	HeldPause time.Duration

	// What follows are knobs for tests; zero means the default.

	// retryMin and retryMax bound the pause between two tries to reach the
	// broker while the adapter starts.
	retryMin, retryMax time.Duration
	// connectWait is how long a tool call waits for the adapter to reach
	// the broker before it reports that it has not.
	connectWait time.Duration
	// drainRecords and drainBytes end a drain: it reads no further page
	// once it has examined that many records or that many payload bytes.
	drainRecords int
	drainBytes   int
}

// validate checks what a mode can check before it has talked to the broker:
// that there is a client, and that a session name and a login, where given,
// are well formed.
func (c Config) validate() error {
	if c.Client == nil {
		return errors.New("adapter: no broker client")
	}
	if c.Session != "" {
		if err := wire.ValidateSessionName(c.Session); err != nil {
			return fmt.Errorf("adapter: %w", err)
		}
	}
	if c.Login != "" {
		if err := wire.ValidateLogin(c.Login); err != nil {
			return fmt.Errorf("adapter: %w", err)
		}
	}
	return nil
}

// stdio returns the MCP streams, defaulting to the process's.
func (c Config) stdio() (io.Reader, io.Writer) {
	in, out := c.Stdin, c.Stdout
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	return in, out
}

// logger returns the configured logger, or one that writes nothing.
func (c Config) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Constructor builds a Mode from the adapter configuration.
type Constructor func(Config) (Mode, error)

var (
	registryMu sync.RWMutex
	modeReg    = map[string]Constructor{}
)

// Register adds (or replaces) the constructor for name. Calling it from an
// init() makes a new mode available with no edit to any dispatch switch.
// Re-registration is allowed and last-wins.
func Register(name string, ctor Constructor) {
	registryMu.Lock()
	defer registryMu.Unlock()
	modeReg[name] = ctor
}

// unregisterMode removes the constructor for name (no-op if absent). It
// exists only so tests that Register a throwaway mode can restore the
// package-global registry to its prior state (t.Cleanup), keeping the
// registry repeat-safe under `go test -count=N`.
func unregisterMode(name string) {
	registryMu.Lock()
	defer registryMu.Unlock()
	delete(modeReg, name)
}

// Resolve returns the constructor registered for name, or a clear error
// (listing the known modes) for an unknown mode.
func Resolve(name string) (Constructor, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	ctor, ok := modeReg[name]
	if !ok {
		return nil, fmt.Errorf("adapter: unknown mode %q (known: %v)", name, sortedModesLocked())
	}
	return ctor, nil
}

// Modes returns the sorted list of registered mode names.
func Modes() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return sortedModesLocked()
}

// sortedModesLocked returns the registered names sorted. Caller holds the
// registry lock (read or write).
func sortedModesLocked() []string {
	names := make([]string, 0, len(modeReg))
	for n := range modeReg {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
