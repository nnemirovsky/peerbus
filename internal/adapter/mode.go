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
	// Session is the caller's own session name (without the login).
	Session string
	// Login is the caller's login, which makes the peer name
	// "<login>/<session>".
	Login string
	// Signer signs outgoing messages. Nil sends them unsigned.
	Signer trust.Signer
	// Verifiers check the signatures of incoming messages.
	Verifiers []trust.Verifier
	// DedupeSize bounds the seen-id cache. Zero means
	// client.DefaultDedupeSize.
	DedupeSize int
	// Stdin and Stdout carry the MCP traffic. Nil means os.Stdin and
	// os.Stdout.
	Stdin  io.Reader
	Stdout io.Writer
	// Log receives the adapter's diagnostics. It must not be stdout, which
	// is the MCP channel. Nil means slog.Default.
	Log *slog.Logger
}

// validate checks what every mode needs and returns the caller's peer name.
func (c Config) validate() (peer string, err error) {
	login, err := c.validateLogin()
	if err != nil {
		return "", err
	}
	if err := wire.ValidateSessionName(c.Session); err != nil {
		return "", fmt.Errorf("adapter: %w", err)
	}
	return wire.PeerName(login, c.Session), nil
}

// validateLogin checks the client and the login, and returns the login in its
// canonical form. A mode that may pick its own session name uses it instead
// of validate.
func (c Config) validateLogin() (login string, err error) {
	if c.Client == nil {
		return "", errors.New("adapter: no broker client")
	}
	login = wire.NormalizeLogin(c.Login)
	if err := wire.ValidateLogin(login); err != nil {
		return "", fmt.Errorf("adapter: %w", err)
	}
	return login, nil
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

// logger returns the configured logger or slog.Default.
func (c Config) logger() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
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
