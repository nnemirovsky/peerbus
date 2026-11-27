// Package adapter holds the --adapter mode registry. The modes themselves are
// layered on top of it, on the shared client library (internal/client).
package adapter

import (
	"context"
	"fmt"
	"sort"
	"sync"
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

// Config is what the binary hands to a mode's constructor. It is a
// placeholder until the first v2 mode is ported and fills it in.
type Config struct{}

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
