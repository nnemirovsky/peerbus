package adapter

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// stubMode is a minimal Mode for the dispatch tests.
type stubMode struct{ name string }

func (s stubMode) Name() string              { return s.name }
func (s stubMode) Run(context.Context) error { return nil }

// registerStub registers a throwaway mode and restores the package-global
// registry when the test ends.
func registerStub(t *testing.T, name string) {
	t.Helper()
	Register(name, func(Config) (Mode, error) { return stubMode{name: name}, nil })
	t.Cleanup(func() { unregisterMode(name) })
}

// TestModeDispatch_KnownResolveUnknownErrors: a registered mode resolves to
// its constructor and builds a Mode of that name; an unknown mode is an error
// that lists the known ones.
func TestModeDispatch_KnownResolveUnknownErrors(t *testing.T) {
	known := []string{"test-mode-a", "test-mode-b"}
	for _, name := range known {
		registerStub(t, name)
	}
	for _, name := range known {
		ctor, err := Resolve(name)
		if err != nil {
			t.Fatalf("Resolve(%q) error: %v", name, err)
		}
		mode, err := ctor(Config{})
		if err != nil {
			t.Fatalf("ctor(%q) error: %v", name, err)
		}
		if mode.Name() != name {
			t.Fatalf("mode.Name() = %q, want %q", mode.Name(), name)
		}
	}

	_, err := Resolve("nope")
	if err == nil {
		t.Fatalf("Resolve(nope) must error")
	}
	for _, name := range known {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("Resolve(nope) error = %q, want it to list %q", err, name)
		}
	}
}

// TestModeDispatch_AdditiveRegistration: a mode is unknown until it is
// registered, then it resolves and shows up in Modes, which stays sorted.
func TestModeDispatch_AdditiveRegistration(t *testing.T) {
	const name = "test-extra-mode"
	if _, err := Resolve(name); err == nil {
		t.Fatalf("mode %q should be unknown before registration", name)
	}
	registerStub(t, name)
	registerStub(t, "test-another-mode")
	if _, err := Resolve(name); err != nil {
		t.Fatalf("mode %q should resolve after additive Register: %v", name, err)
	}
	modes := Modes()
	if !slices.Contains(modes, name) {
		t.Fatalf("Modes() = %v, want it to include %q", modes, name)
	}
	if !slices.IsSorted(modes) {
		t.Fatalf("Modes() = %v, want it sorted", modes)
	}
}

// TestModeDispatch_UnregisterRestores: unregisterMode puts the registry back,
// which is what keeps these tests repeat-safe under -count=N.
func TestModeDispatch_UnregisterRestores(t *testing.T) {
	const name = "test-temporary-mode"
	before := Modes()
	Register(name, func(Config) (Mode, error) { return stubMode{name: name}, nil })
	unregisterMode(name)
	unregisterMode(name) // absent: a no-op
	if after := Modes(); !slices.Equal(before, after) {
		t.Fatalf("Modes() after unregister = %v, want %v", after, before)
	}
}
