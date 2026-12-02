package version

import (
	"strings"
	"testing"
)

func TestVersionNotEmpty(t *testing.T) {
	if Version == "" {
		t.Fatal("Version must not be empty")
	}
}

func TestStringContainsVersion(t *testing.T) {
	s := String()
	if !strings.HasPrefix(s, "peerbus ") {
		t.Fatalf("String() = %q, want prefix %q", s, "peerbus ")
	}
	if !strings.Contains(s, Version) {
		t.Fatalf("String() = %q, want it to contain Version %q", s, Version)
	}
}

// TestDefaultVersionIsDev: an unstamped build, as every test run of this
// repository is, reports the development version, which the launcher runs
// with a note and status reports as dev.
func TestDefaultVersionIsDev(t *testing.T) {
	if Dev != "0.0.0-dev" {
		t.Errorf("Dev = %q, want 0.0.0-dev", Dev)
	}
	if Version != Dev {
		t.Errorf("Version = %q in a test build, want %q: the default must stay the development version", Version, Dev)
	}
}
