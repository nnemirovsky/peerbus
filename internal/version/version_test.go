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

// TestPlugin: the plugin's variables are trimmed, and a blank one reads as
// unset, the same for status and the adapter.
func TestPlugin(t *testing.T) {
	for _, tc := range []struct {
		name, ver, id       string
		wantVersion, wantID string
	}{
		{"unset", "", "", "", ""},
		{"set", "1.2.3", "peerbus@peerbus", "1.2.3", "peerbus@peerbus"},
		{"blank", " \t", " ", "", ""},
		{"padded", " 1.2.3\n", " peerbus@peerbus ", "1.2.3", "peerbus@peerbus"},
		{"id as it is set", "1.2.3", "not an id", "1.2.3", "not an id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{EnvPluginVersion: tc.ver, EnvPluginID: tc.id}
			v, id := Plugin(func(k string) string { return env[k] })
			if v != tc.wantVersion || id != tc.wantID {
				t.Errorf("Plugin = %q, %q, want %q, %q", v, id, tc.wantVersion, tc.wantID)
			}
		})
	}
}
