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

func TestIsDev(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{Dev, true},
		{"0.0.0-dev", true},
		{"", false},
		{"0.4.0", false},
		{"v0.0.0-dev", false},
		{"0.0.0", false},
	} {
		if got := IsDev(tc.v); got != tc.want {
			t.Errorf("IsDev(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

func TestDefaultVersionIsDev(t *testing.T) {
	if Version != Dev {
		t.Skipf("Version stamped as %q", Version)
	}
	if EnvPluginVersion != "PEERBUS_PLUGIN_VERSION" {
		t.Errorf("EnvPluginVersion = %q", EnvPluginVersion)
	}
	if EnvPluginID != "PEERBUS_PLUGIN_ID" {
		t.Errorf("EnvPluginID = %q", EnvPluginID)
	}
}
