package identity_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// TestHashTokenKnownAnswer pins HashToken to SHA-256 vectors computed
// outside this package (sha256sum), so a token hash stored by one build is
// found by the next.
func TestHashTokenKnownAnswer(t *testing.T) {
	cases := []struct {
		name  string
		token string
		want  string
	}{
		{"FIPS 180-2 abc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"empty", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{
			"token shape",
			"pbt_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"fd222e8a3047e6bc5ab189a722a7c2e1fc126a1c302fbaf4b20e8f41cfe8b22f",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := identity.HashToken(tc.token); got != tc.want {
				t.Fatalf("HashToken(%q) = %s, want %s", tc.token, got, tc.want)
			}
		})
	}
}

// TestStaticNamesMatchTheStore ties the static provider to the rows the
// store writes for it. The broker refuses a token whose identity row names
// another provider than the configured one, so a drift between the two
// constants would lock every static login out.
func TestStaticNamesMatchTheStore(t *testing.T) {
	if identity.ProviderStatic != store.Static {
		t.Errorf("ProviderStatic = %q, the store writes %q", identity.ProviderStatic, store.Static)
	}
	if identity.ViaStatic != store.Static {
		t.Errorf("ViaStatic = %q, the store writes %q", identity.ViaStatic, store.Static)
	}
}

func TestViaOrg(t *testing.T) {
	if got := identity.ViaOrg("example-org"); got != "org:example-org" {
		t.Fatalf("ViaOrg = %q, want %q", got, "org:example-org")
	}
	cases := []struct {
		via     string
		wantOrg string
		wantOK  bool
	}{
		{identity.ViaOrg("example-org"), "example-org", true},
		{"org:Example-Org", "Example-Org", true},
		{"org:", "", false},
		{identity.ViaUser, "", false},
		{identity.ViaStatic, "", false},
		{"", "", false},
		{"example-org", "", false},
		{"ORG:example-org", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.via, func(t *testing.T) {
			org, ok := identity.OrgOf(tc.via)
			if org != tc.wantOrg || ok != tc.wantOK {
				t.Fatalf("OrgOf(%q) = %q, %v, want %q, %v", tc.via, org, ok, tc.wantOrg, tc.wantOK)
			}
		})
	}
}

// TestSentinelsAreDistinct checks that a caller can tell the three failures
// apart through a wrapped error.
func TestSentinelsAreDistinct(t *testing.T) {
	sentinels := []error{identity.ErrNotAllowed, identity.ErrUnknownHandle, identity.ErrUnsupported}
	for i, wrapped := range sentinels {
		err := fmt.Errorf("context: %w", wrapped)
		for j, target := range sentinels {
			if got := errors.Is(err, target); got != (i == j) {
				t.Errorf("errors.Is(wrapped %v, %v) = %v", wrapped, target, got)
			}
		}
	}
}

// TestStaticHasNoDeviceFlow checks the optional interface from the side the
// broker looks at it: the static provider is a Provider and not a
// DeviceFlow, which is what makes a device-flow login on it unsupported.
func TestStaticHasNoDeviceFlow(t *testing.T) {
	var p identity.Provider = identity.NewStatic(map[string]string{"alice": "alice-token-0123456789abcdef0123456789"})
	if _, ok := p.(identity.DeviceFlow); ok {
		t.Fatal("the static provider implements DeviceFlow")
	}
}
