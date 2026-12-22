package oauth

import (
	"os"
	"strings"
	"testing"
)

func golden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMetadataGoldens(t *testing.T) {
	const issuer = "https://broker.example"
	if got, want := string(NewProtectedResource(issuer).JSON()), golden(t, "prm.golden"); got != want {
		t.Errorf("protected resource metadata:\n got %s\nwant %s", got, want)
	}
	if got, want := string(NewAuthorizationServer(issuer, true).JSON()), golden(t, "as.golden"); got != want {
		t.Errorf("authorization server metadata:\n got %s\nwant %s", got, want)
	}
	if got, want := string(NewAuthorizationServer(issuer, false).JSON()), golden(t, "as-nocimd.golden"); got != want {
		t.Errorf("authorization server metadata without CIMD:\n got %s\nwant %s", got, want)
	}
}

func TestMetadataUnderAPrefix(t *testing.T) {
	const issuer = "https://broker.example/peerbus"
	prm := string(NewProtectedResource(issuer).JSON())
	if !strings.Contains(prm, `"resource":"https://broker.example/peerbus/mcp"`) || !strings.Contains(prm, `"authorization_servers":["https://broker.example/peerbus"]`) {
		t.Errorf("prefixed protected resource metadata: %s", prm)
	}
	as := string(NewAuthorizationServer(issuer, true).JSON())
	for _, want := range []string{
		`"issuer":"https://broker.example/peerbus"`,
		`"authorization_endpoint":"https://broker.example/peerbus/oauth/authorize"`,
		`"token_endpoint":"https://broker.example/peerbus/oauth/token"`,
	} {
		if !strings.Contains(as, want) {
			t.Errorf("prefixed authorization server metadata lacks %s: %s", want, as)
		}
	}
	if got := PRMURL(issuer); got != "https://broker.example/peerbus/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("PRMURL = %q", got)
	}
}
