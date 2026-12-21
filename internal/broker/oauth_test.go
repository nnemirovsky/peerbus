package broker

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// oauthEnvBase is the environment of the OAuth configuration tests: a valid
// provider and nothing else.
func oauthEnvBase(extra map[string]string) map[string]string {
	env := map[string]string{EnvStaticTokens: configStaticTokens}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestLoadConfig_OAuth(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		url     string
		enabled bool
		noCIMD  bool
		reason  string
	}{
		{name: "unset", reason: "no " + EnvPublicURL},
		{name: "url alone", env: map[string]string{EnvPublicURL: "https://broker.example"}, url: "https://broker.example", enabled: true},
		{
			name: "trailing slash, case and default port are normalised",
			env:  map[string]string{EnvPublicURL: "HTTPS://Broker.Example:443/"}, url: "https://broker.example", enabled: true,
		},
		{
			name: "a prefix stays", env: map[string]string{EnvPublicURL: "https://broker.example/peerbus/"},
			url: "https://broker.example/peerbus", enabled: true,
		},
		{
			name: "http loopback", env: map[string]string{EnvPublicURL: "http://127.0.0.1:47821"},
			url: "http://127.0.0.1:47821", enabled: true,
		},
		{
			name: "url with the remote mcp off is not fatal",
			env:  map[string]string{EnvPublicURL: "https://broker.example", EnvMCP: "off"},
			url:  "https://broker.example", reason: "the remote MCP is off (" + EnvMCP + ")",
		},
		{
			name: "cimd off", env: map[string]string{EnvPublicURL: "https://broker.example", EnvOAuthCIMD: "OFF"},
			url: "https://broker.example", enabled: true, noCIMD: true,
		},
		{
			name: "cimd on", env: map[string]string{EnvPublicURL: "https://broker.example", EnvOAuthCIMD: "1"},
			url: "https://broker.example", enabled: true,
		},
		{name: "cimd typo", env: map[string]string{EnvOAuthCIMD: "maybe"}, wantErr: EnvOAuthCIMD},
		{name: "http non-loopback", env: map[string]string{EnvPublicURL: "http://broker.example"}, wantErr: EnvPublicURL},
		{name: "a query", env: map[string]string{EnvPublicURL: "https://broker.example/?a=b"}, wantErr: EnvPublicURL},
		{name: "a fragment", env: map[string]string{EnvPublicURL: "https://broker.example/#x"}, wantErr: EnvPublicURL},
		{name: "user info", env: map[string]string{EnvPublicURL: "https://alice@broker.example"}, wantErr: EnvPublicURL},
		{name: "not a url", env: map[string]string{EnvPublicURL: "broker.example"}, wantErr: EnvPublicURL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, oauthEnvBase(tc.env))
			cfg, err := LoadConfig(Config{})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("LoadConfig error = %v, want one naming %s", err, tc.wantErr)
				}
				if v := tc.env[EnvPublicURL]; v != "" && strings.Contains(err.Error(), v) {
					t.Errorf("the error repeats the value: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.PublicURL != tc.url || cfg.OAuthEnabled() != tc.enabled || cfg.DisableOAuthCIMD != tc.noCIMD {
				t.Errorf("PublicURL = %q, enabled = %v, DisableOAuthCIMD = %v; want %q, %v, %v",
					cfg.PublicURL, cfg.OAuthEnabled(), cfg.DisableOAuthCIMD, tc.url, tc.enabled, tc.noCIMD)
			}
			if got := cfg.OAuthOffReason(); got != tc.reason {
				t.Errorf("OAuthOffReason = %q, want %q", got, tc.reason)
			}
		})
	}
}

// TestLoadConfig_OAuthStructAndEnv: the struct's public URL is checked too,
// and the variable overrides it.
func TestLoadConfig_OAuthStructAndEnv(t *testing.T) {
	setEnv(t, oauthEnvBase(nil))
	if _, err := LoadConfig(Config{PublicURL: "http://broker.example"}); err == nil {
		t.Error("a struct public URL that is http on a non-loopback host was accepted")
	}
	cfg, err := LoadConfig(Config{PublicURL: "https://one.example/"})
	if err != nil || cfg.PublicURL != "https://one.example" {
		t.Errorf("struct URL = %q, %v", cfg.PublicURL, err)
	}
	setEnv(t, oauthEnvBase(map[string]string{EnvPublicURL: "https://two.example"}))
	cfg, err = LoadConfig(Config{PublicURL: "https://one.example"})
	if err != nil || cfg.PublicURL != "https://two.example" {
		t.Errorf("env over struct = %q, %v", cfg.PublicURL, err)
	}
}

func TestNewService_RefusesABadPublicURL(t *testing.T) {
	tb := newTestBroker(t)
	_, err := NewService(Config{PublicURL: "http://broker.example"}, tb.store, tb.svc.provider, nil)
	if err == nil || !strings.Contains(err.Error(), EnvPublicURL) {
		t.Errorf("NewService with an http public URL = %v", err)
	}
}

// get sends a GET to a path of the broker and returns the reply.
func (tb *testBroker) get(t *testing.T, path string) reply {
	t.Helper()
	return tb.send(t, http.MethodGet, path, nil, nil)
}

func TestOAuthMetadata_Root(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	pub := tb.svc.cfg.PublicURL
	if pub != tb.srv.URL {
		t.Fatalf("PublicURL = %q, want the server's address %q", pub, tb.srv.URL)
	}
	for path, want := range map[string][]byte{
		wire.PathPRM:                           oauth.NewProtectedResource(pub).JSON(),
		wire.PathASMetadataPrefix:              oauth.NewAuthorizationServer(pub, true).JSON(),
		wire.PathPRMPrefix + "/other":          nil,
		wire.PathPRMPrefix:                     nil,
		"/.well-known/openid-configuration":    nil,
		wire.PathASMetadataPrefix + "/peerbus": nil,
	} {
		r := tb.get(t, path)
		if want == nil {
			wantError(t, r, wire.CodeNotFound)
			continue
		}
		if r.status != http.StatusOK || string(r.body) != string(want) {
			t.Errorf("GET %s = %d %s, want 200 %s", path, r.status, r.body, want)
		}
		if got := r.header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want no-store", path, got)
		}
		if got := r.header.Get("Content-Type"); got != wire.ContentTypeJSON {
			t.Errorf("GET %s: Content-Type = %q", path, got)
		}
		// Refused in the OAuth shape, like every route of the facade.
		post := tb.send(t, http.MethodPost, path, nil, nil)
		oauthErrorOf(t, post, http.StatusMethodNotAllowed, oauth.CodeInvalidRequest)
		if got := post.header.Get("Allow"); got != http.MethodGet {
			t.Errorf("POST %s: Allow = %q, want GET", path, got)
		}
	}
}

func TestOAuthMetadata_Prefixed(t *testing.T) {
	tb := newTestBroker(t, withOAuth("https://broker.example/peerbus"))
	pub := "https://broker.example/peerbus"
	prm := oauth.NewProtectedResource(pub).JSON()
	as := oauth.NewAuthorizationServer(pub, true).JSON()
	for path, want := range map[string][]byte{
		wire.PathPRM:                           prm,
		wire.PathPRMPrefix + "/peerbus/mcp":    prm,
		wire.PathASMetadataPrefix + "/peerbus": as,
	} {
		if r := tb.get(t, path); r.status != http.StatusOK || string(r.body) != string(want) {
			t.Errorf("GET %s = %d %s, want 200 %s", path, r.status, r.body, want)
		}
	}
	// The issuer has a path, so the unprefixed AS document does not exist.
	wantError(t, tb.get(t, wire.PathASMetadataPrefix), wire.CodeNotFound)
	if !strings.Contains(string(prm), `"resource":"https://broker.example/peerbus/mcp"`) {
		t.Errorf("the resource does not carry the prefix: %s", prm)
	}
}

func TestOAuthMetadata_CIMDOff(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""), withConfig(func(c *Config) { c.DisableOAuthCIMD = true }))
	r := tb.get(t, wire.PathASMetadataPrefix)
	if r.status != http.StatusOK || !strings.Contains(string(r.body), `"client_id_metadata_document_supported":false`) {
		t.Errorf("AS metadata = %d %s", r.status, r.body)
	}
}

func TestOAuthMetadata_FacadeOff(t *testing.T) {
	for name, opts := range map[string][]brokerOption{
		"no public url": nil,
		"remote mcp off": {
			withOAuth(""), withConfig(func(c *Config) { c.DisableMCP = true }),
		},
	} {
		t.Run(name, func(t *testing.T) {
			tb := newTestBroker(t, opts...)
			for _, path := range []string{wire.PathPRM, wire.PathASMetadataPrefix} {
				wantError(t, tb.get(t, path), wire.CodeNotFound)
			}
		})
	}
}

func TestMCPChallenge(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	meta := tb.srv.URL + wire.PathPRM
	want := `Bearer resource_metadata="` + meta + `", scope="bus"`

	missing := tb.mcpSend(t, mcpHeaders("", "", nil), rpcRequest(1, "ping", nil))
	wantError(t, missing, wire.CodeUnauthorized)
	if got := missing.header.Get("WWW-Authenticate"); got != want {
		t.Errorf("no token: WWW-Authenticate = %q, want %q", got, want)
	}

	unknown := tb.mcpSend(t, mcpHeaders("not-a-token", "", nil), rpcRequest(1, "ping", nil))
	wantError(t, unknown, wire.CodeUnauthorized)
	if got := unknown.header.Get("WWW-Authenticate"); got != want+`, error="invalid_token"` {
		t.Errorf("unknown token: WWW-Authenticate = %q", got)
	}

	// A working token is no challenge, and a denied login is a plain 403.
	ok := tb.mcpSend(t, mcpHeaders(tb.token(t, "alice"), "", nil), rpcRequest(1, "ping", nil))
	if ok.status != http.StatusOK || ok.header.Get("WWW-Authenticate") != "" {
		t.Errorf("good token: %d, WWW-Authenticate = %q", ok.status, ok.header.Get("WWW-Authenticate"))
	}

	// /v2 keeps the plain scheme, with and without a token.
	for _, token := range []string{"", "not-a-token"} {
		r := tb.post(t, wire.PathWhoAmI, token, wire.Empty{})
		wantError(t, r, wire.CodeUnauthorized)
		if got := r.header.Get("WWW-Authenticate"); got != wire.AuthScheme {
			t.Errorf("/v2 with token %q: WWW-Authenticate = %q, want %q", token, got, wire.AuthScheme)
		}
	}
}

func TestMCPChallenge_PrefixedAndOff(t *testing.T) {
	tb := newTestBroker(t, withOAuth("https://broker.example/peerbus"))
	r := tb.mcpSend(t, mcpHeaders("", "", nil), rpcRequest(1, "ping", nil))
	want := `Bearer resource_metadata="https://broker.example/peerbus/.well-known/oauth-protected-resource/mcp", scope="bus"`
	if got := r.header.Get("WWW-Authenticate"); got != want {
		t.Errorf("prefixed: WWW-Authenticate = %q, want %q", got, want)
	}

	// With no public URL, and with the remote MCP off (no /mcp at all), the
	// facade is off and a 401 stays the plain scheme.
	off := newTestBroker(t)
	r = off.mcpSend(t, mcpHeaders("not-a-token", "", nil), rpcRequest(1, "ping", nil))
	wantError(t, r, wire.CodeUnauthorized)
	if got := r.header.Get("WWW-Authenticate"); got != wire.AuthScheme {
		t.Errorf("facade off: WWW-Authenticate = %q, want the plain scheme", got)
	}
	noMCP := newTestBroker(t, withOAuth(""), withConfig(func(c *Config) { c.DisableMCP = true }))
	wantError(t, noMCP.mcpSend(t, mcpHeaders("", "", nil), rpcRequest(1, "ping", nil)), wire.CodeNotFound)
}

// TestMCPChallenge_Forbidden: a policy deny at /mcp is a 403 and carries no
// challenge.
func TestMCPChallenge_Forbidden(t *testing.T) {
	deny := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error { return identity.ErrNotAllowed }}
	tb := newTestBroker(t, withOAuth(""))
	token := tb.token(t, "alice")
	tb.svc.provider = deny
	r := tb.mcpSend(t, mcpHeaders(token, "", nil), rpcRequest(1, "ping", nil))
	wantError(t, r, wire.CodeForbidden)
	if got := r.header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("403 carries WWW-Authenticate %q", got)
	}
}
