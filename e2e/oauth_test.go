//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// oauthHost discovers the broker from the 401 of /mcp and registers a client,
// as a host does.
func oauthHost(t testing.TB, b *broker) *oauthtest.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	c := oauthtest.New(nil)
	c.MCPHeader.Set(wire.HeaderSession, "laptop")
	d, err := c.Discover(ctx, b.url+wire.PathMCP)
	if err != nil {
		t.Fatalf("discover the facade of the broker: %v", err)
	}
	if d.Resource != b.url+wire.PathMCP || d.Issuer != b.url {
		t.Fatalf("discovery = %+v, want the resource and issuer of %s", d, b.url)
	}
	if _, err := c.Register(ctx, oauthtest.RegisterOptions{Name: "E2E Host"}); err != nil {
		t.Fatalf("register a client: %v", err)
	}
	return c
}

// signIn authorizes with how and exchanges the code.
func signIn(t testing.TB, c *oauthtest.Client, how oauthtest.How, o oauthtest.AuthorizeOptions) oauthtest.Tokens {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	a, err := c.AuthorizeWith(ctx, how, o)
	if err != nil || a.Code == "" {
		t.Fatalf("authorize: %v %+v", err, a)
	}
	tokens, err := c.Exchange(ctx, a, oauthtest.ExchangeOptions{})
	if err != nil {
		t.Fatalf("exchange the code: %v", err)
	}
	return *tokens
}

// peersStatus calls bus_peers on /mcp with the client's current tokens and
// returns the HTTP status.
func peersStatus(t testing.TB, c *oauthtest.Client) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	r, err := c.CallMCP(ctx, "tools/call", map[string]any{"name": "bus_peers", "arguments": map[string]any{}}, false)
	if err != nil {
		t.Fatalf("call /mcp: %v", err)
	}
	if r.Status == http.StatusOK {
		var rpc struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
			Error *struct{} `json:"error"`
		}
		if err := json.Unmarshal(r.Body, &rpc); err != nil || rpc.Error != nil || rpc.Result.IsError {
			t.Fatalf("bus_peers answered %s", r.Body)
		}
	}
	return r.Status
}

// wantOAuthError fails the test unless err is the OAuth error code.
func wantOAuthError(t testing.TB, err error, code string) {
	t.Helper()
	var oe *oauthtest.OAuthError
	if !errors.As(err, &oe) || oe.Code != code {
		t.Fatalf("got %v, want the OAuth error %s", err, code)
	}
}

// TestOAuthStaticPaste: the whole facade on a real broker with static tokens:
// discovery, registration, the token paste, /mcp calls, a refresh, the reuse
// of a code, /oauth/revoke, and the refusal of a facade token at /v2.
func TestOAuthStaticPaste(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob"), withOAuth())
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()

	c := oauthHost(t, b)
	first := signIn(t, c, oauthtest.Paste(staticToken("alice")), oauthtest.AuthorizeOptions{})
	if first.TokenType != "Bearer" || first.RefreshToken == "" || first.ExpiresIn <= 0 {
		t.Fatalf("tokens = %+v", first)
	}
	if got := peersStatus(t, c); got != http.StatusOK {
		t.Fatalf("/mcp with the access token answered %d", got)
	}

	// a facade token is refused where a login token works
	if login, err := whoAmI(t, b.url, first.AccessToken); err == nil {
		t.Fatalf("/v2 took a facade token as %q", login)
	} else {
		requireUnauthorized(t, "whoami with a facade token", err)
	}
	if login, err := whoAmI(t, b.url, staticToken("alice")); err != nil || login != "alice" {
		t.Fatalf("the login token does not work at /v2: %q, %v", login, err)
	}
	u := newUser(t, b, "alice").withEnv("PEERBUS_URL="+b.url, "PEERBUS_TOKEN="+first.AccessToken)
	if st := u.status(); st.Identity.LoggedIn {
		t.Fatalf("status accepted a facade token: %+v", st)
	}

	// a refresh rotates both tokens
	second, err := c.Refresh(ctx, first.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if second.AccessToken == first.AccessToken || second.RefreshToken == first.RefreshToken {
		t.Fatal("a refresh returned a token it already had")
	}
	if got := peersStatus(t, c); got != http.StatusOK {
		t.Fatalf("/mcp after a refresh answered %d", got)
	}

	// a code redeemed twice revokes the grant it made
	other := oauthHost(t, b)
	a, err := other.Authorize(ctx, oauthtest.Paste(staticToken("bob")))
	if err != nil || a.Code == "" {
		t.Fatalf("authorize bob: %v %+v", err, a)
	}
	tokens, err := other.Exchange(ctx, a, oauthtest.ExchangeOptions{})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got := peersStatus(t, other); got != http.StatusOK {
		t.Fatalf("/mcp with bob's token answered %d", got)
	}
	_, err = other.Exchange(ctx, a, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, oauth.CodeInvalidGrant)
	other.SetTokens(*tokens)
	if got := peersStatus(t, other); got != http.StatusUnauthorized {
		t.Fatalf("/mcp after the code was reused answered %d, want 401", got)
	}
	if _, err := other.Refresh(ctx, tokens.RefreshToken, oauthtest.RefreshOptions{}); err == nil {
		t.Fatal("the refresh token of a grant revoked by a reused code worked")
	} else {
		wantOAuthError(t, err, oauth.CodeInvalidGrant)
	}

	// /oauth/revoke ends alice's grant
	if err := c.Revoke(ctx, c.Tokens().RefreshToken, oauthtest.RevokeOptions{}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if got := peersStatus(t, c); got != http.StatusUnauthorized {
		t.Fatalf("/mcp after the revocation answered %d, want 401", got)
	}
	_, err = c.Refresh(ctx, c.Tokens().RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, oauth.CodeInvalidGrant)
	// the login token is still good: the revocation ended the grant only
	if login, err := whoAmI(t, b.url, staticToken("alice")); err != nil || login != "alice" {
		t.Fatalf("the login token after the revocation: %q, %v", login, err)
	}
}

// TestOAuthGitHubDeviceFlow: the sign-in of the authorize page by the GitHub
// device flow against the fake GitHub, and a member of another organization
// refused.
func TestOAuthGitHubDeviceFlow(t *testing.T) {
	gh := githubfake.New(t)
	gh.SetInterval(0)
	gh.AddUser("alice", 1, "example-org")
	gh.AddUser("mallory", 3, "other-org")
	b := startBroker(t, withGitHub(gh), withOAuth())

	c := oauthHost(t, b)
	tokens := signIn(t, c, oauthtest.GitHub(func(code string) { gh.Approve(code, "alice") }), oauthtest.AuthorizeOptions{})
	if tokens.AccessToken == "" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if got := peersStatus(t, c); got != http.StatusOK {
		t.Fatalf("/mcp after the device approval answered %d", got)
	}

	denied := oauthHost(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	a, err := denied.Authorize(ctx, oauthtest.GitHub(func(code string) { gh.Approve(code, "mallory") }))
	// The policy refuses the account: the denied page, then access_denied at
	// the client, and no code.
	if err != nil {
		t.Fatalf("the sign-in of a member of another organization: %v", err)
	}
	if a.ErrorCode != oauth.CodeAccessDenied || a.Code != "" {
		t.Fatalf("a member of another organization: error %q, code %q; want access_denied and no code", a.ErrorCode, a.Code)
	}
}

// TestOAuthLoginPasteDeliversTheRedirect: fallback (c). The browser is
// elsewhere, so the user pastes the address the done page shows into
// `peerbus login --paste` on the machine of the client, which hands it to the
// client's loopback listener. The client then exchanges the code.
func TestOAuthLoginPasteDeliversTheRedirect(t *testing.T) {
	b := startBroker(t, withStatic("alice"), withOAuth())
	c := oauthHost(t, b)
	var delivered result
	tokens := signIn(t, c, oauthtest.Paste(staticToken("alice")), oauthtest.AuthorizeOptions{
		Deliver: func(_ context.Context, target string) error {
			s := newUser(t, b, "alice").spec("login", "--paste")
			s.stdin, s.hasStdin = target+"\n", true
			delivered = runSpec(t, s)
			return nil
		},
	})
	if delivered.code != 0 || !strings.Contains(delivered.stdout+delivered.stderr, "delivered the sign-in to the client on localhost:") {
		t.Fatalf("login --paste: exit %d\nstdout:\n%s\nstderr:\n%s", delivered.code, delivered.stdout, delivered.stderr)
	}
	if out := delivered.stdout + delivered.stderr; strings.Contains(out, "code=") || strings.Contains(out, tokens.AccessToken) {
		t.Fatalf("login --paste printed the code or a token:\n%s", out)
	}
	if got := peersStatus(t, c); got != http.StatusOK {
		t.Fatalf("/mcp after the delivered sign-in answered %d", got)
	}
}

// TestOAuthMCPConfigRemote: the entry `mcp-config remote --oauth` prints has
// the session as a header and no Authorization header, and says how to sign in.
func TestOAuthMCPConfigRemote(t *testing.T) {
	b := startBroker(t, withStatic("alice"), withOAuth())
	u := staticUser(t, b, "alice", "desk")
	res := u.must("mcp-config", "remote", "--session", "laptop", "--oauth")
	var cfg struct {
		McpServers map[string]struct {
			Type    string            `json:"type"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &cfg); err != nil {
		t.Fatalf("mcp-config remote --oauth printed no JSON: %v\n%s", err, res.stdout)
	}
	entry := cfg.McpServers["peerbus"]
	if entry.Type != "http" || entry.URL != b.url+wire.PathMCP {
		t.Fatalf("entry = %+v, want an http entry for %s", entry, b.url+wire.PathMCP)
	}
	if entry.Headers[wire.HeaderSession] != "laptop" || len(entry.Headers) != 1 {
		t.Fatalf("headers = %v, want the session alone", entry.Headers)
	}
	if strings.Contains(res.stdout, "Authorization") || strings.Contains(res.stdout, staticToken("alice")) {
		t.Fatalf("the OAuth entry carries a credential:\n%s", res.stdout)
	}
	if !strings.Contains(res.stderr, "sign in from the host") {
		t.Fatalf("stderr = %q, want the sign-in note", res.stderr)
	}
}

// TestOAuthStartLog: the broker says at start whether the facade is on, and
// why it is off.
func TestOAuthStartLog(t *testing.T) {
	t.Run("on", func(t *testing.T) {
		b := startBroker(t, withStatic("alice"), withOAuth())
		log := b.p.stderr.String()
		if !strings.Contains(log, `msg="oauth on"`) || !strings.Contains(log, "issuer="+b.url) {
			t.Fatalf("the start log lacks the oauth on line:\n%s", log)
		}
	})
	t.Run("no public url", func(t *testing.T) {
		b := startBroker(t, withStatic("alice"))
		log := b.p.stderr.String()
		if !strings.Contains(log, `msg="oauth off"`) || !strings.Contains(log, "PEERBUS_PUBLIC_URL") {
			t.Fatalf("the start log lacks the oauth off line:\n%s", log)
		}
	})
	t.Run("the remote mcp is off", func(t *testing.T) {
		b := startBroker(t, withStatic("alice"), withOAuth(), withEnv("PEERBUS_MCP", "off"))
		log := b.p.stderr.String()
		if !strings.Contains(log, `msg="oauth off"`) || !strings.Contains(log, "the remote MCP is off") {
			t.Fatalf("the start log lacks the oauth off line:\n%s", log)
		}
	})
}
