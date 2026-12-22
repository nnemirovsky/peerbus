package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// orgToken is the token the GitHub brokers of these tests re-check
// memberships with.
var orgToken = "org-token-" + strings.Repeat("0123456789", 3)

// refreshGrace is longer than the grace of a rotated refresh token.
const refreshGrace = time.Minute

// githubOAuth is a broker on the GitHub provider, with the facade on and the
// re-check configured: alice and bob are members of example-org.
func githubOAuth(t *testing.T, opts ...brokertest.Option) *brokertest.Broker {
	t.Helper()
	opts = append([]brokertest.Option{
		brokertest.WithGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}),
		brokertest.WithOAuth(),
		brokertest.WithConfig(func(c *broker.Config) { c.GitHubOrgToken = orgToken }),
	}, opts...)
	b := brokertest.New(t, opts...)
	gh := b.GitHub()
	gh.SetInterval(0)
	gh.SetOrgToken(orgToken, true)
	gh.AddUser("alice", 1001, "example-org")
	gh.AddUser("bob", 2002, "example-org")
	return b
}

func flowCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// host is an OAuth client of one broker.
type host struct {
	t *testing.T
	b *brokertest.Broker
	c *oauthtest.Client
}

// newHost discovers the broker from the 401 of /mcp and registers a client.
func newHost(t *testing.T, b *brokertest.Broker) *host {
	t.Helper()
	c := oauthtest.New(nil)
	c.MCPHeader.Set(wire.HeaderSession, "laptop")
	d, err := c.Discover(flowCtx(t), b.URL()+wire.PathMCP)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if d.Resource != b.URL()+wire.PathMCP || d.Issuer != b.URL() || !d.CIMD {
		t.Fatalf("discovery = %+v", d)
	}
	if _, err := c.Register(flowCtx(t), oauthtest.RegisterOptions{Name: "Example Host"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return &host{t: t, b: b, c: c}
}

// githubSignIn signs login in with the device flow of the fake GitHub, with
// PKCE, and exchanges the code.
func (h *host) githubSignIn(login string) oauthtest.Tokens {
	h.t.Helper()
	a, err := h.c.Authorize(flowCtx(h.t), oauthtest.GitHub(func(userCode string) {
		h.b.GitHub().Approve(userCode, login)
	}))
	if err != nil || a.Code == "" {
		h.t.Fatalf("Authorize as %s: %v %+v", login, err, a)
	}
	return h.exchange(a)
}

// pasteSignIn signs in with the paste of a token.
func (h *host) pasteSignIn(token string) oauthtest.Tokens {
	h.t.Helper()
	a, err := h.c.Authorize(flowCtx(h.t), oauthtest.Paste(token))
	if err != nil || a.Code == "" {
		h.t.Fatalf("Authorize with a pasted token: %v %+v", err, a)
	}
	return h.exchange(a)
}

func (h *host) exchange(a *oauthtest.Authorization) oauthtest.Tokens {
	h.t.Helper()
	tokens, err := h.c.Exchange(flowCtx(h.t), a, oauthtest.ExchangeOptions{})
	if err != nil {
		h.t.Fatalf("Exchange: %v", err)
	}
	if tokens.TokenType != "Bearer" || tokens.ExpiresIn <= 0 || tokens.RefreshToken == "" {
		h.t.Fatalf("tokens = %+v", tokens)
	}
	return *tokens
}

// call makes a tools/call of bus_peers with the current access token, the way
// a host does, and returns the status.
func (h *host) call() int {
	h.t.Helper()
	r, err := h.c.CallMCP(flowCtx(h.t), "tools/call",
		map[string]any{"name": "bus_peers", "arguments": map[string]any{}}, false)
	if err != nil {
		h.t.Fatalf("CallMCP: %v", err)
	}
	if r.Status == http.StatusOK {
		var rpc struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
			Error *struct{} `json:"error"`
		}
		if err := json.Unmarshal(r.Body, &rpc); err != nil || rpc.Error != nil || rpc.Result.IsError {
			h.t.Fatalf("bus_peers answered %s", r.Body)
		}
	}
	return r.Status
}

func (h *host) wantOAuthError(err error, code string) {
	h.t.Helper()
	var oe *oauthtest.OAuthError
	if !errors.As(err, &oe) || oe.Code != code {
		h.t.Fatalf("error = %v, want the OAuth error %s", err, code)
	}
}

func (h *host) refresh(token string) (*oauthtest.Tokens, error) {
	h.t.Helper()
	return h.c.Refresh(flowCtx(h.t), token, oauthtest.RefreshOptions{})
}

// wantEnded checks that the grant of tokens works no more.
func (h *host) wantEnded(tokens oauthtest.Tokens) {
	h.t.Helper()
	h.c.SetTokens(tokens)
	if got := h.call(); got != http.StatusUnauthorized {
		h.t.Fatalf("/mcp with an ended grant: status %d, want 401", got)
	}
	_, err := h.refresh(tokens.RefreshToken)
	h.wantOAuthError(err, oauth.CodeInvalidGrant)
}

// oauthAudit returns the oauth_revoke events of the audit log.
func oauthAudit(t *testing.T, b *brokertest.Broker) []string {
	t.Helper()
	rows, err := b.Store().AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	var out []string
	for _, row := range rows {
		if strings.Contains(string(row.Event), `"event":"oauth_revoke"`) {
			out = append(out, string(row.Event))
		}
	}
	return out
}

func wantAudit(t *testing.T, b *brokertest.Broker, reason string) {
	t.Helper()
	for _, e := range oauthAudit(t, b) {
		if strings.Contains(e, `"reason":"`+reason+`"`) {
			return
		}
	}
	t.Errorf("no oauth_revoke with the reason %q in %v", reason, oauthAudit(t, b))
}

// TestOAuthFlow_GitHub: discovery from a 401, DCR, authorize with PKCE, the
// device approval, the exchange, a tool call, a refresh and reuse detection.
func TestOAuthFlow_GitHub(t *testing.T) {
	b := githubOAuth(t)
	h := newHost(t, b)
	first := h.githubSignIn("alice")
	h.c.SetTokens(first)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers: status %d", got)
	}

	// A refresh rotates the pair and leaves the old access token live.
	second, err := h.refresh(first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if second.RefreshToken == first.RefreshToken || second.AccessToken == first.AccessToken {
		t.Fatal("a refresh returned the old tokens")
	}
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers with the new tokens: status %d", got)
	}
	// The rotated refresh token inside the grace gives nothing and revokes
	// nothing.
	if _, err := h.refresh(first.RefreshToken); err == nil {
		t.Fatal("a rotated refresh token was accepted inside the grace")
	}
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("after a replay inside the grace: status %d", got)
	}
	// After the grace the same token is a reuse and ends the whole grant.
	b.Advance(refreshGrace)
	_, err = h.refresh(first.RefreshToken)
	h.wantOAuthError(err, oauth.CodeInvalidGrant)
	h.wantEnded(*second)
	wantAudit(t, b, "refresh_reuse")
}

func TestOAuthFlow_Revocation(t *testing.T) {
	t.Run("oauth revoke", func(t *testing.T) {
		b := githubOAuth(t)
		h := newHost(t, b)
		tokens := h.githubSignIn("alice")
		if err := h.c.Revoke(flowCtx(t), tokens.RefreshToken, oauthtest.RevokeOptions{}); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		h.wantEnded(tokens)
		wantAudit(t, b, "client")
	})
	t.Run("logout of the pasted parent", func(t *testing.T) {
		b := githubOAuth(t)
		h := newHost(t, b)
		login := b.Token("alice")
		pasted := h.pasteSignIn(login)
		h.c.SetTokens(pasted)
		if got := h.call(); got != http.StatusOK {
			t.Fatalf("bus_peers: status %d", got)
		}
		if err := client.New(b.URL(), login).Logout(flowCtx(t)); err != nil {
			t.Fatalf("Logout: %v", err)
		}
		h.wantEnded(pasted)
		wantAudit(t, b, "logout")
	})
	t.Run("membership re-check", func(t *testing.T) {
		b := githubOAuth(t)
		h := newHost(t, b)
		alice := h.githubSignIn("alice")
		bobHost := newHost(t, b)
		bob := bobHost.githubSignIn("bob")

		b.GitHub().RemoveFromOrg("bob", "example-org")
		b.Advance(30 * time.Minute)
		if err := b.Service().RecheckMembership(flowCtx(t)); err != nil {
			t.Fatalf("RecheckMembership: %v", err)
		}
		bobHost.wantEnded(bob)
		h.c.SetTokens(alice)
		if got := h.call(); got != http.StatusOK {
			t.Fatalf("alice after the re-check: status %d", got)
		}
		wantAudit(t, b, "left_org")
	})
	t.Run("operator", func(t *testing.T) {
		b := githubOAuth(t)
		h := newHost(t, b)
		tokens := h.githubSignIn("alice")
		r, err := b.Store().RevokeTokensFor("alice")
		if err != nil || r.Grants != 1 {
			t.Fatalf("RevokeTokensFor = %+v, %v", r, err)
		}
		h.wantEnded(tokens)
		// The operator command writes no audit row.
		if got := oauthAudit(t, b); len(got) != 0 {
			t.Errorf("audit rows of an operator revocation: %v", got)
		}
	})
}

// TestOAuthFlow_Static: the static broker offers the token paste alone.
func TestOAuthFlow_Static(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOAuth())
	h := newHost(t, b)
	tokens := h.pasteSignIn(b.Token("alice"))
	h.c.SetTokens(tokens)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers: status %d", got)
	}
	// The facade token opens /mcp and nothing of /v2.
	if _, err := client.New(b.URL(), tokens.AccessToken).WhoAmI(flowCtx(t)); !wire.IsCode(err, wire.CodeUnauthorized) {
		t.Errorf("a facade token at /v2: %v, want unauthorized", err)
	}
	// A restart keeps the grant.
	b.Restart()
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers after a restart: status %d", got)
	}
	next, err := h.refresh(tokens.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh after a restart: %v", err)
	}
	h.c.SetTokens(*next)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers after the refresh: status %d", got)
	}
}

// TestOAuthFlow_SessionQuery: a host that configured /mcp?session=laptop. The
// outcome is recorded here: the discovery check of the client refuses it,
// because the resource the broker names is /mcp and not the URL the host
// configured.
func TestOAuthFlow_SessionQuery(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOAuth())
	c := oauthtest.New(nil)
	_, err := c.Discover(flowCtx(t), b.URL()+wire.PathMCP+"?session=laptop")
	if err == nil {
		t.Fatal("the discovery accepted a URL with a session query")
	}
	if !errors.Is(err, oauthtest.ErrDiscovery) {
		t.Fatalf("error = %v, want a discovery error", err)
	}
}

// fetcher serves the metadata documents from a loopback TLS server, which
// the broker's own fetcher refuses by design. It answers a document URL
// by the id's path: the id names a public host, the bytes come from d.
type fetcher struct {
	c    *http.Client
	base string
}

func (f fetcher) Get(ctx context.Context, rawURL string, maxBytes int) (*webhook.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+u.EscapedPath(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	return &webhook.Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: body}, nil
}

// TestOAuthFlow_CIMD: the same flow with a client that is a metadata
// document, and its revocation.
func TestOAuthFlow_CIMD(t *testing.T) {
	d := oauthtest.NewDocumentServer()
	t.Cleanup(d.Close)
	redirect := "http://127.0.0.1/callback"
	id := "https://client.example" + oauthtest.DocumentPath
	d.Publish(id, "Document Host", []string{redirect}, nil)
	b := githubOAuth(t, brokertest.WithServiceOptions(broker.WithCIMDClient(
		fetcher{c: d.HTTPClient(), base: strings.TrimSuffix(d.URL(), oauthtest.DocumentPath)})))

	c := oauthtest.New(nil)
	c.MCPHeader.Set(wire.HeaderSession, "laptop")
	if _, err := c.Discover(flowCtx(t), b.URL()+wire.PathMCP); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if err := c.UseCIMD(id, redirect); err != nil {
		t.Fatalf("UseCIMD: %v", err)
	}
	h := &host{t: t, b: b, c: c}
	tokens := h.githubSignIn("alice")
	h.c.SetTokens(tokens)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers: status %d", got)
	}
	if _, err := h.refresh(tokens.RefreshToken); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if d.Hits() == 0 {
		t.Error("the document was never fetched")
	}
	if err := h.c.Revoke(flowCtx(t), c.Tokens().RefreshToken, oauthtest.RevokeOptions{}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	h.wantEnded(c.Tokens())
}

// TestOAuthFlow_OIDC: the facade on an OIDC broker. Discovery from a 401, DCR,
// the sign-in at the issuer through the authorize page, the exchange, a tool
// call, a refresh, and then the issuer refusing the refresh token of the
// account: the re-check ends the grant.
func TestOAuthFlow_OIDC(t *testing.T) {
	b := brokertest.New(t,
		brokertest.WithOIDC(identity.OIDCPolicy{AllowedGroups: []string{"eng"}}),
		brokertest.WithOAuth())
	h := newHost(t, b)
	first := h.issuerSignIn("alice")
	h.c.SetTokens(first)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers: status %d", got)
	}
	// The login behind the grant is alice, as the issuer's claims say.
	who, err := client.New(b.URL(), b.Token("alice")).WhoAmI(flowCtx(t))
	if err != nil || who.Login != "alice" || who.Provider != identity.ProviderOIDC {
		t.Fatalf("whoami = %+v, %v", who, err)
	}

	second, err := h.refresh(first.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	h.c.SetTokens(*second)
	if got := h.call(); got != http.StatusOK {
		t.Fatalf("bus_peers after the refresh: status %d", got)
	}

	// bob signs in too and is not touched by the refusal of alice's account
	bobHost := newHost(t, b)
	bob := bobHost.issuerSignIn("bob")

	b.OIDC().Disable("sub-alice")
	if err := b.Service().RecheckRefresh(flowCtx(t)); err != nil {
		t.Fatalf("RecheckRefresh: %v", err)
	}
	h.wantEnded(*second)
	bobHost.c.SetTokens(bob)
	if got := bobHost.call(); got != http.StatusOK {
		t.Fatalf("bob after the re-check: status %d", got)
	}
	wantAudit(t, b, "issuer_refused")
}

// issuerSignIn signs login in at the issuer of the broker through the authorize
// page, with PKCE, and exchanges the code.
func (h *host) issuerSignIn(login string) oauthtest.Tokens {
	h.t.Helper()
	a, err := h.c.Authorize(flowCtx(h.t), oauthtest.Issuer(func() {
		h.b.OIDC().AuthorizeAs("sub-" + login)
	}))
	if err != nil || a.Code == "" {
		h.t.Fatalf("Authorize as %s at the issuer: %v %+v", login, err, a)
	}
	return h.exchange(a)
}
