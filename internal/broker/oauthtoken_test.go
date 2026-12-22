package broker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// denyingBroker is a static broker whose policy a test switches: while denied
// is set the provider refuses every login, as a policy that was tightened.
func denyingBroker(t *testing.T, opts ...brokerOption) (*testBroker, *atomic.Bool) {
	t.Helper()
	var denied atomic.Bool
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		if denied.Load() {
			return identity.ErrNotAllowed
		}
		return nil
	}}
	opts = append([]brokerOption{withOAuth(""), withProvider(provider)}, opts...)
	return newTestBroker(t, opts...), &denied
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), signinTimeout)
	t.Cleanup(cancel)
	return ctx
}

// pasteAs runs the whole authorization of the client with the paste of the
// static token of login.
func (tb *testBroker) pasteAs(t *testing.T, c *oauthtest.Client, login string) *oauthtest.Authorization {
	t.Helper()
	a, err := c.Authorize(testCtx(t), oauthtest.Paste(tb.token(t, login)))
	if err != nil {
		t.Fatalf("Authorize with the token of %s: %v", login, err)
	}
	if a.Code == "" {
		t.Fatalf("Authorize with the token of %s: no code, error %q", login, a.ErrorCode)
	}
	return a
}

// signedIn is a client with a grant: the harness client, its authorization
// and the tokens of the exchange.
type signedIn struct {
	c      *oauthtest.Client
	a      *oauthtest.Authorization
	tokens oauthtest.Tokens
}

func (tb *testBroker) exchanged(t *testing.T, c *oauthtest.Client, a *oauthtest.Authorization) signedIn {
	t.Helper()
	tokens, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	return signedIn{c: c, a: a, tokens: *tokens}
}

// grantOf returns the grant an access or refresh token belongs to.
func (tb *testBroker) grantOf(t *testing.T, token string) store.Grant {
	t.Helper()
	_, grant, err := tb.store.LookupFacadeToken(identity.HashToken(token))
	if err != nil {
		t.Fatalf("LookupFacadeToken: %v", err)
	}
	return grant
}

func wantOAuthError(t *testing.T, err error, status int, code string) {
	t.Helper()
	var oe *oauthtest.OAuthError
	if !errors.As(err, &oe) {
		t.Fatalf("error = %v, want an *OAuthError %d %s", err, status, code)
	}
	if oe.Status != status || oe.Code != code {
		t.Fatalf("error = %d %s, want %d %s", oe.Status, oe.Code, status, code)
	}
	if !oauth.ValidDescription(oe.Description) {
		t.Errorf("description %q is not valid", oe.Description)
	}
}

// tokenPost posts a form to the token endpoint.
func (tb *testBroker) tokenPost(t *testing.T, v url.Values) reply {
	t.Helper()
	return tb.send(t, http.MethodPost, "/oauth/token", map[string]string{"Content-Type": formContentType}, []byte(v.Encode()))
}

func wantTokenError(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d: %s", r.status, status, r.body)
	}
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := json.Unmarshal(r.body, &e); err != nil {
		t.Fatalf("the answer is no JSON: %s", r.body)
	}
	if e.Error != code {
		t.Fatalf("error = %q, want %q", e.Error, code)
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
}

// codeForm is the form of an authorization_code request for the code.
func codeForm(clientID string, a *oauthtest.Authorization) url.Values {
	v := url.Values{
		"grant_type": {"authorization_code"}, "code": {a.Code}, "client_id": {clientID},
		"code_verifier": {a.Verifier}, "redirect_uri": {a.RedirectURI},
	}
	return v
}

func (tb *testBroker) auditText(t *testing.T) string { return strings.Join(tb.auditEvents(t), "\n") }

func TestToken_ExchangeAnswer(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")

	r := tb.tokenPost(t, codeForm(c.ClientID, a))
	mustStatus(t, r, http.StatusOK)
	for k, want := range map[string]string{
		"Content-Type": "application/json", "Cache-Control": "no-store", "Pragma": "no-cache",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	var got map[string]any
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	access, _ := got["access_token"].(string)
	refresh, _ := got["refresh_token"].(string)
	if !strings.HasPrefix(access, "pbat_") || len(access) != 5+43 || !strings.HasPrefix(refresh, "pbrt_") || len(refresh) != 5+22+1+43 {
		t.Errorf("tokens do not have the shape: %d, %d characters", len(access), len(refresh))
	}
	if got["token_type"] != "Bearer" || got["expires_in"] != float64(3600) || got["scope"] != "bus" || len(got) != 5 {
		t.Errorf("answer = %v", got)
	}

	grants, err := tb.store.ListGrants("alice")
	if err != nil || len(grants) != 1 {
		t.Fatalf("ListGrants = %+v, %v", grants, err)
	}
	g := grants[0]
	if g.ClientID != c.ClientID || g.ClientName != "Test Client" || g.Method != "github" || g.Subject != "1" ||
		g.Resource != tb.publicURL()+"/mcp" || g.Scope != "bus" || g.Parent != "" {
		t.Errorf("grant = %+v", g)
	}
	if want := tb.clock.Now().Add(refreshLife); !g.Expires.Equal(want) {
		t.Errorf("grant expires %v, want %v", g.Expires, want)
	}
	if g2 := tb.grantOf(t, access); g2.ID != g.ID || tb.grantOf(t, refresh).ID != g.ID || !strings.HasPrefix(g.ID, "pbgr_") {
		t.Errorf("the tokens do not belong to the grant %s", g.ID)
	}
	if !strings.Contains(tb.auditText(t), `"event":"oauth_grant","login":"alice","client_id":"`+c.ClientID+`","grant":"`+g.ID+`","method":"github"`) {
		t.Errorf("no oauth_grant event:\n%s", tb.auditText(t))
	}
	if client, err := tb.store.GetClient(c.ClientID); err != nil || !client.Exchanged {
		t.Errorf("client = %+v, %v: want it touched by the exchange", client, err)
	}
}

func TestToken_RefusalsOfTheExchangeSteps(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	other := strings.Replace(a.RedirectURI, "/callback", "/callbac", 1)
	otherPort := strings.Replace(a.RedirectURI, "127.0.0.1:", "127.0.0.1:1", 1)
	ctx := testCtx(t)

	for _, tc := range []struct {
		name string
		o    oauthtest.ExchangeOptions
		code string
	}{
		{"wrong verifier", oauthtest.ExchangeOptions{Verifier: strings.Repeat("w", 43)}, oauth.CodeInvalidGrant},
		{"redirect URI off by one character", oauthtest.ExchangeOptions{RedirectURI: other}, oauth.CodeInvalidGrant},
		{"redirect URI on another port", oauthtest.ExchangeOptions{RedirectURI: otherPort}, oauth.CodeInvalidGrant},
		{"another client id", oauthtest.ExchangeOptions{ClientID: "pbcl_somebodyelse"}, oauth.CodeInvalidGrant},
		{"a client id of nobody", oauthtest.ExchangeOptions{ClientID: "https://client.example/x.json"}, oauth.CodeInvalidGrant},
		{"another resource", oauthtest.ExchangeOptions{Resource: "https://other.example/mcp"}, oauth.CodeInvalidTarget},
	} {
		_, err := c.Exchange(ctx, a, tc.o)
		wantOAuthError(t, err, http.StatusBadRequest, tc.code)
		var oe *oauthtest.OAuthError
		if errors.As(err, &oe) && tc.code == oauth.CodeInvalidGrant && oe.Description != descGrantInvalid {
			t.Errorf("%s: description %q tells which step refused", tc.name, oe.Description)
		}
	}
	if row := codeRow(t, tb, a.Code); !row.Used.IsZero() {
		t.Fatal("a refusal of step 2 used the code")
	}
	if grants, _ := tb.store.ListGrants("alice"); len(grants) != 0 {
		t.Fatalf("a refusal made %d grants", len(grants))
	}
	// Nothing was revoked and the code still works with the right bindings.
	if _, err := c.Exchange(ctx, a, oauthtest.ExchangeOptions{}); err != nil {
		t.Fatalf("the exchange with the right bindings: %v", err)
	}
}

func TestToken_ExchangeWithoutRedirectURIOrResource(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	if _, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{OmitRedirectURI: true, OmitResource: true}); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
}

func TestToken_ExpiredCode(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	tb.clock.Advance(codeLife)
	_, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
}

func TestToken_CodeOfAFormerHolder(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.authorizeAs(t, c, "alice")
	tb.gh.Rename("alice", "alicia")
	tb.gh.AddUser("alice", 4)
	tb.authorizeAs(t, c, "alice")
	_, err := c.Exchange(testCtx(t), first, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
}

func TestToken_DeniedLoginKeepsTheCodeUnused(t *testing.T) {
	tb, denied := denyingBroker(t)
	c := tb.oauthClient(t)
	a := tb.pasteAs(t, c, "alice")
	denied.Store(true)
	_, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	if row := codeRow(t, tb, a.Code); !row.Used.IsZero() {
		t.Fatal("a denied exchange used the code")
	}
	if grants, _ := tb.store.ListGrants("alice"); len(grants) != 0 {
		t.Fatalf("a denied login got %d grants", len(grants))
	}
	denied.Store(false)
	tokens, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{})
	if err != nil {
		t.Fatalf("the exchange after the deny was lifted: %v", err)
	}
	if g := tb.grantOf(t, tokens.AccessToken); g.Method != "token" || g.Parent != identity.HashToken(tb.token(t, "alice")) {
		t.Errorf("a pasted token's grant = %+v: want the parent", g)
	}
}

func TestToken_CodeReuse(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	first := tb.exchanged(t, c, a)

	// Reuse with the right bindings: refused, and the grant is revoked.
	_, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	g, err := tb.store.GetGrant(tb.grantOf(t, first.tokens.AccessToken).ID)
	if err != nil || g.Revoked.IsZero() || g.RevokedReason != store.RevokedCodeReuse {
		t.Fatalf("grant = %+v, %v: want it revoked for code_reuse", g, err)
	}
	_, err = c.Refresh(testCtx(t), first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	events := tb.auditText(t)
	if want := `"event":"oauth_revoke","login":"alice","reason":"code_reuse","grant":"` + g.ID + `","client_id":"` + c.ClientID + `"`; !strings.Contains(events, want) {
		t.Errorf("no oauth_revoke row for code_reuse:\n%s", events)
	}
}

func TestToken_CodeReuseWithOtherBindingsRevokesNothing(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	first := tb.exchanged(t, c, a)
	ctx := testCtx(t)
	for _, o := range []oauthtest.ExchangeOptions{
		{Verifier: strings.Repeat("w", 43)},
		{ClientID: "pbcl_somebodyelse"},
	} {
		_, err := c.Exchange(ctx, a, o)
		wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	}
	if g := tb.grantOf(t, first.tokens.AccessToken); !g.Revoked.IsZero() {
		t.Fatalf("a thief without the bindings revoked the grant: %+v", g)
	}
	if _, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("the grant does not refresh any more: %v", err)
	}
}

func TestToken_RefreshRotation(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	grant := tb.grantOf(t, first.tokens.AccessToken)
	tb.clock.Advance(24 * time.Hour)

	next, err := c.Refresh(testCtx(t), first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if next.AccessToken == first.tokens.AccessToken || next.RefreshToken == first.tokens.RefreshToken ||
		next.ExpiresIn != 3600 || next.Scope != "bus" || next.TokenType != "Bearer" {
		t.Errorf("rotation = %+v", next)
	}
	if next.Header.Get("Pragma") != "no-cache" || next.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", next.Header)
	}
	moved, err := tb.store.GetGrant(grant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := tb.clock.Now().Add(refreshLife); !moved.Expires.Equal(want) {
		t.Errorf("grant expires %v, want %v: the rotation moves it", moved.Expires, want)
	}
	// The earlier access token stays live to its own expiry; the new pair works.
	if tok, _, err := tb.store.LookupFacadeToken(identity.HashToken(first.tokens.AccessToken)); err != nil || !tok.Revoked.IsZero() {
		t.Errorf("the earlier access token = %+v, %v", tok, err)
	}
	if _, err := c.Refresh(testCtx(t), next.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("the new refresh token: %v", err)
	}
}

func TestToken_TwoRefreshesOfOneTokenInsideTheGrace(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	ctx := testCtx(t)
	if _, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatal(err)
	}
	tb.clock.Advance(refreshGrace - time.Second)
	_, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	if g := tb.grantOf(t, first.tokens.AccessToken); !g.Revoked.IsZero() {
		t.Fatalf("a race inside the grace revoked the grant: %+v", g)
	}
	if strings.Contains(tb.auditText(t), "refresh_reuse") {
		t.Error("a refresh_reuse row for a race inside the grace")
	}
}

func TestToken_RotatedTokenAfterTheGraceRevokesTheFamily(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	ctx := testCtx(t)
	next, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatal(err)
	}
	tb.clock.Advance(refreshGrace)
	_, err = c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	g := tb.grantOf(t, next.AccessToken)
	if g.Revoked.IsZero() || g.RevokedReason != store.RevokedRefreshReuse {
		t.Fatalf("grant = %+v, want it revoked for refresh_reuse", g)
	}
	// The newest refresh token died with the family.
	_, err = c.Refresh(ctx, next.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	if want := `"event":"oauth_revoke","login":"alice","reason":"refresh_reuse","grant":"` + g.ID + `"`; !strings.Contains(tb.auditText(t), want) {
		t.Errorf("no oauth_revoke row for refresh_reuse:\n%s", tb.auditText(t))
	}
}

// TestToken_ReuseOfARefreshTokenPastTheRowBound: the thief of a refresh
// token that used it first and rotated the grant past keepRotated has had
// the stolen token's row deleted, and the client that presents it later
// still revokes the grant: the token carries its grant's family.
func TestToken_ReuseOfARefreshTokenPastTheRowBound(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	ctx := testCtx(t)
	grant := tb.grantOf(t, first.tokens.AccessToken)
	refresh := first.tokens.RefreshToken
	for range keepRotated + 1 {
		next, err := c.Refresh(ctx, refresh, oauthtest.RefreshOptions{})
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		refresh = next.RefreshToken
	}
	if _, _, err := tb.store.LookupFacadeToken(identity.HashToken(first.tokens.RefreshToken)); !errors.Is(err, store.ErrUnknownToken) {
		t.Fatalf("the first refresh token still has its row: %v", err)
	}
	_, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	g, err := tb.store.GetGrant(grant.ID)
	if err != nil || g.Revoked.IsZero() || g.RevokedReason != store.RevokedRefreshReuse {
		t.Fatalf("grant = %+v, %v, want it revoked for refresh_reuse", g, err)
	}
	_, err = c.Refresh(ctx, refresh, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	if want := `"event":"oauth_revoke","login":"alice","reason":"refresh_reuse","grant":"` + g.ID + `"`; !strings.Contains(tb.auditText(t), want) {
		t.Errorf("no oauth_revoke row for refresh_reuse:\n%s", tb.auditText(t))
	}
}

func TestRefreshFamily(t *testing.T) {
	family := strings.Repeat("A", 22)
	random := strings.Repeat("b", 43)
	for token, want := range map[string]bool{
		refreshPrefix + family + familySep + random:           true,
		refreshPrefix + family + familySep:                    true,
		refreshPrefix + random:                                false,
		refreshPrefix + family[:21] + familySep + random:      false,
		refreshPrefix + family + "A" + familySep + random:     false,
		refreshPrefix + "!" + family[1:] + familySep + random: false,
		accessPrefix + family + familySep + random:            false,
		family + familySep + random:                           false,
		"":                                                    false,
	} {
		got, ok := refreshFamily(token)
		if ok != want || (ok && got != family) {
			t.Errorf("refreshFamily(%q) = %q, %v, want %v", token, got, ok, want)
		}
	}
}

func TestToken_RefreshByAnotherClientRevokesNothing(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	ctx := testCtx(t)
	_, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{ClientID: "pbcl_somebodyelse"})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	_, err = c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{Resource: "https://other.example/mcp"})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidTarget)
	if g := tb.grantOf(t, first.tokens.AccessToken); !g.Revoked.IsZero() {
		t.Fatalf("a presenter that is not the client revoked the grant: %+v", g)
	}
	if _, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{Resource: tb.publicURL() + "/mcp"}); err != nil {
		t.Fatalf("the client's own refresh: %v", err)
	}
}

func TestToken_RefreshOfADeniedLoginChangesNothing(t *testing.T) {
	tb, denied := denyingBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.pasteAs(t, c, "alice"))
	ctx := testCtx(t)
	denied.Store(true)
	_, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	g := tb.grantOf(t, first.tokens.RefreshToken)
	if !g.Revoked.IsZero() {
		t.Fatalf("a deny revoked the grant: %+v", g)
	}
	if tok, _, _ := tb.store.LookupFacadeToken(identity.HashToken(first.tokens.RefreshToken)); !tok.Used.IsZero() {
		t.Fatal("a deny rotated the refresh token")
	}
	if strings.Contains(tb.auditText(t), "oauth_revoke") {
		t.Error("a deny wrote an oauth_revoke row")
	}
	denied.Store(false)
	if _, err := c.Refresh(ctx, first.tokens.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("the same refresh token after the deny was lifted: %v", err)
	}
}

func TestToken_RefreshTokenExpires(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	tb.clock.Advance(refreshLife)
	_, err := c.Refresh(testCtx(t), first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
}

func TestToken_TokenTTLCapsTheGrant(t *testing.T) {
	tb := githubBroker(t, withConfig(func(c *Config) { c.TokenTTL = 90 * time.Minute }))
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	tb.clock.Advance(time.Hour)
	next, err := c.Refresh(testCtx(t), first.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if next.ExpiresIn != 30*60 {
		t.Errorf("expires_in = %d, want 1800: the grant ends 90 minutes after its creation", next.ExpiresIn)
	}
	tb.clock.Advance(31 * time.Minute)
	_, err = c.Refresh(testCtx(t), next.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
}

// forgetClients deletes every client row, as an eviction would.
func forgetClients(t *testing.T, tb *testBroker) {
	t.Helper()
	db, err := sql.Open("sqlite", tb.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`DELETE FROM oauth_clients`); err != nil {
		t.Fatalf("delete clients: %v", err)
	}
}

func TestToken_NeverReadsTheClientsTable(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	forgetClients(t, tb)
	// The code was issued before the client row went, and it exchanges.
	first := tb.exchanged(t, c, a)
	forgetClients(t, tb)
	if _, err := tb.store.GetClient(c.ClientID); !errors.Is(err, store.ErrUnknownClient) {
		t.Fatalf("GetClient: %v, want the client gone", err)
	}
	if _, err := c.Refresh(testCtx(t), first.tokens.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("a client whose row is gone cannot refresh: %v", err)
	}
}

func TestToken_CIMDClientAfterItsDocumentWentStale(t *testing.T) {
	d := newDocumentServer(t)
	d.serveDocument(docFor, "no-store")
	tb := cimdBroker(t, d)
	id := idFor("/app.json")
	q := tb.authParams(id, registerRedirect)
	r, _ := tb.authorize(t, q)
	mustStatus(t, r, http.StatusOK)
	p := tb.onlyPending(t)

	// The document is fresh for five minutes, the sign-in is not done yet.
	tb.clock.Advance(6 * time.Minute)
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if got := tb.pasteOn(t, p, tb.token(t, "alice")); got.Status != statusApproved {
		t.Fatalf("entry = %+v", got)
	}
	approved := tb.entry(t, p)
	tb.clock.Advance(time.Minute)
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatal(err)
	}
	hits := d.hits.Load()

	r = tb.tokenPost(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {approved.Code}, "client_id": {id},
		"code_verifier": {authVerifier}, "redirect_uri": {registerRedirect},
	})
	mustStatus(t, r, http.StatusOK)
	if d.hits.Load() != hits {
		t.Error("the token endpoint fetched the client's document")
	}
	var got struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(r.body, &got); err != nil {
		t.Fatal(err)
	}
	if g := tb.grantOf(t, got.RefreshToken); g.ClientID != id || g.ClientName != "Doc Client" {
		t.Errorf("grant = %+v", g)
	}
	// The pending entry is spent: its page says so and shows no code.
	page := tb.waitPage(t, p)
	mustStatus(t, page, http.StatusOK)
	if e := tb.entry(t, p); e.Status != statusUsed || e.Code != "" {
		t.Errorf("entry = status %s, code kept: %v", e.Status, e.Code != "")
	}
	assertNoSecret(t, "the used page", string(page.body), approved.Code)
}

func TestToken_GrantCapSupersedesTheOldest(t *testing.T) {
	tb := githubBroker(t, withOption(func(s *Service) { s.maxGrants = 2 }))
	c := tb.oauthClient(t)
	var tokens []oauthtest.Tokens
	for range 3 {
		tokens = append(tokens, tb.exchanged(t, c, tb.authorizeAs(t, c, "alice")).tokens)
		tb.clock.Advance(time.Second)
	}
	first := tb.grantOf(t, tokens[0].RefreshToken)
	if first.Revoked.IsZero() || first.RevokedReason != store.RevokedSuperseded {
		t.Fatalf("the oldest grant = %+v, want it superseded", first)
	}
	if grants, _ := tb.store.ListGrants("alice"); len(grants) != 2 {
		t.Fatalf("%d live grants, want 2", len(grants))
	}
	_, err := c.Refresh(testCtx(t), tokens[0].RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	if want := `"event":"oauth_revoke","login":"alice","reason":"superseded","grant":"` + first.ID + `"`; !strings.Contains(tb.auditText(t), want) {
		t.Errorf("no oauth_revoke row for superseded:\n%s", tb.auditText(t))
	}
}

func TestToken_RequestShape(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")

	r := tb.send(t, http.MethodGet, "/oauth/token", nil, nil)
	wantTokenError(t, r, http.StatusMethodNotAllowed, oauth.CodeInvalidRequest)
	if r.header.Get("Allow") != http.MethodPost {
		t.Errorf("Allow = %q", r.header.Get("Allow"))
	}
	r = tb.send(t, http.MethodPost, "/oauth/token", map[string]string{"Content-Type": "application/json"}, []byte(`{}`))
	wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)
	r = tb.send(t, http.MethodPost, "/oauth/token", map[string]string{
		"Content-Type": formContentType, "Authorization": "Basic Zm9vOmJhcg==",
	}, []byte(codeForm(c.ClientID, a).Encode()))
	wantTokenError(t, r, http.StatusUnauthorized, oauth.CodeInvalidClient)
	if r.header.Get("WWW-Authenticate") != "Basic" {
		t.Errorf("WWW-Authenticate = %q", r.header.Get("WWW-Authenticate"))
	}
	r = tb.send(t, http.MethodPost, "/oauth/token", map[string]string{"Content-Type": formContentType}, []byte("%zz"))
	wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)
	r = tb.send(t, http.MethodPost, "/oauth/token", map[string]string{"Content-Type": formContentType},
		[]byte(strings.Repeat("a", formBodyLimit+1)))
	wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)

	for name, v := range map[string]struct {
		form   url.Values
		status int
		code   string
	}{
		"no grant type":   {url.Values{"client_id": {"x"}}, 400, oauth.CodeInvalidRequest},
		"unknown grant":   {url.Values{"grant_type": {"password"}, "client_id": {"x"}}, 400, oauth.CodeUnsupportedGrantType},
		"no verifier":     {url.Values{"grant_type": {"authorization_code"}, "code": {a.Code}, "client_id": {c.ClientID}}, 400, oauth.CodeInvalidRequest},
		"short verifier":  {url.Values{"grant_type": {"authorization_code"}, "code": {a.Code}, "client_id": {c.ClientID}, "code_verifier": {"short"}}, 400, oauth.CodeInvalidGrant},
		"repeated code":   {url.Values{"grant_type": {"authorization_code"}, "code": {a.Code, a.Code}, "client_id": {c.ClientID}, "code_verifier": {a.Verifier}}, 400, oauth.CodeInvalidRequest},
		"no refresh":      {url.Values{"grant_type": {"refresh_token"}, "client_id": {c.ClientID}}, 400, oauth.CodeInvalidRequest},
		"bad scope":       {url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {"x"}, "scope": {"a\"b"}}, 400, oauth.CodeInvalidScope},
		"unknown refresh": {url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"pbrt_nothing"}, "client_id": {"x"}}, 400, oauth.CodeInvalidGrant},
		"unknown code":    {url.Values{"grant_type": {"authorization_code"}, "code": {"pbac_nothing"}, "client_id": {"x"}, "code_verifier": {a.Verifier}}, 400, oauth.CodeInvalidGrant},
	} {
		t.Run(name, func(t *testing.T) { wantTokenError(t, tb.tokenPost(t, v.form), v.status, v.code) })
	}
	// None of that used the code.
	if _, err := c.Exchange(testCtx(t), a, oauthtest.ExchangeOptions{}); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
}

func TestToken_OffWithoutFacade(t *testing.T) {
	tb := newTestBroker(t)
	r := tb.tokenPost(t, url.Values{"grant_type": {"refresh_token"}})
	wantError(t, r, wire.CodeNotFound)
}

func TestToken_FailureLimit(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	bad := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"pbrt_nothing"}, "client_id": {"x"}}
	for i := range tokenFailureLimit - 1 {
		if r := tb.tokenPost(t, bad); r.status != http.StatusBadRequest {
			t.Fatalf("failure %d: status %d", i, r.status)
		}
	}
	// Successes do not use the budget up: each gives its token back.
	ctx := testCtx(t)
	refresh := first.tokens.RefreshToken
	for range 3 {
		next, err := c.Refresh(ctx, refresh, oauthtest.RefreshOptions{})
		if err != nil {
			t.Fatalf("Refresh with one token left: %v", err)
		}
		refresh = next.RefreshToken
	}
	wantTokenError(t, tb.tokenPost(t, bad), http.StatusBadRequest, oauth.CodeInvalidGrant)
	r := tb.tokenPost(t, bad)
	wantTokenError(t, r, http.StatusTooManyRequests, oauth.CodeTemporarilyUnavailable)
	if secs, err := strconv.Atoi(r.header.Get("Retry-After")); err != nil || secs < 1 {
		t.Errorf("Retry-After = %q", r.header.Get("Retry-After"))
	}
	// Even a good request waits for the budget.
	_, err := c.Refresh(ctx, refresh, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusTooManyRequests, oauth.CodeTemporarilyUnavailable)
	tb.clock.Advance(time.Minute)
	if _, err := c.Refresh(ctx, refresh, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("Refresh after the window: %v", err)
	}
}

func TestGrantUsable(t *testing.T) {
	tb, denied := denyingBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.pasteAs(t, c, "alice"))
	g := tb.grantOf(t, first.tokens.AccessToken)
	if err := tb.svc.grantUsable(g); err != nil {
		t.Fatalf("grantUsable of a good grant: %v", err)
	}

	denied.Store(true)
	wantError2(t, tb.svc.grantUsable(g), wire.CodeForbidden)
	denied.Store(false)

	other := g
	other.Resource = "https://other.example/mcp"
	wantError2(t, tb.svc.grantUsable(other), wire.CodeUnauthorized)
	other = g
	other.Subject = "somebody-else"
	wantError2(t, tb.svc.grantUsable(other), wire.CodeUnauthorized)
	other = g
	other.Parent = identity.HashToken("a token nobody has")
	wantError2(t, tb.svc.grantUsable(other), wire.CodeUnauthorized)
	other = g
	other.Provider = "github"
	wantError2(t, tb.svc.grantUsable(other), wire.CodeUnauthorized)

	// A token of the login that is revoked takes the pasted grant with it.
	if _, err := tb.store.RevokeToken(identity.HashToken(tb.token(t, "alice"))); err != nil {
		t.Fatal(err)
	}
	wantError2(t, tb.svc.grantUsable(g), wire.CodeUnauthorized)

	tb.clock.Advance(refreshLife)
	live, _ := tb.store.GetGrant(g.ID)
	wantError2(t, tb.svc.grantUsable(live), wire.CodeUnauthorized)

	off := newTestBroker(t)
	wantError2(t, off.svc.grantUsable(g), wire.CodeUnauthorized)
}

func wantError2(t *testing.T, err error, code string) {
	t.Helper()
	if !wire.IsCode(err, code) {
		t.Fatalf("error = %v, want %s", err, code)
	}
}

func TestToken_Secrets(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")
	var errorsSeen []string
	see := func(r reply) { errorsSeen = append(errorsSeen, string(r.body)+headerText(r.header)) }

	// Refusals carry no secret: each is sent with the secrets in play.
	bad := codeForm(c.ClientID, a)
	bad.Set("code_verifier", strings.Repeat("w", 43))
	see(tb.tokenPost(t, bad))
	bad = codeForm("pbcl_somebodyelse", a)
	see(tb.tokenPost(t, bad))
	see(tb.tokenPost(t, url.Values{"grant_type": {"authorization_code"}, "code": {a.Code}}))

	good := tb.tokenPost(t, codeForm(c.ClientID, a))
	mustStatus(t, good, http.StatusOK)
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(good.body, &tokens); err != nil {
		t.Fatal(err)
	}
	see(tb.tokenPost(t, codeForm(c.ClientID, a))) // reuse: revokes the grant
	see(tb.tokenPost(t, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}, "client_id": {c.ClientID},
	}))
	secrets := []string{a.Code, a.Verifier, tokens.AccessToken, tokens.RefreshToken}
	for i, text := range errorsSeen {
		assertNoSecret(t, "error answer "+strconv.Itoa(i), text, secrets...)
	}
	assertNoSecret(t, "log", tb.log.String(), secrets...)
	rows, err := tb.store.AuditRows()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		assertNoSecret(t, "audit row", string(row.Event), secrets...)
	}
	// The tokens are in the successful answer and nowhere else.
	assertNoSecret(t, "the successful answer's headers", headerText(good.header), secrets...)
}

func TestCheckAccount(t *testing.T) {
	tb, denied := denyingBroker(t)
	id := store.Identity{Login: "alice", Provider: identity.ProviderStatic, Subject: "alice"}
	if err := tb.svc.checkAccount(id); err != nil {
		t.Fatalf("checkAccount of an admitted login: %v", err)
	}
	id.Provider = identity.ProviderGitHub
	wantError2(t, tb.svc.checkAccount(id), wire.CodeUnauthorized)
	id.Provider = identity.ProviderStatic
	denied.Store(true)
	wantError2(t, tb.svc.checkAccount(id), wire.CodeForbidden)
}

func TestToken_GrantKeepsItsNewestRows(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	first := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	grant := tb.grantOf(t, first.tokens.AccessToken)
	refresh := first.tokens.RefreshToken
	for range keepRotated + 2 {
		tb.clock.Advance(time.Minute)
		next, err := c.Refresh(testCtx(t), refresh, oauthtest.RefreshOptions{})
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		refresh = next.RefreshToken
	}
	db, err := sql.Open("sqlite", tb.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	count := func(query string) int {
		t.Helper()
		var n int
		if err := db.QueryRow(query, grant.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// 13 access tokens and 12 rotated refresh tokens were issued; the
	// grant keeps the newest 10 of each and its current refresh token.
	if n := count(`SELECT count(*) FROM oauth_tokens WHERE grant_id = ? AND kind = 'refresh' AND used != 0`); n != 10 {
		t.Errorf("%d rotated refresh tokens kept, want 10", n)
	}
	if n := count(`SELECT count(*) FROM oauth_tokens WHERE grant_id = ? AND kind = 'refresh' AND used = 0`); n != 1 {
		t.Errorf("%d current refresh tokens, want 1", n)
	}
	if n := count(`SELECT count(*) FROM oauth_tokens WHERE grant_id = ? AND kind = 'access'`); n != 10 {
		t.Errorf("%d access tokens kept, want 10", n)
	}
}

// TestOAuthLimitsAreTheDocumentedOnes pins the fixed values of the facade
// that docs/wire-protocol.md section 18 states, so a change to one is a
// change to the specification too.
func TestOAuthLimitsAreTheDocumentedOnes(t *testing.T) {
	tests := []struct {
		name      string
		got, want any
	}{
		{"code life", codeLife, 5 * time.Minute},
		{"access token life", accessLife, time.Hour},
		{"refresh token life", refreshLife, 30 * 24 * time.Hour},
		{"refresh reuse grace", refreshGrace, 30 * time.Second},
		{"rotated refresh tokens kept", keepRotated, 10},
		{"access tokens kept", keepAccess, 10},
		{"live grants per login", maxGrantsPerLogin, 50},
		{"registered clients", maxDCRClients, 1000},
		{"cached metadata documents", maxCIMDDocuments, 256},
		{"pending authorizations", maxPending, 1000},
		{"pending authorization life", pendingLife, 15 * time.Minute},
		{"longest pending authorization", pendingMaxLife, 30 * time.Minute},
		{"failed pastes per sign-in", pasteFailureLimit, 5},
		{"failed pastes a minute", pasteBrokerLimit, 30},
		{"failed paste window", pasteBrokerWindow, time.Minute},
		{"registrations a minute", registerLimit, 30},
		{"registration window", registerWindow, time.Minute},
		{"pending authorizations a minute", authorizeLimit, 60},
		{"authorize window", authorizeWindow, time.Minute},
		{"metadata document fetches a minute", cimdFetchLimit, 30},
		{"metadata document fetch window", cimdFetchWindow, time.Minute},
		{"device starts a minute", deviceStartLimit, 30},
		{"device start window", deviceStartWindow, time.Minute},
		{"failed token requests a minute", tokenFailureLimit, 300},
		{"failed token request window", tokenFailureWindow, time.Minute},
		{"revocations a minute", revokeLimit, 300},
		{"revocation window", revokeWindow, time.Minute},
		{"metadata document fetch time", cimdFetchTimeout, 5 * time.Second},
		{"metadata document bytes", oauth.MaxDocumentBytes, 16 << 10},
		{"registration body bytes", oauth.MaxRegistrationBytes, 16 << 10},
		{"form body bytes (token, revoke, pages)", formBodyLimit, 8 << 10},
		{"device poll bound", devicePollTimeout, 30 * time.Second},
		{"redirect URIs per client", oauth.MaxRedirectURIs, 16},
		{"redirect URI bytes", oauth.MaxRedirectURIBytes, 512},
		{"state bytes", oauth.MaxStateBytes, 1024},
		{"cookie life in seconds", cookieMaxAge, 1800},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	svc := newTestBroker(t, withOAuth("")).svc
	if svc.maxClients != maxDCRClients {
		t.Errorf("the service caps clients at %d, want %d", svc.maxClients, maxDCRClients)
	}
	if svc.maxGrants != maxGrantsPerLogin {
		t.Errorf("the service keeps %d grants a login, want %d", svc.maxGrants, maxGrantsPerLogin)
	}
}

// refreshForm is the form of a refresh_token request.
func refreshForm(clientID, refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}
}

// holdHandOver takes the write side of the hand-over lock, as a hand-over
// does, until release is called or the test ends.
func (tb *testBroker) holdHandOver(t *testing.T) (release func()) {
	t.Helper()
	tb.svc.holders.Lock()
	var once sync.Once
	release = func() { once.Do(tb.svc.holders.Unlock) }
	t.Cleanup(release)
	return release
}

// TestToken_WaitsForAHandOver: the exchange and the refresh take the read
// side of the hand-over lock, so neither runs while a login changes hands.
func TestToken_WaitsForAHandOver(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	c := tb.oauthClient(t)
	a := tb.pasteAs(t, c, "alice")

	release := tb.holdHandOver(t)
	exchange := tb.goTokenPost(codeForm(c.ClientID, a))
	notYet(t, exchange, "the exchange")
	release()
	mustStatus(t, await(t, exchange, "the exchange"), http.StatusOK)

	in := tb.facadeSignIn(t)
	release = tb.holdHandOver(t)
	refresh := tb.goTokenPost(refreshForm(in.c.ClientID, in.tokens.RefreshToken))
	notYet(t, refresh, "the refresh")
	release()
	mustStatus(t, await(t, refresh, "the refresh"), http.StatusOK)
}

// TestToken_RacingExchangesAndRefreshes: two exchanges of one code give one
// grant (the other is refused, and as a reuse it revokes the grant), and two
// refreshes of one refresh token give one rotation, the other refused within
// the grace and nothing revoked.
func TestToken_RacingExchangesAndRefreshes(t *testing.T) {
	split := func(t *testing.T, chs ...<-chan answered) (ok []reply, refused int) {
		t.Helper()
		for i, ch := range chs {
			r := await(t, ch, "request "+string(rune('a'+i)))
			switch r.status {
			case http.StatusOK:
				ok = append(ok, r)
			case http.StatusBadRequest:
				wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidGrant)
				refused++
			default:
				t.Fatalf("status %d: %s", r.status, r.body)
			}
		}
		return ok, refused
	}

	t.Run("exchanges", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		c := tb.oauthClient(t)
		a := tb.pasteAs(t, c, "alice")
		form := codeForm(c.ClientID, a)
		ok, refused := split(t, tb.goTokenPost(form), tb.goTokenPost(form))
		if len(ok) != 1 || refused != 1 {
			t.Fatalf("%d exchanges answered tokens, %d refused, want one of each", len(ok), refused)
		}
		var n int
		if err := rawDB(t, tb).QueryRow(`SELECT count(*) FROM oauth_grants WHERE login = 'alice'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%d grants (%v), want one", n, err)
		}
	})
	t.Run("refreshes", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		in := tb.facadeSignIn(t)
		form := refreshForm(in.c.ClientID, in.tokens.RefreshToken)
		ok, refused := split(t, tb.goTokenPost(form), tb.goTokenPost(form))
		if len(ok) != 1 || refused != 1 {
			t.Fatalf("%d refreshes answered tokens, %d refused, want one of each", len(ok), refused)
		}
		var tokens tokenAnswer
		if err := json.Unmarshal(ok[0].body, &tokens); err != nil {
			t.Fatalf("the answer %s: %v", ok[0].body, err)
		}
		if g := tb.grantOf(t, tokens.AccessToken); !g.Revoked.IsZero() {
			t.Fatalf("the grant was revoked: %+v", g)
		}
		mustStatus(t, tb.mcpAs(t, tokens.AccessToken), http.StatusOK)
		if strings.Contains(tb.auditText(t), `"event":"oauth_revoke"`) {
			t.Errorf("a revocation was audited:\n%s", tb.auditText(t))
		}
	})
}
