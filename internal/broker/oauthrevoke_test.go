package broker

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// orgBroker is a GitHub broker that admits the members of example-org, with
// the re-check on, the facade on and the members alice and bob.
func orgBroker(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	opts = append([]brokerOption{
		withGitHub(orgPolicy), withOrgToken(testOrgToken), withOAuth(""),
	}, opts...)
	tb := newTestBroker(t, opts...)
	tb.gh.SetInterval(0)
	tb.gh.AddUser("alice", 1001, "example-org")
	tb.gh.AddUser("bob", 2002, "example-org")
	return tb
}

// oauthRevokesAfter returns the oauth_revoke events written after the first n
// events of the audit log.
func (tb *testBroker) oauthRevokesAfter(t *testing.T, n int) []string {
	t.Helper()
	var out []string
	for _, e := range tb.auditEvents(t)[n:] {
		if strings.Contains(e, `"event":"oauth_revoke"`) {
			out = append(out, e)
		}
	}
	return out
}

// wantRefused checks that a grant works no more: the next /mcp call is a 401
// and the next refresh is invalid_grant.
func (tb *testBroker) wantRefused(t *testing.T, in signedIn) {
	t.Helper()
	wantError(t, tb.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
	_, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
}

// wantWorks checks that a grant works: /mcp answers and a refresh succeeds,
// which rotates the refresh token, so the new tokens are returned.
func (tb *testBroker) wantWorks(t *testing.T, in signedIn) signedIn {
	t.Helper()
	mustStatus(t, tb.mcpAs(t, in.tokens.AccessToken), http.StatusOK)
	tokens, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	in.tokens = *tokens
	return in
}

func (tb *testBroker) revokePost(t *testing.T, v url.Values) reply {
	t.Helper()
	return tb.send(t, http.MethodPost, wire.PathOAuthRevoke,
		map[string]string{"Content-Type": formContentType}, []byte(v.Encode()))
}

func TestRevoke_Endpoint(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	other := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	before := len(tb.auditEvents(t))

	// An unknown token and another client's token answer 200 and revoke
	// nothing.
	mustStatus(t, tb.revokePost(t, url.Values{"token": {"pbat_unknown"}, "client_id": {in.c.ClientID}}), http.StatusOK)
	r := tb.revokePost(t, url.Values{"token": {in.tokens.RefreshToken}, "client_id": {other.c.ClientID}})
	mustStatus(t, r, http.StatusOK)
	if len(r.body) != 0 {
		t.Errorf("body = %q, want it empty", r.body)
	}
	if err := in.c.Revoke(testCtx(t), in.tokens.AccessToken, oauthtest.RevokeOptions{ClientID: "pbcl_nobody"}); err != nil {
		t.Fatalf("Revoke with an unknown client: %v", err)
	}
	if row, err := tb.store.GetGrant(grant.ID); err != nil || !row.Revoked.IsZero() {
		t.Fatalf("the grant after refused revocations: %+v, %v", row, err)
	}
	if got := tb.oauthRevokesAfter(t, before); len(got) != 0 {
		t.Fatalf("audit rows of refused revocations: %v", got)
	}
	tb.wantWorks(t, other)

	// The refresh token revokes the grant and its access tokens.
	if err := in.c.Revoke(testCtx(t), in.tokens.RefreshToken, oauthtest.RevokeOptions{Hint: "refresh_token"}); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	tb.wantRefused(t, in)
	row, err := tb.store.GetGrant(grant.ID)
	if err != nil || row.RevokedReason != store.RevokedClient {
		t.Fatalf("the grant after the revocation: %+v, %v", row, err)
	}
	want := `{"event":"oauth_revoke","login":"alice","reason":"client","grant":"` + grant.ID +
		`","client_id":"` + grant.ClientID + `"}`
	if got := tb.oauthRevokesAfter(t, before); !slices.Equal(got, []string{want}) {
		t.Errorf("audit = %v, want %v", got, want)
	}
	// Once more: still 200, nothing new in the audit log.
	if err := in.c.Revoke(testCtx(t), in.tokens.RefreshToken, oauthtest.RevokeOptions{}); err != nil {
		t.Fatalf("second Revoke: %v", err)
	}
	if got := tb.oauthRevokesAfter(t, before); len(got) != 1 {
		t.Errorf("audit after a second revocation = %v", got)
	}

	// The access token revokes a grant as well.
	again := tb.facadeSignIn(t)
	if err := again.c.Revoke(testCtx(t), again.tokens.AccessToken, oauthtest.RevokeOptions{}); err != nil {
		t.Fatalf("Revoke by the access token: %v", err)
	}
	tb.wantRefused(t, again)
}

func TestRevoke_Malformed(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	for _, v := range []url.Values{
		{"client_id": {in.c.ClientID}},
		{"token": {in.tokens.RefreshToken}},
		{"token": {in.tokens.RefreshToken, "x"}, "client_id": {in.c.ClientID}},
	} {
		wantTokenError(t, tb.revokePost(t, v), http.StatusBadRequest, oauth.CodeInvalidRequest)
	}
	r := tb.send(t, http.MethodPost, wire.PathOAuthRevoke, map[string]string{"Content-Type": "application/json"}, []byte(`{}`))
	wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidRequest)
	r = tb.get(t, wire.PathOAuthRevoke)
	mustStatus(t, r, http.StatusMethodNotAllowed)
	tb.wantWorks(t, in)

	off := newTestBroker(t)
	mustStatus(t, off.revokePost(t, url.Values{"token": {"x"}, "client_id": {"y"}}), http.StatusNotFound)
}

func TestRevoke_RateLimit(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	v := url.Values{"token": {"pbat_unknown"}, "client_id": {"pbcl_x"}}
	for i := range revokeLimit {
		if r := tb.revokePost(t, v); r.status != http.StatusOK {
			t.Fatalf("request %d: status %d", i, r.status)
		}
	}
	r := tb.revokePost(t, v)
	wantTokenError(t, r, http.StatusTooManyRequests, oauth.CodeTemporarilyUnavailable)
	if r.header.Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	tb.clock.Advance(revokeWindow)
	mustStatus(t, tb.revokePost(t, v), http.StatusOK)
}

func TestRevoke_Secrets(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	secrets := []string{in.tokens.AccessToken, in.tokens.RefreshToken}
	r := tb.revokePost(t, url.Values{"token": {in.tokens.RefreshToken}, "client_id": {in.c.ClientID}})
	assertNoSecret(t, "answer", string(r.body)+headerText(r.header), secrets...)
	r = tb.revokePost(t, url.Values{"token": {in.tokens.RefreshToken}})
	assertNoSecret(t, "error answer", string(r.body)+headerText(r.header), secrets...)
	assertNoSecret(t, "log", tb.log.String(), secrets...)
	for _, e := range tb.auditEvents(t) {
		assertNoSecret(t, "audit row", e, secrets...)
	}
}

// TestRevocation_LogoutOfThePastedToken: a logout of the login token a grant
// was pasted from ends the grant, with one audit row that counts them.
func TestRevocation_LogoutOfThePastedToken(t *testing.T) {
	tb := githubBroker(t)
	loginToken := tb.login(t, "alice")
	other := tb.login(t, "alice")
	c := tb.oauthClient(t)
	a, err := c.Authorize(testCtx(t), oauthtest.Paste(loginToken))
	if err != nil || a.Code == "" {
		t.Fatalf("Authorize: %v %+v", err, a)
	}
	pasted := tb.exchanged(t, c, a)
	signed := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	before := len(tb.auditEvents(t))

	mustStatus(t, tb.post(t, wire.PathLogout, loginToken, wire.Empty{}), http.StatusOK)
	tb.wantRefused(t, pasted)
	// A grant of a GitHub sign-in has no parent and a login token of the
	// same login that stays is not touched.
	tb.wantWorks(t, signed)
	mustStatus(t, tb.whoami(t, other), http.StatusOK)

	want := []string{`{"event":"oauth_revoke","login":"alice","reason":"logout","grants":1}`}
	if got := tb.oauthRevokesAfter(t, before); !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}
	if row, err := tb.store.GetGrant(tb.grantOf(t, pasted.tokens.RefreshToken).ID); err != nil || row.RevokedReason != store.RevokedLogout {
		t.Errorf("grant = %+v, %v", row, err)
	}
}

// TestRevocation_Recheck: the membership re-check ends the facade grants of
// the account that left, and an authorization code approved before it cannot
// be exchanged after it. Another account's grants are not touched.
func TestRevocation_Recheck(t *testing.T) {
	tb := orgBroker(t)
	ca := tb.oauthClient(t)
	aliceIn := tb.exchanged(t, ca, tb.authorizeAs(t, ca, "alice"))
	c := tb.oauthClient(t)
	bobIn := tb.exchanged(t, c, tb.authorizeAs(t, c, "bob"))
	c2 := tb.oauthClient(t)
	approved := tb.authorizeAs(t, c2, "bob") // approved, not exchanged yet
	before := len(tb.auditEvents(t))

	tb.gh.RemoveFromOrg("bob", "example-org")
	tb.clock.Advance(time.Minute)
	tb.recheck(t)

	tb.wantRefused(t, bobIn)
	_, err := c2.Exchange(testCtx(t), approved, oauthtest.ExchangeOptions{})
	wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
	tb.wantWorks(t, aliceIn)
	want := []string{`{"event":"oauth_revoke","login":"bob","reason":"left_org","grants":1}`}
	if got := tb.oauthRevokesAfter(t, before); !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}
	// The next re-check finds nothing to revoke and writes nothing more.
	n := len(tb.auditEvents(t))
	tb.recheck(t)
	if got := tb.auditEvents(t); len(got) != n {
		t.Errorf("the second re-check wrote %v", got[n:])
	}
}

// TestRevocation_RecheckRenamedAccount: a name that another account took
// does not keep the grants of the account that was admitted.
func TestRevocation_RecheckRenamedAccount(t *testing.T) {
	tb := orgBroker(t)
	c := tb.oauthClient(t)
	aliceIn := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	c2 := tb.oauthClient(t)
	bobIn := tb.exchanged(t, c2, tb.authorizeAs(t, c2, "bob"))

	tb.gh.Rename("bob", "bob-before")
	tb.gh.RemoveFromOrg("bob-before", "example-org")
	tb.gh.AddUser("bob", 2999, "example-org")
	tb.recheck(t)

	tb.wantRefused(t, bobIn)
	tb.wantWorks(t, aliceIn)

	// The account that holds the name now signs in and gets grants of its own,
	// which the next re-check confirms.
	c3 := tb.oauthClient(t)
	newBob := tb.exchanged(t, c3, tb.authorizeAs(t, c3, "bob"))
	tb.recheck(t)
	tb.wantWorks(t, newBob)
}

// TestRevocation_HandOver: a login that changes hands loses its grants with
// its tokens, and the audit row counts them.
func TestRevocation_HandOver(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	in := tb.exchanged(t, c, tb.authorizeAs(t, c, "alice"))
	grant := tb.grantOf(t, in.tokens.AccessToken)
	before := len(tb.auditEvents(t))

	tb.gh.Rename("alice", "alicia")
	tb.gh.AddUser("alice", 4)
	tb.login(t, "alice")

	tb.wantRefused(t, in)
	if _, err := tb.store.GetGrant(grant.ID); err == nil {
		t.Error("the grant of the former holder is still stored")
	}
	want := []string{`{"event":"oauth_revoke","login":"alice","reason":"subject_changed","grants":1}`}
	if got := tb.oauthRevokesAfter(t, before); !slices.Equal(got, want) {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

// TestRevocation_StaticTokenRemoved: a static token taken out of the
// configuration ends the grants pasted from it. The grant is refused at
// once and the sweeper revokes it, with an audit row.
func TestRevocation_StaticTokenRemoved(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	before := len(tb.auditEvents(t))
	again := newTestBroker(t, rebuiltFrom(tb), withStatic("bob"), withOAuth(tb.publicURL()))

	// The start that took the token out of the configuration revoked the
	// grant, with no sweep.
	wantError(t, again.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
	row, err := again.store.GetGrant(grant.ID)
	if err != nil || row.RevokedReason != store.RevokedParentGone {
		t.Fatalf("the grant after the start: %+v, %v", row, err)
	}
	want := `{"event":"oauth_revoke","login":"alice","reason":"parent_gone","grant":"` + grant.ID +
		`","client_id":"` + grant.ClientID + `"}`
	if got := again.oauthRevokesAfter(t, before); !slices.Equal(got, []string{want}) {
		t.Errorf("audit = %v, want %v", got, want)
	}
	// Nothing more to revoke at a sweep.
	again.sweep(t)
	if got := again.oauthRevokesAfter(t, before); len(got) != 1 {
		t.Errorf("audit after a sweep = %v", got)
	}
	// The token back in the configuration brings nothing back.
	restored := newTestBroker(t, rebuiltFrom(again), withStatic("alice", "bob"), withOAuth(tb.publicURL()))
	wantError(t, restored.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
	if row, err := restored.store.GetGrant(grant.ID); err != nil || row.RevokedReason != store.RevokedParentGone {
		t.Fatalf("the grant with its token back: %+v, %v", row, err)
	}
}

// TestRevocation_TemporaryRefusals: a policy that denies the login and a
// provider switch refuse every use, write nothing and revoke nothing, and
// the grant works again once they are lifted.
func TestRevocation_TemporaryRefusals(t *testing.T) {
	t.Run("policy deny", func(t *testing.T) {
		tb, denied := denyingBroker(t)
		in := tb.facadeSignIn(t)
		grant := tb.grantOf(t, in.tokens.AccessToken)
		before := tb.auditEvents(t)

		denied.Store(true)
		wantError(t, tb.mcpAs(t, in.tokens.AccessToken), wire.CodeForbidden)
		_, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
		wantOAuthError(t, err, http.StatusBadRequest, oauth.CodeInvalidGrant)
		tb.sweep(t)
		if row, err := tb.store.GetGrant(grant.ID); err != nil || !row.Revoked.IsZero() {
			t.Fatalf("the grant while denied: %+v, %v", row, err)
		}
		if got := tb.auditEvents(t); !slices.Equal(got, before) {
			t.Errorf("a refusal wrote audit rows: %v", got[len(before):])
		}

		denied.Store(false)
		tb.wantWorks(t, in)
	})
	t.Run("provider switch", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		in := tb.facadeSignIn(t)
		grant := tb.grantOf(t, in.tokens.AccessToken)
		before := tb.auditEvents(t)

		gh := newTestBroker(t, rebuiltFrom(tb),
			withGitHub(identity.Policy{AllowedUsers: []string{"alice"}}), withOAuth(tb.publicURL()))
		wantError(t, gh.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
		wantTokenError(t, gh.tokenPost(t, url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {in.tokens.RefreshToken}, "client_id": {in.c.ClientID},
		}), http.StatusBadRequest, oauth.CodeInvalidGrant)
		if row, err := gh.store.GetGrant(grant.ID); err != nil || !row.Revoked.IsZero() {
			t.Fatalf("the grant under another provider: %+v, %v", row, err)
		}
		if got := gh.auditEvents(t); !slices.Equal(got, before) {
			t.Errorf("a refusal wrote audit rows: %v", got[len(before):])
		}

		back := newTestBroker(t, rebuiltFrom(gh), withStatic("alice", "bob"), withOAuth(tb.publicURL()))
		mustStatus(t, back.mcpAs(t, in.tokens.AccessToken), http.StatusOK)
	})
}

// TestSweep_OAuthRows: a sweep removes the OAuth rows that ended.
func TestSweep_OAuthRows(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	tb.clock.Advance(refreshLife + 25*time.Hour)
	tb.sweep(t)
	if _, err := tb.store.GetGrant(grant.ID); err == nil {
		t.Error("an expired grant survived the sweep")
	}
	if !strings.Contains(tb.log.String(), "oauth sweep") {
		t.Errorf("the sweep of the OAuth rows was not logged:\n%s", tb.log.String())
	}
}

func TestDocumentCache_Prune(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var c documentCache
	c.prune(now) // nothing was ever stored
	c.put("https://a.example/c.json", oauth.ClientDocument{}, now.Add(time.Hour))
	c.put("https://b.example/c.json", oauth.ClientDocument{}, now.Add(-time.Second))
	c.put("https://c.example/c.json", oauth.ClientDocument{}, now.Add(2*time.Hour))
	c.prune(now)
	if c.has("https://b.example/c.json") || !c.has("https://a.example/c.json") || !c.has("https://c.example/c.json") {
		t.Errorf("entries after the prune: %v", c.entries)
	}
	if c.order.Len() != 2 || len(c.entries) != 2 {
		t.Errorf("order %d, entries %d, want 2", c.order.Len(), len(c.entries))
	}
	c.prune(now.Add(3 * time.Hour))
	if c.order.Len() != 0 || len(c.entries) != 0 {
		t.Errorf("order %d, entries %d, want none", c.order.Len(), len(c.entries))
	}
}
