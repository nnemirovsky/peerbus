package broker

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// recheckPolicy admits the groups eng and ops.
var recheckPolicy = identity.OIDCPolicy{AllowedGroups: []string{"eng", "ops"}}

// testStallLimit is the stall limit of the brokers of these tests.
const testStallLimit = 2 * time.Hour

// userClaims are the claims of an account of the fake issuer.
func userClaims(login string, groups ...string) oidcfake.Claims {
	return oidcfake.Claims{
		"preferred_username": login,
		"groups":             groups,
		"email":              login + "@example.org",
		"email_verified":     true,
	}
}

// recheckBroker is an OIDC broker with the facade on, whose accounts alice and
// bob are in the group eng, and a stall limit of two hours.
func recheckBroker(t *testing.T, fake []oidcfake.Option, opts ...brokerOption) *testBroker {
	t.Helper()
	all := append([]brokerOption{
		withOIDC(recheckPolicy, fake...), withOAuth(""), withKeepAlive(shortKeepAlive),
		withOption(func(s *Service) { s.stallLimit = testStallLimit }),
	}, opts...)
	tb := newTestBroker(t, all...)
	for _, name := range []string{"alice", "bob"} {
		tb.idp.SetClaims("sub-"+name, userClaims(name, "eng"))
	}
	return tb
}

// recheckRefresh runs one round of the OIDC re-check, which has to succeed.
func (tb *testBroker) recheckRefresh(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := tb.svc.RecheckRefresh(ctx); err != nil {
		t.Fatalf("RecheckRefresh: %v", err)
	}
}

// refreshOf returns the stored refresh token of a login.
func (tb *testBroker) refreshOf(t *testing.T, login string) store.RefreshRow {
	t.Helper()
	for _, row := range tb.refreshRows(t) {
		if row.Login == login {
			return row
		}
	}
	t.Fatalf("no stored refresh token for %s", login)
	return store.RefreshRow{}
}

// hasRefresh reports whether a login has a stored refresh token.
func (tb *testBroker) hasRefresh(t *testing.T, login string) bool {
	t.Helper()
	return slices.ContainsFunc(tb.refreshRows(t), func(r store.RefreshRow) bool { return r.Login == login })
}

// plainRefresh opens a stored refresh token.
func (tb *testBroker) plainRefresh(t *testing.T, row store.RefreshRow) string {
	t.Helper()
	plain, err := tb.svc.openRefresh(row)
	if err != nil {
		t.Fatalf("openRefresh: %v", err)
	}
	return plain
}

// tokenRequests returns the number of requests the issuer's token endpoint got.
func (tb *testBroker) issuerTokenRequests() int { return tb.idp.Requests(oidcfake.EndpointToken) }

// warned counts the log lines that hold text.
func (tb *testBroker) warned(text string) int {
	return strings.Count(tb.log.String(), text)
}

// auditAfter returns the audit events written after the first n.
func (tb *testBroker) auditAfter(t *testing.T, n int) []string {
	t.Helper()
	return tb.auditEvents(t)[n:]
}

// wantRevoked checks that the login's token no longer works, that it has no
// stored refresh token, and that the audit log recorded the reason.
func (tb *testBroker) wantRevoked(t *testing.T, login, token, reason string, auditBefore int) {
	t.Helper()
	wantError(t, tb.whoami(t, token), wire.CodeUnauthorized)
	if tb.hasRefresh(t, login) {
		t.Errorf("%s still has a stored refresh token", login)
	}
	want := `{"event":"token_revoke","login":"` + login + `","reason":"` + reason + `"}`
	if got := tb.auditAfter(t, auditBefore); !slices.Contains(got, want) {
		t.Errorf("audit = %v, want %s", got, want)
	}
}

// wantKept checks that a login's token works and its refresh token is stored.
func (tb *testBroker) wantKept(t *testing.T, login, token string) {
	t.Helper()
	mustStatus(t, tb.whoami(t, token), http.StatusOK)
	if !tb.hasRefresh(t, login) {
		t.Errorf("%s lost its stored refresh token", login)
	}
}

// grantOfLogin makes a facade grant of a logged-in account by pasting its
// token.
func (tb *testBroker) grantOfLogin(t *testing.T, login string) signedIn {
	t.Helper()
	c := tb.oauthClient(t)
	return tb.exchanged(t, c, tb.pasteAs(t, c, login))
}

// wantGrantAlive checks that a facade grant still works after the clock moved
// past its access token: a refresh succeeds and /mcp takes the new token.
func (tb *testBroker) wantGrantAlive(t *testing.T, in signedIn) {
	t.Helper()
	tokens, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	mustStatus(t, tb.mcpAs(t, tokens.AccessToken), http.StatusOK)
}

// TestRecheck_ConfirmedKeepsEverythingAndMovesViaAndCheckedAt: an account
// the issuer still vouches for keeps its tokens, grants and refresh token,
// and its admission path and check time follow the answer.
func TestRecheck_ConfirmedKeepsEverythingAndMovesViaAndCheckedAt(t *testing.T) {
	tb := recheckBroker(t, nil)
	alice, bob := tb.oidcToken(t, "alice"), tb.oidcToken(t, "bob")
	in := tb.grantOfLogin(t, "alice")
	if via := tb.identityOf(t, "alice").Via; via != "group:eng" {
		t.Fatalf("alice was admitted via %q", via)
	}
	before := tb.refreshOf(t, "alice")
	auditBefore := len(tb.auditEvents(t))

	tb.idp.SetClaims("sub-alice", userClaims("alice", "ops"))
	tb.clock.Advance(time.Hour)
	checked := tb.clock.Now()
	tb.recheckRefresh(t)

	tb.wantKept(t, "alice", alice)
	tb.wantKept(t, "bob", bob)
	tb.wantGrantAlive(t, in)
	id := tb.identityOf(t, "alice")
	if id.Via != "group:ops" || !id.CheckedAt.Equal(checked) {
		t.Errorf("alice = via %q checked %s, want group:ops at %s", id.Via, id.CheckedAt, checked)
	}
	if got := tb.identityOf(t, "bob"); got.Via != "group:eng" || !got.CheckedAt.Equal(checked) {
		t.Errorf("bob = via %q checked %s, want group:eng at %s", got.Via, got.CheckedAt, checked)
	}
	row := tb.refreshOf(t, "alice")
	if row.ID != before.ID || !row.Refreshed.Equal(checked) || row.State != store.RefreshNormal {
		t.Errorf("row = %+v, want generation %s, refreshed %s, normal", row, before.ID, checked)
	}
	if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
		t.Errorf("audit = %v, want nothing", got)
	}
}

// TestRecheck_RotationStoresTheNewGenerationAndTheNextRoundUsesIt.
func TestRecheck_RotationStoresTheNewGenerationAndTheNextRoundUsesIt(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation()})
	token := tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	first := tb.refreshOf(t, "alice")
	firstPlain := tb.plainRefresh(t, first)

	var generations []string
	var plains []string
	for range 3 {
		tb.clock.Advance(time.Minute)
		tb.recheckRefresh(t)
		row := tb.refreshOf(t, "alice")
		generations = append(generations, row.ID)
		plains = append(plains, tb.plainRefresh(t, row))
		tb.wantKept(t, "alice", token)
	}
	all := append([]string{first.ID}, generations...)
	slices.Sort(all)
	if len(slices.Compact(all)) != 4 {
		t.Errorf("generations = %v, want every round to store a new one", all)
	}
	allPlain := append([]string{firstPlain}, plains...)
	slices.Sort(allPlain)
	if len(slices.Compact(allPlain)) != 4 {
		t.Error("the refresh token did not rotate every round")
	}
	if got := tb.warned("tokens revoked"); got != 0 {
		t.Errorf("a login was revoked %d times", got)
	}
	assertNoSecret(t, "the log", tb.log.String(), append(plains, firstPlain)...)
	assertNoSecret(t, "the audit log", strings.Join(tb.auditEvents(t), "\n"), append(plains, firstPlain)...)
}

// TestRecheck_UndecidedAnswerStillStoresTheRotatedToken: the first answer
// leaves the groups claim out, so it decides nothing, and the issuer has
// rotated the token all the same. The new generation is stored with the
// stored via and check time, and the next round, with the claim back, confirms
// instead of meeting invalid_grant.
func TestRecheck_UndecidedAnswerStillStoresTheRotatedToken(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation(), oidcfake.WithoutUserinfo()})
	token := tb.oidcToken(t, "alice")
	loggedIn := tb.clock.Now()
	first := tb.refreshOf(t, "alice")
	auditBefore := len(tb.auditEvents(t))

	tb.clock.Advance(time.Hour)
	tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { delete(*c, "groups") })
	tb.recheckRefresh(t)

	row := tb.refreshOf(t, "alice")
	if row.ID == first.ID || row.State != store.RefreshNormal {
		t.Errorf("row = %+v, want a new generation in the normal state", row)
	}
	id := tb.identityOf(t, "alice")
	if id.Via != "group:eng" || !id.CheckedAt.Equal(loggedIn) {
		t.Errorf("alice = via %q checked %s, want the stored via and the time of the login %s", id.Via, id.CheckedAt, loggedIn)
	}
	tb.wantKept(t, "alice", token)
	if n := tb.warned("an answer decided nothing"); n != 1 {
		t.Errorf("%d warnings, want one:\n%s", n, tb.log.String())
	}

	tb.clock.Advance(time.Hour)
	tb.recheckRefresh(t)
	tb.wantKept(t, "alice", token)
	if got := tb.identityOf(t, "alice").CheckedAt; !got.Equal(tb.clock.Now()) {
		t.Errorf("checked_at = %s, want the second round %s", got, tb.clock.Now())
	}
	if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
		t.Errorf("audit = %v, want nothing", got)
	}
}

// TestRecheck_LostAnswerStallsAndEndsAfterTheLimit walks the whole stall: a
// refresh answer is lost on an issuer that rotates, the next round meets
// invalid_grant and stalls the row without revoking, later rounds skip it
// with a warning, nothing ends inside the limit, and past it the login ends
// as recheck_stalled with its name still held.
func TestRecheck_LostAnswerStallsAndEndsAfterTheLimit(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation()})
	token := tb.oidcToken(t, "alice")
	bob := tb.oidcToken(t, "bob")
	in := tb.grantOfLogin(t, "alice")
	first := tb.refreshOf(t, "alice")
	auditBefore := len(tb.auditEvents(t))

	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	row := tb.refreshOf(t, "alice")
	if row.State != store.RefreshUnanswered || row.ID == "" {
		t.Fatalf("after a lost answer the row is %+v, want unanswered", row)
	}
	tb.wantKept(t, "alice", token)
	tb.wantKept(t, "bob", bob)

	// The issuer rotated the token we never saw: invalid_grant on an
	// unanswered row stalls it.
	tb.clock.Advance(time.Minute)
	stalledAt := tb.clock.Now()
	tb.recheckRefresh(t)
	row = tb.refreshOf(t, "alice")
	if row.State != store.RefreshStalled || !row.StateAt.Equal(stalledAt) || row.ID != first.ID {
		t.Fatalf("row = %+v, want stalled at %s with the first generation", row, stalledAt)
	}
	tb.wantKept(t, "alice", token)
	if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
		t.Fatalf("a stall wrote %v", got)
	}
	if n := tb.warned("the refresh answer of a login was lost"); n != 1 {
		t.Errorf("%d stall warnings, want one: %s", n, tb.log.String())
	}

	// Inside the limit the row is skipped with a warning, and alice's access
	// works.
	requests := tb.issuerTokenRequests()
	tb.clock.Advance(time.Hour)
	tb.recheckRefresh(t)
	if got := tb.issuerTokenRequests(); got != requests+1 { // bob's
		t.Errorf("token requests = %d, want only bob's (%d)", got, requests+1)
	}
	if n := tb.warned("the refresh answer of a login was lost"); n != 2 {
		t.Errorf("%d stall warnings after the second round, want two", n)
	}
	if !strings.Contains(tb.log.String(), "login=alice") {
		t.Errorf("the warning does not name the login:\n%s", tb.log.String())
	}
	tb.wantKept(t, "alice", token)
	tb.wantGrantAlive(t, in)

	// A look from the operator's side: the row says so.
	if got := tb.refreshOf(t, "alice"); got.State != store.RefreshStalled || !got.StateAt.Equal(stalledAt) {
		t.Errorf("row = %+v", got)
	}

	// Past the limit it ends.
	tb.clock.Advance(testStallLimit)
	tb.recheckRefresh(t)
	tb.wantRevoked(t, "alice", token, "recheck_stalled", auditBefore)
	tb.wantRefused(t, in)
	if got := tb.auditAfter(t, auditBefore); !slices.Contains(got,
		`{"event":"oauth_revoke","login":"alice","reason":"recheck_stalled","grants":1}`) {
		t.Errorf("audit = %v, want the grant revocation", got)
	}
	tb.wantKept(t, "bob", bob)

	// The name is not released: another account that claims it is refused,
	// and alice herself logs in again.
	tb.idp.AddUser("sub-mallory", userClaims("alice", "eng"))
	wantError(t, tb.oidcLoginSub(t, "sub-mallory"), wire.CodeNotAllowed)
	if got := tb.identityOf(t, "alice").Subject; got != tb.idp.URL()+"#sub-alice" {
		t.Errorf("alice's name is held by %s", got)
	}
	tb.oidcToken(t, "alice")
	mustStatus(t, tb.whoami(t, tb.tokens["alice"]), http.StatusOK)
}

// TestRecheck_LoginInsideTheStallWindow: a new login writes a fresh row, which
// clears the stall, and the end of the old window does not touch it.
func TestRecheck_LoginInsideTheStallWindow(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation()})
	tb.oidcToken(t, "alice")
	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	if got := tb.refreshOf(t, "alice").State; got != store.RefreshStalled {
		t.Fatalf("state = %q, want stalled", got)
	}

	tb.clock.Advance(time.Hour)
	fresh := tb.oidcToken(t, "alice")
	row := tb.refreshOf(t, "alice")
	if row.State != store.RefreshNormal || !row.StateAt.IsZero() {
		t.Fatalf("row after the new login = %+v, want the normal state", row)
	}
	auditBefore := len(tb.auditEvents(t))

	tb.clock.Advance(testStallLimit)
	tb.recheckRefresh(t)
	tb.wantKept(t, "alice", fresh)
	if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
		t.Errorf("audit = %v, want nothing", got)
	}
}

// TestRecheck_LostAnswerWithoutRotationIsClearedByTheNext200: an issuer that
// keeps its refresh token valid never answers invalid_grant for a lost
// answer, and the next 200 clears the unanswered state.
func TestRecheck_LostAnswerWithoutRotationIsClearedByTheNext200(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	if got := tb.refreshOf(t, "alice").State; got != store.RefreshUnanswered {
		t.Fatalf("state = %q, want unanswered", got)
	}
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	row := tb.refreshOf(t, "alice")
	if row.State != store.RefreshNormal || !row.StateAt.IsZero() {
		t.Errorf("row = %+v, want the normal state", row)
	}
	tb.wantKept(t, "alice", token)
}

// TestRecheck_ANonJSONAnswerKeepsTheLostAnswer: a 200 whose body is no JSON
// object (a page in front of the issuer) is not the issuer's answer to the
// token presented, so an unanswered row stays unanswered.
func TestRecheck_ANonJSONAnswerKeepsTheLostAnswer(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	before := tb.refreshOf(t, "alice")
	if before.State != store.RefreshUnanswered {
		t.Fatalf("state = %q, want unanswered", before.State)
	}
	tb.clock.Advance(time.Minute)
	tb.idp.NextTokenAnswer(http.StatusOK, `<html>sign in</html>`)
	tb.recheckRefresh(t)
	if row := tb.refreshOf(t, "alice"); row.State != store.RefreshUnanswered || !row.StateAt.Equal(before.StateAt) || row.ID != before.ID {
		t.Errorf("row = %+v, want it unanswered as before (%+v)", row, before)
	}
	tb.wantKept(t, "alice", token)
}

// TestRecheck_UndecidedAnswerClearsTheLostAnswer: a 200 that decides nothing
// and carries no rotated token still is the issuer's answer, so it clears
// unanswered and revokes nothing; an invalid_grant after it then revokes as
// issuer_refused at once instead of stalling the row for the stall limit.
func TestRecheck_UndecidedAnswerClearsTheLostAnswer(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithoutUserinfo()})
	token := tb.oidcToken(t, "alice")
	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	if got := tb.refreshOf(t, "alice").State; got != store.RefreshUnanswered {
		t.Fatalf("state = %q, want unanswered", got)
	}
	auditBefore := len(tb.auditEvents(t))

	tb.clock.Advance(time.Minute)
	tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { delete(*c, "groups") })
	tb.recheckRefresh(t)
	if row := tb.refreshOf(t, "alice"); row.State != store.RefreshNormal || !row.StateAt.IsZero() {
		t.Fatalf("row after an undecided 200 = %+v, want the normal state", row)
	}
	tb.wantKept(t, "alice", token)
	if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
		t.Fatalf("an undecided answer wrote %v", got)
	}

	tb.idp.Disable("sub-alice")
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.wantRevoked(t, "alice", token, "issuer_refused", auditBefore)
}

// TestRecheck_IssuerRefusedReleasesNoName: a refusal of the token on a row
// that was answered revokes (issuer_refused) and keeps the name held.
func TestRecheck_IssuerRefusedReleasesNoName(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.idp.AddUser("sub-mallory", userClaims("alice", "eng"))
	auditBefore := len(tb.auditEvents(t))

	tb.idp.Disable("sub-alice")
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.wantRevoked(t, "alice", token, "issuer_refused", auditBefore)
	if !strings.Contains(tb.log.String(), "reason=issuer_refused") {
		t.Errorf("log has no revocation line:\n%s", tb.log.String())
	}
	// issuer_refused keeps the name held.
	wantError(t, tb.oidcLoginSub(t, "sub-mallory"), wire.CodeNotAllowed)
}

// TestRecheck_AccountChangedReleasesTheName: the issuer names the account
// differently now, which is the rename case, so another account can take the
// login name.
func TestRecheck_AccountChangedReleasesTheName(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.idp.AddUser("sub-mallory", userClaims("alice", "eng"))
	wantError(t, tb.oidcLoginSub(t, "sub-mallory"), wire.CodeNotAllowed)
	auditBefore := len(tb.auditEvents(t))

	tb.idp.Rename("sub-alice", "alicia")
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.wantRevoked(t, "alice", token, "account_changed", auditBefore)

	r := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-mallory"))
	if r.Status != wire.DeviceStatusOK || r.Login != "alice" {
		t.Fatalf("login of the newcomer = %+v, want it to take the released name", r)
	}
	if got := tb.identityOf(t, "alice").Subject; got != tb.idp.URL()+"#sub-mallory" {
		t.Errorf("the name is held by %s", got)
	}
}

// TestRecheck_Verdicts: each answer that revokes does it for its reason, and
// leaves the other account alone.
func TestRecheck_Verdicts(t *testing.T) {
	pinned := identity.OIDCPolicy{AllowedGroups: []string{"eng"}, Required: map[string]string{"tenant": "t1"}}
	tests := []struct {
		name   string
		policy identity.OIDCPolicy
		change func(tb *testBroker)
		reason string
	}{
		{"another sub", recheckPolicy, func(tb *testBroker) {
			tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["sub"] = "sub-someone-else" })
		}, "account_changed"},
		{"a renamed login", recheckPolicy, func(tb *testBroker) { tb.idp.Rename("sub-alice", "alicia") }, "account_changed"},
		{"a removed group", recheckPolicy, func(tb *testBroker) {
			tb.idp.SetClaims("sub-alice", userClaims("alice", "sales"))
		}, "policy_denied"},
		{"a changed pin", pinned, func(tb *testBroker) {
			c := userClaims("alice", "eng")
			c["tenant"] = "t2"
			tb.idp.SetClaims("sub-alice", c)
		}, "policy_denied"},
		{"the issuer refuses the token", recheckPolicy, func(tb *testBroker) { tb.idp.Disable("sub-alice") }, "issuer_refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withOIDC(tt.policy), withOAuth(""), withKeepAlive(shortKeepAlive))
			for _, name := range []string{"alice", "bob"} {
				c := userClaims(name, "eng")
				c["tenant"] = "t1"
				tb.idp.SetClaims("sub-"+name, c)
			}
			alice, bob := tb.oidcToken(t, "alice"), tb.oidcToken(t, "bob")
			in := tb.grantOfLogin(t, "alice")
			auditBefore := len(tb.auditEvents(t))

			tt.change(tb)
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)

			tb.wantRevoked(t, "alice", alice, tt.reason, auditBefore)
			tb.wantRefused(t, in)
			tb.wantKept(t, "bob", bob)
			want := `{"event":"oauth_revoke","login":"alice","reason":"` + tt.reason + `","grants":1}`
			if got := tb.auditAfter(t, auditBefore); !slices.Contains(got, want) {
				t.Errorf("audit = %v, want %s", got, want)
			}
		})
	}
}

// noGroups are the claims of a user in no group at an issuer that leaves the
// groups claim out then.
func noGroups(login string) oidcfake.Claims {
	c := userClaims(login, "eng")
	delete(c, "groups")
	return c
}

// TestRecheck_LeavingTheLastGroupRevokes: once a re-check answer about a login
// carried the groups claim, an answer without it is an account in no group.
func TestRecheck_LeavingTheLastGroupRevokes(t *testing.T) {
	for name, fake := range map[string][]oidcfake.Option{
		"claims in the ID token":     nil,
		"no userinfo endpoint":       {oidcfake.WithoutUserinfo()},
		"groups from userinfo":       {oidcfake.WithIDTokenClaims("preferred_username")},
		"no ID token on a refresh":   {oidcfake.WithoutIDTokenOnRefresh()},
		"rotation of refresh tokens": {oidcfake.WithRefreshRotation()},
	} {
		t.Run(name, func(t *testing.T) {
			tb := recheckBroker(t, fake)
			alice, bob := tb.oidcToken(t, "alice"), tb.oidcToken(t, "bob")
			auditBefore := len(tb.auditEvents(t))
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)
			tb.wantKept(t, "alice", alice)

			tb.idp.SetClaims("sub-alice", noGroups("alice"))
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)
			tb.wantRevoked(t, "alice", alice, "policy_denied", auditBefore)
			tb.wantKept(t, "bob", bob)
		})
	}
}

// TestRecheck_AnAbsentGroupsClaimThatProvesNothing: an answer without the
// groups claim revokes nothing when no re-check of this login ever carried
// it, when the userinfo answer that may hold it was not read, and when the
// issuer gives it as a reference.
func TestRecheck_AnAbsentGroupsClaimThatProvesNothing(t *testing.T) {
	twoRounds := func(t *testing.T, tb *testBroker, token string) {
		t.Helper()
		for range 2 {
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)
			tb.wantKept(t, "alice", token)
		}
	}
	reference := func() oidcfake.Claims {
		c := noGroups("alice")
		c["_claim_names"] = map[string]string{"groups": "src1"}
		return c
	}

	t.Run("never sent on a refresh", func(t *testing.T) {
		tb := recheckBroker(t, nil)
		alice := tb.oidcToken(t, "alice")
		tb.idp.SetClaims("sub-alice", noGroups("alice"))
		twoRounds(t, tb, alice)
	})
	t.Run("a login again starts over", func(t *testing.T) {
		tb := recheckBroker(t, nil)
		tb.oidcToken(t, "alice")
		tb.clock.Advance(time.Minute)
		tb.recheckRefresh(t)
		alice := tb.oidcToken(t, "alice")
		tb.idp.SetClaims("sub-alice", noGroups("alice"))
		twoRounds(t, tb, alice)
	})
	t.Run("a userinfo answer of another sub", func(t *testing.T) {
		tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithIDTokenClaims("preferred_username")})
		alice := tb.oidcToken(t, "alice")
		tb.clock.Advance(time.Minute)
		tb.recheckRefresh(t)
		tb.idp.SetUserinfoSub("sub-other")
		twoRounds(t, tb, alice)
	})
	for name, fake := range map[string][]oidcfake.Option{
		"a reference in the ID token": {oidcfake.WithoutUserinfo()},
		"a reference in userinfo":     {oidcfake.WithIDTokenClaims("preferred_username")},
		"a reference, no ID token":    {oidcfake.WithoutIDTokenOnRefresh()},
	} {
		t.Run(name, func(t *testing.T) {
			tb := recheckBroker(t, fake)
			alice := tb.oidcToken(t, "alice")
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)
			tb.idp.SetClaims("sub-alice", reference())
			twoRounds(t, tb, alice)
		})
	}
}

// TestRecheck_DisableEndsEveryWayIn: after the issuer refuses the token, the
// next /v2 call, the open stream, /mcp and the webhook worker of the login
// all stop.
func TestRecheck_DisableEndsEveryWayIn(t *testing.T) {
	tb := recheckBroker(t, nil, withLoopbackWebhooks(), withFastBackoff())
	alice := tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "alice", "laptop")
	stream := tb.attach(t, alice, "desk")
	stream.backlog(t)
	rcv := newReceiver(t)
	decodeReply[wire.WebhookReply](t, tb.setHook(t, alice, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() }))
	in := tb.grantOfLogin(t, "alice")
	tb.runBackground(t)
	mustStatus(t, tb.mcpAs(t, in.tokens.AccessToken), http.StatusOK)

	tb.idp.Disable("sub-alice")
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)

	wantError(t, tb.whoami(t, alice), wire.CodeUnauthorized)
	_ = stream.errorEvent(t, wire.CodeUnauthorized)
	tb.wantRefused(t, in)
	waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
}

// TestRecheck_UndecidedAnswersRevokeNothing: an absent claim, an outage, a
// rate limit, a refused client, a token that fails validation and an unknown
// key each revoke nothing and warn once per round.
func TestRecheck_UndecidedAnswersRevokeNothing(t *testing.T) {
	tests := []struct {
		name  string
		fake  []oidcfake.Option
		cause func(tb *testBroker)
	}{
		{"an absent claim", []oidcfake.Option{oidcfake.WithoutUserinfo()}, func(tb *testBroker) {
			tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { delete(*c, "groups") })
		}},
		{"an outage", nil, func(tb *testBroker) { tb.idp.Outage(http.StatusServiceUnavailable) }},
		{"a rate limit", nil, func(tb *testBroker) { tb.idp.NextTokenAnswer(http.StatusTooManyRequests, `{"error":"slow_down"}`) }},
		{"a refused client", nil, func(tb *testBroker) { tb.idp.NextTokenAnswer(http.StatusUnauthorized, `{"error":"invalid_client"}`) }},
		{"an invalid scope", nil, func(tb *testBroker) { tb.idp.NextTokenAnswer(http.StatusBadRequest, `{"error":"invalid_scope"}`) }},
		{"a token that fails validation", nil, func(tb *testBroker) {
			tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["aud"] = "another-client" })
		}},
		{"an unknown key", nil, func(tb *testBroker) {
			tb.idp.NextIDToken(func(_ *oidcfake.Claims, h *oidcfake.Header) { (*h)["kid"] = "no-such-key" })
		}},
		{"an answer that is not JSON", nil, func(tb *testBroker) { tb.idp.NextTokenAnswer(http.StatusOK, `not json`) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := recheckBroker(t, tt.fake)
			alice, bob := tb.oidcToken(t, "alice"), tb.oidcToken(t, "bob")
			loggedIn := tb.clock.Now()
			auditBefore := len(tb.auditEvents(t))

			tb.clock.Advance(time.Minute)
			tt.cause(tb)
			tb.recheckRefresh(t)

			tb.wantKept(t, "alice", alice)
			tb.wantKept(t, "bob", bob)
			if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
				t.Errorf("audit = %v, want nothing", got)
			}
			if n := tb.warned("an answer decided nothing"); n != 1 {
				t.Errorf("%d warnings, want one per round:\n%s", n, tb.log.String())
			}
			if got := tb.identityOf(t, "bob").CheckedAt; tt.name == "an outage" && !got.Equal(loggedIn) {
				t.Errorf("bob was checked at %s although the issuer was down", got)
			}
			for _, row := range tb.refreshRows(t) {
				if row.State != store.RefreshNormal {
					t.Errorf("%s is in the state %q after an answer that decided nothing", row.Login, row.State)
				}
			}

			// The issuer comes back and the next round confirms both.
			tb.idp.Heal()
			tb.clock.Advance(time.Minute)
			tb.recheckRefresh(t)
			for _, login := range []string{"alice", "bob"} {
				if got := tb.identityOf(t, login).CheckedAt; !got.Equal(tb.clock.Now()) {
					t.Errorf("%s was checked at %s, want %s", login, got, tb.clock.Now())
				}
			}
		})
	}
}

// TestRecheck_OutageWarnsOncePerRoundForEveryLogin: two logins under one
// outage are one warning that counts them.
func TestRecheck_OutageWarnsOncePerRoundForEveryLogin(t *testing.T) {
	tb := recheckBroker(t, nil)
	tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	tb.idp.Outage(http.StatusServiceUnavailable)
	for round := 1; round <= 2; round++ {
		tb.clock.Advance(time.Minute)
		tb.recheckRefresh(t)
		if n := tb.warned("an answer decided nothing"); n != round {
			t.Fatalf("after round %d: %d warnings, want %d", round, n, round)
		}
	}
	if !strings.Contains(tb.log.String(), "logins=2") {
		t.Errorf("the warning does not count the logins:\n%s", tb.log.String())
	}
}

// refreshHook is the OIDC provider with code that runs around the re-check's
// request to the issuer, to let a test change the world while the broker
// waits for the answer.
type refreshHook struct {
	*identity.OIDC
	before, after func()
}

func (h *refreshHook) CheckRefresh(ctx context.Context, id identity.Identity, token string) identity.RefreshResult {
	if h.before != nil {
		h.before()
	}
	result := h.OIDC.CheckRefresh(ctx, id, token)
	if h.after != nil {
		h.after()
	}
	return result
}

// hooked wraps the provider of the broker.
func (tb *testBroker) hooked(t *testing.T) *refreshHook {
	t.Helper()
	oidcProvider, ok := tb.svc.provider.(*identity.OIDC)
	if !ok {
		t.Fatalf("provider is %T", tb.svc.provider)
	}
	h := &refreshHook{OIDC: oidcProvider}
	tb.svc.provider = h
	return h
}

// TestRecheck_ALoginMeanwhileIsNotHitByTheOlderVerdict: a verdict about one
// generation of a login's refresh token, taken without any hold, does not
// reach the account that logged in meanwhile.
func TestRecheck_ALoginMeanwhileIsNotHitByTheOlderVerdict(t *testing.T) {
	tb := recheckBroker(t, nil)
	tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	h := tb.hooked(t)
	var fresh string
	h.before = func() {
		h.before = nil
		fresh = tb.oidcToken(t, "alice")
	}
	tb.idp.Disable("sub-alice")
	// The log-in itself must work: only refresh tokens are disabled.
	auditBefore := len(tb.auditEvents(t))
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)

	if fresh == "" {
		t.Fatal("the hook never ran")
	}
	tb.wantKept(t, "alice", fresh)
	for _, ev := range tb.auditAfter(t, auditBefore) {
		if strings.Contains(ev, "token_revoke") {
			t.Errorf("audit holds %s", ev)
		}
	}
}

// TestRecheck_AHandOverMeanwhileIsNotHitByTheOlderVerdict: the same when the
// name changed hands (the operator released it and another account took it).
func TestRecheck_AHandOverMeanwhileIsNotHitByTheOlderVerdict(t *testing.T) {
	tb := recheckBroker(t, nil)
	tb.oidcToken(t, "alice")
	tb.idp.AddUser("sub-mallory", userClaims("alice", "eng"))
	h := tb.hooked(t)
	var newcomer string
	h.before = func() {
		h.before = nil
		if _, err := tb.store.RevokeTokensFor("alice"); err != nil {
			t.Errorf("RevokeTokensFor: %v", err)
		}
		r := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-mallory"))
		newcomer = r.Token
	}
	tb.idp.Disable("sub-alice")
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)

	if newcomer == "" {
		t.Fatal("the hand-over never happened")
	}
	mustStatus(t, tb.whoami(t, newcomer), http.StatusOK)
	if !tb.hasRefresh(t, "alice") {
		t.Error("the newcomer lost its refresh token to the verdict about the former holder")
	}
}

// TestRecheck_VerdictReasonsAreTheStoreWords: the broker passes the reason of
// a Revoke verdict to the store as it is.
func TestRecheck_VerdictReasonsAreTheStoreWords(t *testing.T) {
	for verdict, stored := range map[string]string{
		identity.ReasonIssuerRefused:  store.RevokedIssuerRefused,
		identity.ReasonAccountChanged: store.RevokedAccountChanged,
		identity.ReasonPolicyDenied:   store.RevokedPolicyDenied,
	} {
		if verdict != stored {
			t.Errorf("verdict reason %q, store word %q", verdict, stored)
		}
	}
}

// TestRecheck_StaleVerdictsChangeNothing: a verdict that names a generation
// the row no longer has revokes nothing, whatever its reason, and a stall of
// an older generation does not end a newer login.
func TestRecheck_StaleVerdictsChangeNothing(t *testing.T) {
	for _, reason := range []string{identity.ReasonIssuerRefused, identity.ReasonAccountChanged, identity.ReasonPolicyDenied, reasonRecheckStalled} {
		t.Run(reason, func(t *testing.T) {
			tb := recheckBroker(t, nil)
			tb.oidcToken(t, "alice")
			old := tb.refreshOf(t, "alice")
			fresh := tb.oidcToken(t, "alice")
			id := providerIdentity(tb.identityOf(t, "alice"))
			auditBefore := len(tb.auditEvents(t))

			if err := tb.svc.revokeRechecked(id, old, reason); err != nil {
				t.Fatalf("revokeRechecked: %v", err)
			}
			tb.wantKept(t, "alice", fresh)
			if got := tb.auditAfter(t, auditBefore); len(got) != 0 {
				t.Errorf("audit = %v, want nothing", got)
			}
		})
	}
}

// TestRecheck_FailedWriteAfterARotationFailsClosed: the issuer rotated the
// token, the write of the new one failed, and the next round meets the old
// one's invalid_grant and revokes the login.
func TestRecheck_FailedWriteAfterARotationFailsClosed(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation()})
	token := tb.oidcToken(t, "alice")
	h := tb.hooked(t)
	h.after = func() {
		h.after = nil
		_ = tb.store.Close()
	}
	tb.clock.Advance(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := tb.svc.RecheckRefresh(ctx); err == nil {
		t.Fatal("RecheckRefresh did not report the failed write")
	}
	if !strings.Contains(tb.log.String(), "a rotated refresh token is lost") {
		t.Errorf("the log does not say what the failed write costs:\n%s", tb.log.String())
	}

	again := newTestBroker(t, rebuiltFrom(tb), withOIDC(recheckPolicy), withOAuth(""))
	auditBefore := len(again.auditEvents(t))
	again.tokens = tb.tokens
	again.clock.Advance(time.Minute)
	again.recheckRefresh(t)
	again.wantRevoked(t, "alice", token, "issuer_refused", auditBefore)
}

// TestRecheck_ARoundEndsWithItsContext: a round whose context ends stops
// before the next row and reports why.
func TestRecheck_ARoundEndsWithItsContext(t *testing.T) {
	tb := recheckBroker(t, nil)
	tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := tb.hooked(t)
	h.after = cancel
	requests := tb.issuerTokenRequests()
	tb.clock.Advance(time.Minute)
	if err := tb.svc.RecheckRefresh(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RecheckRefresh = %v, want the context's end", err)
	}
	if got := tb.issuerTokenRequests(); got != requests+1 {
		t.Errorf("token requests = %d, want the first row's alone (%d)", got-requests, 1)
	}
}

// TestRecheck_AFailedStallWriteRevokesNothing: the store fails while the
// stall of a row is written; the round reports it, nothing is revoked, and
// the row is still unanswered for the next round.
func TestRecheck_AFailedStallWriteRevokesNothing(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.clock.Advance(time.Minute)
	tb.idp.DropNextAnswer()
	tb.recheckRefresh(t)
	tb.idp.Disable("sub-alice")
	h := tb.hooked(t)
	h.after = func() {
		h.after = nil
		_ = tb.store.Close()
	}
	tb.clock.Advance(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := tb.svc.RecheckRefresh(ctx); err == nil {
		t.Fatal("RecheckRefresh did not report the failed write")
	}
	again := newTestBroker(t, rebuiltFrom(tb), withOIDC(recheckPolicy), withOAuth(""))
	again.tokens = tb.tokens
	again.wantKept(t, "alice", token)
	if got := again.refreshOf(t, "alice").State; got != store.RefreshUnanswered {
		t.Errorf("state = %q, want unanswered", got)
	}
}

// TestRecheck_AFailedRevocationIsReported: the store fails while a verdict
// is applied; the round reports it, and the next round revokes.
func TestRecheck_AFailedRevocationIsReported(t *testing.T) {
	tb := recheckBroker(t, nil)
	token := tb.oidcToken(t, "alice")
	tb.idp.Disable("sub-alice")
	h := tb.hooked(t)
	h.after = func() {
		h.after = nil
		_ = tb.store.Close()
	}
	tb.clock.Advance(time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := tb.svc.RecheckRefresh(ctx); err == nil {
		t.Fatal("RecheckRefresh did not report the failed revocation")
	}
	again := newTestBroker(t, rebuiltFrom(tb), withOIDC(recheckPolicy), withOAuth(""), withOIDCFake(tb.idp))
	again.tokens = tb.tokens
	auditBefore := len(again.auditEvents(t))
	again.clock.Advance(time.Minute)
	again.recheckRefresh(t)
	again.wantRevoked(t, "alice", token, "issuer_refused", auditBefore)
}

// TestRecheck_AnUnsealableRotationFailsClosed: a rotated token that cannot
// be sealed is not stored, the log says what that costs, and the next round
// meets the old token's invalid_grant and revokes.
func TestRecheck_AnUnsealableRotationFailsClosed(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation()})
	token := tb.oidcToken(t, "alice")
	key := tb.svc.oidc.key
	h := tb.hooked(t)
	h.after = func() {
		h.after = nil
		tb.svc.oidc.key = nil
	}
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.svc.oidc.key = key
	if !strings.Contains(tb.log.String(), "the rotated refresh token was not sealed") {
		t.Errorf("the log does not say the rotated token was lost:\n%s", tb.log.String())
	}
	auditBefore := len(tb.auditEvents(t))
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.wantRevoked(t, "alice", token, "issuer_refused", auditBefore)
}

// TestRecheck_SkipsWhatItCannotAsk: a row sealed with another key is skipped
// and counted, and a row of another issuer is skipped without any request to
// this one.
func TestRecheck_SkipsWhatItCannotAsk(t *testing.T) {
	tb := recheckBroker(t, nil)
	alice := tb.oidcToken(t, "alice")
	foreign := store.Identity{Login: "carol", Provider: store.ProviderOIDC, Subject: "https://other.example#carol", Via: "user"}
	if _, _, _, err := tb.store.Login(foreign, store.Token{Hash: identity.HashToken("carol-token"), Label: "login"},
		&store.SealedRefresh{ID: "g-carol", Sealed: []byte("sealed-by-someone-else")}, store.NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	requests := tb.issuerTokenRequests()
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	if got := tb.issuerTokenRequests(); got != requests+1 {
		t.Errorf("token requests = %d, want alice's alone (%d)", got, requests+1)
	}
	if n := tb.warned("do not open with the key"); n != 0 {
		t.Errorf("the row of another issuer was counted as unopenable")
	}
	if !tb.hasRefresh(t, "carol") {
		t.Error("the row of another issuer was deleted")
	}

	other := newTestBroker(t, rebuiltFrom(tb), withOIDC(recheckPolicy), withOAuth(""), withConfig(func(c *Config) {
		c.OIDCKey = webhookKeyText(9)
	}))
	other.tokens = tb.tokens
	requests = other.issuerTokenRequests()
	auditBefore := len(other.auditEvents(t))
	other.recheckRefresh(t)
	if got := other.issuerTokenRequests(); got != requests {
		t.Errorf("a token that does not open was sent to the issuer")
	}
	if n := other.warned("do not open with the key"); n != 1 || !strings.Contains(other.log.String(), "logins=1") {
		t.Errorf("%d unopenable warnings, want one that counts alice:\n%s", n, other.log.String())
	}
	other.wantKept(t, "alice", alice)
	if got := other.auditAfter(t, auditBefore); len(got) != 0 {
		t.Errorf("audit = %v, want nothing", got)
	}
}

// TestRecheck_OffRunsNothing: with the re-check off the rows that are left are
// not asked about, and no request goes to the issuer.
func TestRecheck_OffRunsNothing(t *testing.T) {
	on := recheckBroker(t, nil)
	token := on.oidcToken(t, "alice")
	off := newTestBroker(t, rebuiltFrom(on), withOIDC(recheckPolicy), withConfig(func(c *Config) {
		c.DisableOIDCRecheck, c.TokenTTL = true, time.Hour
	}))
	off.tokens = on.tokens
	requests := off.issuerTokenRequests()
	off.idp.Disable("sub-alice")
	off.recheckRefresh(t)
	if got := off.issuerTokenRequests(); got != requests {
		t.Errorf("the re-check asked the issuer %d times", got-requests)
	}
	off.wantKept(t, "alice", token)
}

// TestRecheck_OnlyForTheOIDCProvider: the other providers have nothing to ask.
func TestRecheck_OnlyForTheOIDCProvider(t *testing.T) {
	tb := newTestBroker(t)
	if err := tb.svc.RecheckRefresh(context.Background()); err != nil {
		t.Errorf("RecheckRefresh on a static broker = %v", err)
	}
}

// TestRecheck_RunBackgroundTicks: with the re-check on the background loop
// runs it every interval.
func TestRecheck_RunBackgroundTicks(t *testing.T) {
	tb := recheckBroker(t, nil, withConfig(func(c *Config) { c.OIDCRecheck = 10 * time.Millisecond }))
	token := tb.oidcToken(t, "alice")
	tb.runBackground(t)
	tb.idp.Disable("sub-alice")
	waitUntil(t, "the background re-check to revoke the login", func() bool {
		return tb.whoami(t, token).status == http.StatusUnauthorized
	})
}

// TestRecheck_RunBackgroundWithTheRecheckOffHasNoTicker: the background loop
// runs the OIDC re-check only on an OIDC broker with the re-check on.
func TestRecheck_RunBackgroundWithTheRecheckOffHasNoTicker(t *testing.T) {
	on := recheckBroker(t, nil)
	off := newTestBroker(t, withOIDC(recheckPolicy), withConfig(func(c *Config) {
		c.DisableOIDCRecheck, c.TokenTTL = true, time.Hour
	}))
	static := newTestBroker(t)
	if !on.svc.ticksOIDCRecheck() || off.svc.ticksOIDCRecheck() || static.svc.ticksOIDCRecheck() {
		t.Errorf("ticks: on %v, off %v, static %v, want on only", on.svc.ticksOIDCRecheck(),
			off.svc.ticksOIDCRecheck(), static.svc.ticksOIDCRecheck())
	}
}

// TestRecheck_NothingSecretReachesALogOrAnAuditRow: across the round trips of
// a rotating issuer, a stall and a revocation, no refresh token of the issuer,
// no access token, client secret, key or sealed value is in the log or the
// audit log.
func TestRecheck_NothingSecretReachesALogOrAnAuditRow(t *testing.T) {
	tb := recheckBroker(t, []oidcfake.Option{oidcfake.WithRefreshRotation(), oidcfake.WithClientSecret("client-secret-value")})
	token := tb.oidcToken(t, "alice")
	secrets := []string{token, "client-secret-value", tb.oidcKey}
	note := func() {
		row := tb.refreshOf(t, "alice")
		secrets = append(secrets, tb.plainRefresh(t, row), string(row.Sealed))
	}
	note()
	for range 2 {
		tb.clock.Advance(time.Minute)
		tb.recheckRefresh(t)
		note()
	}
	tb.idp.DropNextAnswer()
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.clock.Advance(time.Minute)
	tb.recheckRefresh(t)
	tb.clock.Advance(testStallLimit)
	tb.recheckRefresh(t)
	wantError(t, tb.whoami(t, token), wire.CodeUnauthorized)

	text := strings.Join(tb.auditEvents(t), "\n")
	if !strings.Contains(text, "recheck_stalled") {
		t.Fatalf("the walk did not reach the stall revocation:\n%s", text)
	}
	// Every token the issuer handed out (the ID tokens start with "eyJ").
	secrets = append(secrets, "eyJ")
	secrets = append(secrets, tb.idp.Issued()...)
	assertNoSecret(t, "the log", tb.log.String(), secrets...)
	assertNoSecret(t, "the audit log", text, secrets...)
}
