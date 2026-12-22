package store

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

const (
	issuerA = "https://idp.example#"
	issuerB = "https://other.example#"
)

var (
	oidcNames = NameRule{Protect: issuerA}
	tokenSeq  atomic.Int64
)

// oidcAccount is the identity of subject sub of issuer prefix under login.
func oidcAccount(login, prefix, sub string) Identity {
	return Identity{Login: login, Provider: ProviderOIDC, Subject: prefix + sub, Via: "user"}
}

func sealedAs(gen string) *SealedRefresh {
	return &SealedRefresh{ID: gen, Sealed: []byte("sealed-" + gen)}
}

// oidcLogin logs id in with a token named after the generation.
func oidcLogin(t *testing.T, s *Store, id Identity, refresh *SealedRefresh, names NameRule) (Identity, *Handover, error) {
	t.Helper()
	hash := fmt.Sprintf("tok-%s-%d", id.Login, tokenSeq.Add(1))
	stored, _, handover, err := s.Login(id, Token{Hash: hash, Label: "login"}, refresh, names)
	return stored, handover, err
}

func mustOIDCLogin(t *testing.T, s *Store, id Identity, gen string) Identity {
	t.Helper()
	var refresh *SealedRefresh
	if gen != "" {
		refresh = sealedAs(gen)
	}
	stored, _, err := oidcLogin(t, s, id, refresh, oidcNames)
	if err != nil {
		t.Fatalf("Login(%s, %s): %v", id.Login, id.Subject, err)
	}
	return stored
}

func refreshOf(t *testing.T, s *Store, login string) (RefreshRow, bool) {
	t.Helper()
	rows, err := s.ListRefresh(ProviderOIDC)
	if err != nil {
		t.Fatalf("ListRefresh: %v", err)
	}
	for _, r := range rows {
		if r.Login == login {
			return r, true
		}
	}
	return RefreshRow{}, false
}

func mustRefresh(t *testing.T, s *Store, login string) RefreshRow {
	t.Helper()
	r, ok := refreshOf(t, s, login)
	if !ok {
		t.Fatalf("no refresh row for %s", login)
	}
	return r
}

func TestLoginWritesTheRefreshRow(t *testing.T) {
	s, clock := openClocked(t)
	alice := oidcAccount("alice", issuerA, "1")
	mustOIDCLogin(t, s, alice, "g1")
	row := mustRefresh(t, s, "alice")
	if row.ID != "g1" || string(row.Sealed) != "sealed-g1" || row.Provider != ProviderOIDC ||
		row.Subject != issuerA+"1" || row.Via != "user" || !row.Created.Equal(testEpoch) ||
		!row.Refreshed.IsZero() || row.State != RefreshNormal || !row.StateAt.IsZero() {
		t.Fatalf("row = %+v, want the first generation as logged in", row)
	}

	// A second login of the same account replaces the row under a new
	// generation and starts it over.
	clock.Advance(time.Hour)
	if err := s.RotateRefresh(row, RefreshUpdate{State: RefreshUnanswered}, clock.Now()); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	mustOIDCLogin(t, s, alice, "g2")
	row = mustRefresh(t, s, "alice")
	if row.ID != "g2" || row.State != RefreshNormal || !row.Created.Equal(testEpoch.Add(time.Hour)) {
		t.Fatalf("row after the second login = %+v, want generation g2, normal, created now", row)
	}
	if n := countRows(t, s, "oidc_refresh"); n != 1 {
		t.Fatalf("%d refresh rows, want 1", n)
	}

	// A login with no token (the re-check turned off) leaves no row of an
	// older login behind.
	mustOIDCLogin(t, s, alice, "")
	if _, ok := refreshOf(t, s, "alice"); ok {
		t.Fatal("a login without a refresh token left the older row")
	}
}

func TestLoginRefusesAHalfSealedRefresh(t *testing.T) {
	s := openTemp(t)
	for _, r := range []*SealedRefresh{{ID: "", Sealed: []byte("x")}, {ID: "g", Sealed: nil}} {
		if _, _, err := oidcLogin(t, s, oidcAccount("alice", issuerA, "1"), r, oidcNames); err == nil {
			t.Errorf("Login with %+v: want an error", r)
		}
		if _, err := s.GetIdentity("alice"); !errors.Is(err, ErrUnknownIdentity) {
			t.Errorf("a refused Login left an identity: %v", err)
		}
	}
}

func TestHandOverDeletesTheRefreshRow(t *testing.T) {
	s := openTemp(t)
	mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
	// Another provider takes the name: the operator switched.
	if _, _, _, err := s.Login(Identity{Login: "alice", Provider: "github", Subject: "9", Via: "user"},
		Token{Hash: "gh"}, nil, NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if n := countRows(t, s, "oidc_refresh"); n != 0 {
		t.Fatalf("%d refresh rows after a hand-over, want 0", n)
	}
}

func TestLoginWithCodeWritesTheRefreshRow(t *testing.T) {
	s := openTemp(t)
	alice := oidcAccount("alice", issuerA, "1")
	if _, _, _, err := s.LoginWithCode(alice, testCode("k1"), sealedAs("g1"), oidcNames); err != nil {
		t.Fatalf("LoginWithCode: %v", err)
	}
	if row := mustRefresh(t, s, "alice"); row.ID != "g1" {
		t.Fatalf("row = %+v, want g1", row)
	}
	if _, _, _, err := s.LoginWithCode(alice, testCode("k2"), nil, oidcNames); err != nil {
		t.Fatalf("LoginWithCode: %v", err)
	}
	if _, ok := refreshOf(t, s, "alice"); ok {
		t.Fatal("a sign-in without a refresh token left the older row")
	}
	// A held name refuses the code too, and writes no code.
	if _, _, _, err := s.LoginWithCode(oidcAccount("alice", issuerA, "2"), testCode("k3"), sealedAs("g3"), oidcNames); !errors.Is(err, ErrNameHeld) {
		t.Fatalf("LoginWithCode of another account = %v, want ErrNameHeld", err)
	}
	if _, err := s.GetCode("k3"); err == nil {
		t.Fatal("a refused sign-in stored its code")
	}
}

func TestNameRule(t *testing.T) {
	other := oidcAccount("alice", issuerA, "2")
	tests := []struct {
		name string
		// release makes the holder's name free before the newcomer logs in.
		release func(t *testing.T, s *Store, alice Identity)
		// who logs in as alice afterwards, and under which rule.
		newcomer Identity
		names    NameRule
		held     bool
		// deletesRelease: the release left a row that the hand-over deletes.
		deletesRelease bool
	}{
		{name: "another account of the issuer is refused", newcomer: other, names: oidcNames, held: true},
		{
			name: "still refused after issuer_refused",
			release: func(t *testing.T, s *Store, alice Identity) {
				if _, err := s.RevokeTokensOf(alice, RevokedIssuerRefused, ""); err != nil {
					t.Fatal(err)
				}
			},
			newcomer: other, names: oidcNames, held: true,
		},
		{
			name: "still refused after policy_denied",
			release: func(t *testing.T, s *Store, alice Identity) {
				if _, err := s.RevokeTokensOf(alice, RevokedPolicyDenied, ""); err != nil {
					t.Fatal(err)
				}
			},
			newcomer: other, names: oidcNames, held: true,
		},
		{
			name: "still refused after recheck_stalled",
			release: func(t *testing.T, s *Store, alice Identity) {
				if _, err := s.RevokeTokensOf(alice, RevokedRecheckStalled, ""); err != nil {
					t.Fatal(err)
				}
			},
			newcomer: other, names: oidcNames, held: true,
		},
		{
			name: "handed over after the operator's revoke",
			release: func(t *testing.T, s *Store, _ Identity) {
				if r, err := s.RevokeTokensFor("alice"); err != nil || !r.Released {
					t.Fatalf("RevokeTokensFor = %+v, %v, want a released name", r, err)
				}
			},
			newcomer: other, names: oidcNames, deletesRelease: true,
		},
		{
			name: "handed over after account_changed",
			release: func(t *testing.T, s *Store, alice Identity) {
				if r, err := s.RevokeTokensOf(alice, RevokedAccountChanged, ""); err != nil || !r.Released {
					t.Fatalf("RevokeTokensOf = %+v, %v, want a released name", r, err)
				}
			},
			newcomer: other, names: oidcNames, deletesRelease: true,
		},
		{name: "another issuer's holder is handed over", newcomer: oidcAccount("alice", issuerB, "9"), names: NameRule{Protect: issuerB}},
		{name: "a holder of another prefix than the protected one is handed over", newcomer: other, names: NameRule{Protect: issuerB}},
		{name: "an empty rule hands over as before", newcomer: other},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := openTemp(t)
			alice := mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
			mustSession(t, s, "alice", "laptop")
			if tc.release != nil {
				tc.release(t, s, alice)
			}
			holderTokens := countRows(t, s, "tokens")
			holderRefresh := countRows(t, s, "oidc_refresh")
			if n := countRows(t, s, "oidc_released"); (n == 1) != tc.deletesRelease {
				t.Fatalf("%d release rows before the newcomer, want one only for a released name", n)
			}

			got, handover, err := oidcLogin(t, s, tc.newcomer, sealedAs("g2"), tc.names)
			if tc.held {
				if !errors.Is(err, ErrNameHeld) {
					t.Fatalf("Login = %v, want ErrNameHeld", err)
				}
				now, gerr := s.GetIdentity("alice")
				if gerr != nil || now.Subject != alice.Subject {
					t.Fatalf("identity after a refused login = %+v, %v, want the holder", now, gerr)
				}
				if n := countRows(t, s, "tokens"); n != holderTokens {
					t.Fatalf("%d tokens after a refused login, want %d", n, holderTokens)
				}
				if n := countRows(t, s, "oidc_refresh"); n != holderRefresh {
					t.Fatalf("%d refresh rows after a refused login, want %d", n, holderRefresh)
				}
				if !sessionExists(s, "alice", "laptop") {
					t.Fatal("a refused login deleted the holder's session")
				}
				return
			}
			if err != nil || handover == nil || got.Subject != tc.newcomer.Subject {
				t.Fatalf("Login = %+v, %+v, %v, want a hand-over to the newcomer", got, handover, err)
			}
			if len(handover.Sessions) != 1 {
				t.Errorf("hand-over sessions = %v, want the holder's session deleted", handover.Sessions)
			}
			if row := mustRefresh(t, s, "alice"); row.ID != "g2" || row.Subject != tc.newcomer.Subject {
				t.Errorf("refresh row after the hand-over = %+v, want the newcomer's g2", row)
			}
			if n := countRows(t, s, "oidc_released"); n != 0 {
				t.Errorf("%d release rows after the hand-over, want 0", n)
			}
		})
	}
}

func sessionExists(s *Store, login, name string) bool {
	_, err := s.GetSession(SessionKey{login, name})
	return err == nil
}

func TestReleasedSubjectKeepsItsName(t *testing.T) {
	s := openTemp(t)
	alice := mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
	mustSession(t, s, "alice", "laptop")
	if _, err := s.RevokeTokensOf(alice, RevokedAccountChanged, ""); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, "oidc_released"); n != 1 {
		t.Fatalf("%d release rows, want 1", n)
	}
	// The released subject logs in again: no hand-over, the release is gone,
	// and the name is protected again.
	_, handover, err := oidcLogin(t, s, oidcAccount("alice", issuerA, "1"), sealedAs("g2"), oidcNames)
	if err != nil || handover != nil {
		t.Fatalf("Login of the released subject = %+v, %v, want no hand-over", handover, err)
	}
	if n := countRows(t, s, "oidc_released"); n != 0 {
		t.Fatalf("%d release rows after the holder came back, want 0", n)
	}
	if !sessionExists(s, "alice", "laptop") {
		t.Fatal("the returning holder lost its session")
	}
	if _, _, err := oidcLogin(t, s, oidcAccount("alice", issuerA, "2"), sealedAs("g3"), oidcNames); !errors.Is(err, ErrNameHeld) {
		t.Fatalf("Login of another account = %v, want ErrNameHeld again", err)
	}
}

func TestReleaseOnlyForOIDCHolders(t *testing.T) {
	s := openTemp(t)
	mustIdentity(t, s, "bob", "github")
	if r, err := s.RevokeTokensFor("bob"); err != nil || r.Released {
		t.Fatalf("RevokeTokensFor(github) = %+v, %v, want no release", r, err)
	}
	if r, err := s.RevokeTokensFor("nobody"); err != nil || r.Released {
		t.Fatalf("RevokeTokensFor(unknown) = %+v, %v, want no release", r, err)
	}
	bob := Identity{Login: "bob", Provider: "github", Subject: "id-bob"}
	if r, err := s.RevokeTokensOf(bob, RevokedAccountChanged, ""); err != nil || r.Released {
		t.Fatalf("RevokeTokensOf(github, account_changed) = %+v, %v, want no release", r, err)
	}
	if n := countRows(t, s, "oidc_released"); n != 0 {
		t.Fatalf("%d release rows, want 0", n)
	}
}

func TestListRefreshLeavesOutAChangedSubject(t *testing.T) {
	s := openTemp(t)
	mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
	mustOIDCLogin(t, s, oidcAccount("bob", issuerA, "2"), "g2")
	if _, err := s.db.Exec(`UPDATE identities SET subject = ? WHERE login = 'alice'`, issuerA+"other"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListRefresh(ProviderOIDC)
	if err != nil || len(rows) != 1 || rows[0].Login != "bob" {
		t.Fatalf("ListRefresh = %+v, %v, want bob's row only", rows, err)
	}
	if rows, err := s.ListRefresh("github"); err != nil || len(rows) != 0 {
		t.Fatalf("ListRefresh(github) = %+v, %v, want none", rows, err)
	}
}

func TestRotateRefresh(t *testing.T) {
	s, clock := openClocked(t)
	mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
	row := mustRefresh(t, s, "alice")
	identityOf := func() Identity {
		id, err := s.GetIdentity("alice")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// Unchecked, with a new generation: the token moves, the identity does not.
	clock.Advance(time.Hour)
	at := clock.Now()
	if err := s.RotateRefresh(row, RefreshUpdate{Next: sealedAs("g2"), Via: "group:eng"}, at); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	row2 := mustRefresh(t, s, "alice")
	if row2.ID != "g2" || string(row2.Sealed) != "sealed-g2" || !row2.Refreshed.Equal(at) || row2.State != RefreshNormal {
		t.Fatalf("row = %+v, want g2 refreshed at %v", row2, at)
	}
	if id := identityOf(); id.Via != "user" || !id.CheckedAt.Equal(testEpoch) {
		t.Fatalf("an unchecked rotation moved the identity: %+v", id)
	}

	// Checked, no new token: via and check time move, the generation stays.
	clock.Advance(time.Hour)
	at = clock.Now()
	if err := s.RotateRefresh(row2, RefreshUpdate{Via: "group:eng", Checked: true}, at); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	row3 := mustRefresh(t, s, "alice")
	if row3.ID != "g2" || !row3.Refreshed.Equal(at) {
		t.Fatalf("row = %+v, want g2 refreshed at %v", row3, at)
	}
	if id := identityOf(); id.Via != "group:eng" || !id.CheckedAt.Equal(at) {
		t.Fatalf("identity = %+v, want via group:eng checked at %v", id, at)
	}

	// An unanswered request: the state and its time are set, the time of the
	// last answer is not touched.
	clock.Advance(time.Hour)
	unansweredAt := clock.Now()
	if err := s.RotateRefresh(row3, RefreshUpdate{State: RefreshUnanswered}, unansweredAt); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	row4 := mustRefresh(t, s, "alice")
	if row4.State != RefreshUnanswered || !row4.StateAt.Equal(unansweredAt) || !row4.Refreshed.Equal(row3.Refreshed) {
		t.Fatalf("row = %+v, want unanswered since %v and refreshed unchanged", row4, unansweredAt)
	}

	// Unanswered again keeps its first time; stalled takes the time of the round.
	clock.Advance(time.Hour)
	if err := s.RotateRefresh(row4, RefreshUpdate{State: RefreshUnanswered}, clock.Now()); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	if row := mustRefresh(t, s, "alice"); !row.StateAt.Equal(unansweredAt) {
		t.Fatalf("state time = %v, want the first one %v", row.StateAt, unansweredAt)
	}
	clock.Advance(time.Hour)
	stalledAt := clock.Now()
	if err := s.RotateRefresh(row4, RefreshUpdate{State: RefreshStalled}, stalledAt); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	row5 := mustRefresh(t, s, "alice")
	if row5.State != RefreshStalled || !row5.StateAt.Equal(stalledAt) {
		t.Fatalf("row = %+v, want stalled since %v", row5, stalledAt)
	}

	// An answer clears the state.
	clock.Advance(time.Hour)
	if err := s.RotateRefresh(row5, RefreshUpdate{}, clock.Now()); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	row6 := mustRefresh(t, s, "alice")
	if row6.State != RefreshNormal || !row6.StateAt.IsZero() || !row6.Refreshed.Equal(clock.Now()) {
		t.Fatalf("row = %+v, want normal, refreshed now", row6)
	}

	// A stale generation changes nothing, an identity that moved is unknown.
	if err := s.RotateRefresh(row, RefreshUpdate{Next: sealedAs("g9"), State: RefreshStalled, Via: "x", Checked: true}, clock.Now()); !errors.Is(err, ErrStale) {
		t.Fatalf("RotateRefresh(g1) = %v, want ErrStale", err)
	}
	if got := mustRefresh(t, s, "alice"); got.ID != "g2" || got.State != RefreshNormal {
		t.Fatalf("a stale rotation changed the row: %+v", got)
	}
	if id := identityOf(); id.Via != "group:eng" {
		t.Fatalf("a stale rotation changed the identity: %+v", id)
	}
	moved := row6
	moved.Subject = issuerA + "other"
	if err := s.RotateRefresh(moved, RefreshUpdate{Next: sealedAs("g9"), Checked: true}, clock.Now()); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("RotateRefresh(other subject) = %v, want ErrUnknownIdentity", err)
	}
	if err := s.RotateRefresh(row6, RefreshUpdate{Next: &SealedRefresh{ID: "g9"}}, clock.Now()); err == nil {
		t.Fatal("RotateRefresh with an empty sealed value: want an error")
	}
	if got := mustRefresh(t, s, "alice"); got.ID != "g2" {
		t.Fatalf("rows changed by refused rotations: %+v", got)
	}
}

// TestGroupsClaimOfARefreshRow: the groups claim an answer carried stays with
// the login through rotations and answers without it, and goes with the
// refresh token at a new login, a hand-over and a revocation.
func TestGroupsClaimOfARefreshRow(t *testing.T) {
	setup := func(t *testing.T) (*Store, *fakeClock) {
		s, clock := openClocked(t)
		mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
		row := mustRefresh(t, s, "alice")
		if row.GroupsClaim != "" {
			t.Fatalf("a new login has the groups claim %q", row.GroupsClaim)
		}
		if err := s.RotateRefresh(row, RefreshUpdate{Next: sealedAs("g2"), GroupsClaim: "groups"}, clock.Now()); err != nil {
			t.Fatal(err)
		}
		return s, clock
	}

	s, clock := setup(t)
	row := mustRefresh(t, s, "alice")
	if row.ID != "g2" || row.GroupsClaim != "groups" {
		t.Fatalf("row = %+v, want g2 with the claim", row)
	}
	if err := s.RotateRefresh(row, RefreshUpdate{Next: sealedAs("g3")}, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if row := mustRefresh(t, s, "alice"); row.ID != "g3" || row.GroupsClaim != "groups" {
		t.Fatalf("after an answer without the claim: %+v", row)
	}
	if err := s.RotateRefresh(row, RefreshUpdate{GroupsClaim: "other"}, clock.Now()); !errors.Is(err, ErrStale) {
		t.Fatalf("a stale generation: %v", err)
	}
	if row := mustRefresh(t, s, "alice"); row.GroupsClaim != "groups" {
		t.Fatalf("a stale answer changed the claim: %+v", row)
	}

	for name, end := range map[string]func(s *Store) error{
		"a new login": func(s *Store) error {
			mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g9")
			return nil
		},
		"a revocation": func(s *Store) error {
			_, err := s.RevokeTokensFor("alice")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := setup(t)
			if err := end(s); err != nil {
				t.Fatal(err)
			}
			if n := countRows(t, s, "oidc_groups_seen"); n != 0 {
				t.Fatalf("%d rows are left", n)
			}
			if row, ok := refreshOf(t, s, "alice"); ok && row.GroupsClaim != "" {
				t.Fatalf("row = %+v, want no claim", row)
			}
		})
	}
}

func TestRevokeTokensOfGeneration(t *testing.T) {
	f := newOAuthFixture(t)
	alice := mustOIDCLogin(t, f.s, oidcAccount("alice", issuerA, "1"), "g1")
	f.grant("alice", "grant-1", "")
	f.issue("alice", "unused", "")

	// A stale generation revokes nothing.
	if r, err := f.s.RevokeTokensOf(alice, RevokedIssuerRefused, "g0"); !errors.Is(err, ErrStale) || r != (Revocation{}) {
		t.Fatalf("RevokeTokensOf(g0) = %+v, %v, want ErrStale", r, err)
	}
	if toks, err := f.s.ListTokens("alice"); err != nil || len(toks) != 1 || toks[0].Revoked() {
		t.Fatalf("tokens after a stale revoke = %+v, %v", toks, err)
	}
	if g := f.getGrant("grant-1"); !g.Revoked.IsZero() {
		t.Fatal("a stale revoke revoked the grant")
	}
	if n := f.rows("oidc_refresh"); n != 1 {
		t.Fatalf("%d refresh rows after a stale revoke, want 1", n)
	}

	// The right one revokes the tokens and the grants, deletes the unused
	// codes and the row, and takes the reason.
	r, err := f.s.RevokeTokensOf(alice, RevokedPolicyDenied, "g1")
	if err != nil || r.Tokens != 1 || r.Grants != 1 || r.Codes != 1 || r.Refresh != 1 || r.Released {
		t.Fatalf("RevokeTokensOf(g1) = %+v, %v, want 1 token, 1 grant, 1 code, 1 refresh row, no release", r, err)
	}
	if g := f.getGrant("grant-1"); g.RevokedReason != RevokedPolicyDenied {
		t.Fatalf("grant reason = %q, want %q", g.RevokedReason, RevokedPolicyDenied)
	}
	if n := f.rows("oidc_refresh"); n != 0 {
		t.Fatalf("%d refresh rows after the revoke, want 0", n)
	}
	// The login's row is gone, so the same generation is stale now.
	if _, err := f.s.RevokeTokensOf(alice, RevokedPolicyDenied, "g1"); !errors.Is(err, ErrStale) {
		t.Fatalf("second RevokeTokensOf = %v, want ErrStale", err)
	}

	// A login in between wrote another generation: the older verdict misses it.
	mustOIDCLogin(t, f.s, oidcAccount("alice", issuerA, "1"), "g2")
	if _, err := f.s.RevokeTokensOf(alice, RevokedIssuerRefused, "g1"); !errors.Is(err, ErrStale) {
		t.Fatalf("RevokeTokensOf(old generation) = %v, want ErrStale", err)
	}
	if toks, err := f.s.ListTokens("alice"); err != nil || len(toks) != 2 || !toks[0].Revoked() || toks[1].Revoked() {
		t.Fatalf("tokens = %+v, %v, want the old one revoked and the new login's alive", toks, err)
	}
}

func TestRevokeTokensForDeletesTheRefreshRow(t *testing.T) {
	s := openTemp(t)
	mustOIDCLogin(t, s, oidcAccount("alice", issuerA, "1"), "g1")
	r, err := s.RevokeTokensFor("alice")
	if err != nil || r.Refresh != 1 || r.Tokens != 1 || !r.Released {
		t.Fatalf("RevokeTokensFor = %+v, %v, want the row deleted and the name released", r, err)
	}
	if n := countRows(t, s, "oidc_refresh"); n != 0 {
		t.Fatalf("%d refresh rows, want 0", n)
	}
}

func TestPruneRefresh(t *testing.T) {
	prune := func(f *oauthFixture) int {
		f.t.Helper()
		n, err := f.s.PruneRefresh(f.clock.Now())
		if err != nil {
			f.t.Fatalf("PruneRefresh: %v", err)
		}
		return n
	}
	// login starts an OIDC login whose own token is revoked, so nothing
	// but the case under test keeps its row.
	login := func(f *oauthFixture, name string) Identity {
		f.t.Helper()
		id := mustOIDCLogin(f.t, f.s, oidcAccount(name, issuerA, name), "g-"+name)
		f.exec(`UPDATE tokens SET revoked = 1 WHERE login = ?`, name)
		return id
	}

	t.Run("nothing live deletes the row", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		if n := prune(f); n != 1 || f.rows("oidc_refresh") != 0 {
			t.Fatalf("PruneRefresh = %d, rows %d, want the row deleted", n, f.rows("oidc_refresh"))
		}
	})
	t.Run("a live token keeps it until it expires", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		f.exec(`UPDATE tokens SET revoked = 0, expires = ? WHERE login = 'alice'`, toNanos(f.clock.Now().Add(time.Hour)))
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d with a live token, want 0", n)
		}
		f.clock.Advance(time.Hour - time.Nanosecond)
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d a moment before the token expires, want 0", n)
		}
		f.clock.Advance(time.Nanosecond)
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d when the token expires, want 1", n)
		}
	})
	t.Run("a token that never expires keeps it", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		f.exec(`UPDATE tokens SET revoked = 0 WHERE login = 'alice'`)
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d, want 0", n)
		}
	})
	t.Run("a live grant keeps it until it expires or is revoked", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		f.grant("alice", "grant-1", "")
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d with a live grant, want 0", n)
		}
		g := f.getGrant("grant-1")
		f.clock.Set(g.Expires.Add(-time.Nanosecond))
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d a moment before the grant expires, want 0", n)
		}
		f.clock.Set(g.Expires)
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d when the grant expires, want 1", n)
		}
		f.clock = newFakeClock()
	})
	t.Run("a revoked grant does not keep it", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		f.grant("alice", "grant-1", "")
		if _, err := f.s.RevokeGrant("grant-1", RevokedClient); err != nil {
			t.Fatal(err)
		}
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d with only a revoked grant, want 1", n)
		}
	})
	t.Run("an unused unexpired code keeps it, as a sweep between the sign-in and the exchange needs", func(t *testing.T) {
		f := newOAuthFixture(t)
		if _, _, _, err := f.s.LoginWithCode(oidcAccount("alice", issuerA, "alice"), testCode("k1"), sealedAs("g1"), oidcNames); err != nil {
			t.Fatal(err)
		}
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d with an unused code, want 0", n)
		}
		f.clock.Advance(codeTTL - time.Nanosecond)
		if n := prune(f); n != 0 {
			t.Fatalf("PruneRefresh = %d a moment before the code expires, want 0", n)
		}
		f.clock.Advance(time.Nanosecond)
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d when the code expires, want 1", n)
		}
	})
	t.Run("a used code does not keep it", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		f.issue("alice", "k1", "")
		f.exec(`UPDATE oauth_codes SET used = 1 WHERE hash = 'k1'`)
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d with only a used code, want 1", n)
		}
	})
	t.Run("another login's token does not keep it", func(t *testing.T) {
		f := newOAuthFixture(t)
		login(f, "alice")
		mustOIDCLogin(t, f.s, oidcAccount("bob", issuerA, "bob"), "g-bob")
		if n := prune(f); n != 1 {
			t.Fatalf("PruneRefresh = %d, want only alice's row", n)
		}
		if _, ok := refreshOf(t, f.s, "bob"); !ok {
			t.Fatal("bob's row was deleted")
		}
	})
}
