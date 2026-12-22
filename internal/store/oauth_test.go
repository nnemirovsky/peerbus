package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

const (
	testResource = "https://broker.example/mcp"
	testRedirect = "http://127.0.0.1:5000/cb"
	accessTTL    = time.Hour
	refreshTTL   = 30 * 24 * time.Hour
	codeTTL      = 5 * time.Minute
)

// testCode is a code of client-1 for the resource, valid for five minutes
// from the start of every fake clock. The account comes from the call that
// stores it.
func testCode(hash string) Code {
	return Code{
		Hash: hash, ClientID: "client-1", ClientName: "Example Client", RedirectURI: testRedirect,
		Challenge: "challenge-" + hash, Resource: testResource, Scope: "bus", Method: "github",
		Expires: testEpoch.Add(codeTTL),
	}
}

// testExchange is the exchange of the code that testCode makes, into a grant.
func testExchange(code, grant string) CodeExchange {
	return CodeExchange{
		CodeHash: code, ClientID: "client-1", RedirectURI: testRedirect, Challenge: "challenge-" + code,
		GrantID: grant, AccessHash: "acc-" + grant, RefreshHash: "ref-" + grant, FamilyHash: "fam-" + grant,
		AccessTTL: accessTTL, RefreshTTL: refreshTTL, MaxGrants: 50,
	}
}

func testRefresh(refresh, access, next string) RefreshExchange {
	return RefreshExchange{
		RefreshHash: refresh, ClientID: "client-1", AccessHash: access, NewRefreshHash: next,
		AccessTTL: accessTTL, RefreshTTL: refreshTTL, Grace: 30 * time.Second, KeepRefresh: 10, KeepAccess: 10,
	}
}

// oauthFixture is a store with a fake clock and the helpers the OAuth tests
// share.
type oauthFixture struct {
	t     *testing.T
	s     *Store
	clock *fakeClock
}

func newOAuthFixture(t *testing.T) *oauthFixture {
	t.Helper()
	s, clock := openClocked(t)
	return &oauthFixture{t: t, s: s, clock: clock}
}

// account records login with the GitHub provider.
func (f *oauthFixture) account(login string) Identity {
	f.t.Helper()
	return mustIdentity(f.t, f.s, login, "github")
}

// issue stores a code for login, valid for five minutes from now.
func (f *oauthFixture) issue(login, hash, parent string) Code {
	f.t.Helper()
	code := testCode(hash)
	code.Expires = f.clock.Now().Add(codeTTL)
	code.Parent = parent
	if parent != "" {
		code.Method = "token"
	}
	row, err := f.s.IssueCode(login, code)
	if err != nil {
		f.t.Fatalf("IssueCode(%s, %s): %v", login, hash, err)
	}
	return row
}

// grant issues a code for login and exchanges it for the grant id, with the
// tokens acc-<id> and ref-<id>.
func (f *oauthFixture) grant(login, id, parent string) Grant {
	f.t.Helper()
	f.issue(login, "code-"+id, parent)
	g, _, err := f.s.ExchangeCode(testExchange("code-"+id, id), nil)
	if err != nil {
		f.t.Fatalf("ExchangeCode(%s): %v", id, err)
	}
	return g
}

func (f *oauthFixture) getGrant(id string) Grant {
	f.t.Helper()
	g, err := f.s.GetGrant(id)
	if err != nil {
		f.t.Fatalf("GetGrant(%s): %v", id, err)
	}
	return g
}

func (f *oauthFixture) rows(table string) int { return countRows(f.t, f.s, table) }

func (f *oauthFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.s.db.Exec(query, args...); err != nil {
		f.t.Fatalf("%s: %v", query, err)
	}
}

func registerClient(t *testing.T, s *Store, id string, limit int) (Client, error) {
	t.Helper()
	return s.RegisterClient(Client{ID: id, Name: id, RedirectURIs: []string{testRedirect}, ApplicationType: "native"}, limit)
}

func TestRegisterClient(t *testing.T) {
	f := newOAuthFixture(t)
	c, err := f.s.RegisterClient(Client{
		ID: "pbcl_1", Name: "Example", RedirectURIs: []string{"https://client.example/cb", testRedirect},
		ApplicationType: "native", LastUsed: testEpoch, Exchanged: true,
	}, 10)
	if err != nil {
		t.Fatalf("RegisterClient: %v", err)
	}
	if !c.Created.Equal(testEpoch) || !c.LastUsed.IsZero() || c.Exchanged {
		t.Fatalf("stored client = %+v, want the store's time and no use yet", c)
	}
	got, err := f.s.GetClient("pbcl_1")
	if err != nil || got.Name != "Example" || len(got.RedirectURIs) != 2 || got.RedirectURIs[1] != testRedirect || got.ApplicationType != "native" {
		t.Fatalf("GetClient = %+v, %v", got, err)
	}
	if _, err := f.s.GetClient("nope"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("GetClient(unknown) = %v, want ErrUnknownClient", err)
	}
	if _, err := registerClient(t, f.s, "pbcl_1", 10); err == nil {
		t.Fatal("registering an id twice succeeded")
	}
	if _, err := f.s.RegisterClient(Client{ID: "pbcl_2"}, 10); err == nil {
		t.Fatal("a client without redirect URIs was registered")
	}

	f.clock.Advance(time.Hour)
	if err := f.s.TouchClient("pbcl_1", false); err != nil {
		t.Fatalf("TouchClient: %v", err)
	}
	got, _ = f.s.GetClient("pbcl_1")
	if !got.LastUsed.Equal(f.clock.Now()) || got.Exchanged {
		t.Fatalf("after a touch: %+v", got)
	}
	if err := f.s.TouchClient("pbcl_1", true); err != nil {
		t.Fatalf("TouchClient(exchanged): %v", err)
	}
	if got, _ = f.s.GetClient("pbcl_1"); !got.Exchanged {
		t.Fatalf("after an exchange: %+v", got)
	}
	if err := f.s.TouchClient("not-stored", true); err != nil {
		t.Fatalf("TouchClient of a client that is not stored: %v", err)
	}
}

func TestRegisterClientEvictsTheLeastRecentlyUsedIdleClient(t *testing.T) {
	f := newOAuthFixture(t)
	for _, id := range []string{"c1", "c2", "c3"} {
		f.clock.Advance(time.Minute)
		if _, err := registerClient(t, f.s, id, 3); err != nil {
			t.Fatalf("RegisterClient(%s): %v", id, err)
		}
	}
	// c1 was the oldest, but it was used last: c2 is the least recently used.
	f.clock.Advance(time.Minute)
	if err := f.s.TouchClient("c1", false); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Minute)
	if _, err := registerClient(t, f.s, "c4", 3); err != nil {
		t.Fatalf("RegisterClient at the cap: %v", err)
	}
	if _, err := f.s.GetClient("c2"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("c2 = %v, want it evicted", err)
	}
	for _, id := range []string{"c1", "c3", "c4"} {
		if _, err := f.s.GetClient(id); err != nil {
			t.Fatalf("GetClient(%s): %v", id, err)
		}
	}
	if n := f.rows("oauth_clients"); n != 3 {
		t.Fatalf("%d clients stored, want 3", n)
	}
}

func TestRegisterClientKeepsClientsInUse(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	for _, id := range []string{"client-1", "client-2"} {
		f.clock.Advance(time.Minute)
		if _, err := registerClient(t, f.s, id, 2); err != nil {
			t.Fatal(err)
		}
	}
	// client-1 holds an unexpired code, client-2 a live grant.
	f.issue("alice", "code-a", "")
	f.exec(`UPDATE oauth_codes SET client_id = 'client-2' WHERE hash = 'code-a'`)
	f.issue("alice", "code-b", "")
	f.grant("alice", "g1", "")
	f.exec(`UPDATE oauth_grants SET client_id = 'client-2'`)
	f.exec(`UPDATE oauth_codes SET client_id = 'client-1' WHERE hash = 'code-b'`)
	if _, err := registerClient(t, f.s, "client-3", 2); !errors.Is(err, ErrClientLimit) {
		t.Fatalf("every client in use: err = %v, want ErrClientLimit", err)
	}
	if n := f.rows("oauth_clients"); n != 2 {
		t.Fatalf("%d clients after a refused registration, want 2", n)
	}

	// The code of client-1 expires: client-1 can go, client-2 (live grant) not.
	f.clock.Advance(codeTTL)
	if _, err := registerClient(t, f.s, "client-3", 2); err != nil {
		t.Fatalf("RegisterClient with one idle client: %v", err)
	}
	if _, err := f.s.GetClient("client-1"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("client-1 = %v, want it evicted", err)
	}
	if _, err := f.s.GetClient("client-2"); err != nil {
		t.Fatalf("client-2 with a live grant was evicted: %v", err)
	}
	// An expired grant protects nothing.
	f.clock.Advance(refreshTTL)
	if _, err := registerClient(t, f.s, "client-4", 2); err != nil {
		t.Fatalf("RegisterClient with an expired grant: %v", err)
	}
	if _, err := f.s.GetClient("client-2"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("client-2 = %v, want it evicted once its grant expired", err)
	}
}

func TestLoginWithCode(t *testing.T) {
	f := newOAuthFixture(t)
	id := Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}

	// A new login: the identity row and the code in one transaction, and the
	// code carries the account of the row, whatever the argument says.
	code := testCode("k1")
	code.Login, code.Provider, code.Subject = "mallory", "static", "9"
	stored, row, handover, err := f.s.LoginWithCode(id, code, nil, NameRule{})
	if err != nil || handover != nil {
		t.Fatalf("LoginWithCode(new) = %v, %+v", err, handover)
	}
	if row.Login != "alice" || row.Provider != "github" || row.Subject != "1" || !row.Created.Equal(testEpoch) || !row.Used.IsZero() {
		t.Fatalf("code = %+v, stored identity %+v", row, stored)
	}
	if _, err := f.s.GetIdentity("alice"); err != nil {
		t.Fatalf("the identity was not recorded: %v", err)
	}

	// The same holder keeps what it has.
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('t1', 'alice', 'user', 1, 0, 0)`)
	_, _, handover, err = f.s.LoginWithCode(id, testCode("k2"), nil, NameRule{})
	if err != nil || handover != nil {
		t.Fatalf("LoginWithCode(same holder) = %v, %+v", err, handover)
	}
	mustLookup(t, f.s, "t1")
	if n := f.rows("oauth_codes"); n != 2 {
		t.Fatalf("%d codes, want 2", n)
	}

	// Another subject: the former holder's codes, grants and tokens go, and the
	// hand-over counts the grants.
	f.grant("alice", "g1", "")
	f.issue("alice", "k3", "")
	_, row, handover, err = f.s.LoginWithCode(Identity{Login: "alice", Provider: "github", Subject: "2", Via: "user"}, testCode("k4"), nil, NameRule{})
	if err != nil || handover == nil {
		t.Fatalf("LoginWithCode(new holder) = %v, %+v", err, handover)
	}
	if handover.Grants != 1 || handover.Tokens != 1 || handover.Previous.Subject != "1" {
		t.Fatalf("handover = %+v, want one grant and one token of subject 1", handover)
	}
	if row.Subject != "2" {
		t.Fatalf("the new code is for subject %q, want 2", row.Subject)
	}
	if n := f.rows("oauth_codes"); n != 1 {
		t.Fatalf("%d codes after the hand-over, want only the new one", n)
	}
	if f.rows("oauth_grants") != 0 || f.rows("oauth_tokens") != 0 {
		t.Fatal("grants or grant tokens of the former holder remain")
	}
	if _, _, _, err := f.s.LoginWithCode(Identity{Login: "alice"}, testCode("k5"), nil, NameRule{}); err == nil {
		t.Fatal("LoginWithCode without a provider succeeded")
	}
	if _, _, _, err := f.s.LoginWithCode(id, Code{}, nil, NameRule{}); err == nil {
		t.Fatal("LoginWithCode without a code succeeded")
	}
}

func TestHandOverDeletesTheOAuthRowsOfTheLoginOnly(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.account("bob")
	f.grant("alice", "ga", "")
	f.grant("bob", "gb", "")
	f.issue("alice", "unused-a", "")
	f.issue("bob", "unused-b", "")
	if _, err := f.s.RevokeGrant("ga", RevokedClient); err != nil {
		t.Fatal(err)
	}
	f.grant("alice", "ga2", "")

	_, handover, err := f.s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "other", Via: "user"})
	if err != nil || handover == nil {
		t.Fatalf("UpsertIdentity(new holder) = %+v, %v", handover, err)
	}
	if handover.Grants != 1 {
		t.Fatalf("handover counts %d grants, want 1 (the revoked one is not counted)", handover.Grants)
	}
	var left int
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM oauth_grants WHERE login = 'alice'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("grants of alice left = %d, %v", left, err)
	}
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM oauth_codes WHERE login = 'alice'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("codes of alice left = %d, %v", left, err)
	}
	if err := f.s.db.QueryRow(`SELECT COUNT(*) FROM oauth_tokens WHERE grant_id LIKE 'ga%'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("tokens of alice's grants left = %d, %v", left, err)
	}
	if got := f.getGrant("gb"); !got.Live(f.clock.Now()) {
		t.Fatalf("bob's grant = %+v", got)
	}
	if _, err := f.s.GetCode("unused-b"); err != nil {
		t.Fatalf("bob's code: %v", err)
	}
	if f.rows("oauth_tokens") != 2 {
		t.Fatalf("%d grant tokens left, want bob's two", f.rows("oauth_tokens"))
	}
}

func TestIssueCode(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('parent', 'alice', 'user', 1, 0, 0)`)

	// The code carries the provider and subject the row holds.
	row := f.issue("alice", "k1", "parent")
	if row.Login != "alice" || row.Provider != "github" || row.Subject != "id-alice" || row.Parent != "parent" || row.Method != "token" {
		t.Fatalf("code = %+v", row)
	}

	// An account that is not the one the caller meant is refused.
	for name, code := range map[string]Code{
		"another provider": func() Code { c := testCode("k2"); c.Provider = "static"; return c }(),
		"another subject":  func() Code { c := testCode("k3"); c.Subject = "somebody-else"; return c }(),
		"unknown parent":   func() Code { c := testCode("k4"); c.Parent = "nope"; return c }(),
	} {
		if _, err := f.s.IssueCode("alice", code); !errors.Is(err, ErrUnknownIdentity) {
			t.Fatalf("%s: err = %v, want ErrUnknownIdentity", name, err)
		}
	}
	if _, err := f.s.IssueCode("nobody", testCode("k5")); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("unknown login: err = %v", err)
	}
	if _, err := f.s.IssueCode("alice", Code{}); err == nil {
		t.Fatal("a code without a hash was stored")
	}
	if n := f.rows("oauth_codes"); n != 1 {
		t.Fatalf("%d codes, want only the first", n)
	}

	// A parent token that is revoked or expired issues nothing.
	f.exec(`UPDATE tokens SET revoked = 5 WHERE hash = 'parent'`)
	c := testCode("k6")
	c.Parent = "parent"
	if _, err := f.s.IssueCode("alice", c); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("revoked parent: err = %v", err)
	}
	f.exec(`UPDATE tokens SET revoked = 0, expires = ? WHERE hash = 'parent'`, toNanos(testEpoch))
	if _, err := f.s.IssueCode("alice", c); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("expired parent: err = %v", err)
	}

	// The login changed holder after the caller authenticated: the parent
	// token went with the former holder, and the code is refused.
	f.exec(`UPDATE tokens SET expires = 0 WHERE hash = 'parent'`)
	if _, _, err := f.s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "other", Via: "user"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.IssueCode("alice", c); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("after a hand-over: err = %v, want ErrUnknownIdentity", err)
	}
	// A caller that names the account it authenticated is refused as well,
	// even without a parent.
	c = testCode("k7")
	c.Subject = "id-alice"
	if _, err := f.s.IssueCode("alice", c); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("code for the former subject: err = %v", err)
	}
}

func TestExchangeCodeRefusals(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(f *oauthFixture)
		mutate func(ex *CodeExchange)
		check  func(Identity) error
		want   error
	}{
		{name: "unknown code", mutate: func(ex *CodeExchange) { ex.CodeHash = "nope" }, want: ErrGrantInvalid},
		{name: "expired code", setup: func(f *oauthFixture) { f.clock.Advance(codeTTL) }, want: ErrGrantInvalid},
		{name: "another client", mutate: func(ex *CodeExchange) { ex.ClientID = "client-2" }, want: ErrBindingMismatch},
		{name: "another redirect uri", mutate: func(ex *CodeExchange) { ex.RedirectURI = testRedirect + "x" }, want: ErrBindingMismatch},
		{name: "another port", mutate: func(ex *CodeExchange) { ex.RedirectURI = "http://127.0.0.1:5001/cb" }, want: ErrBindingMismatch},
		{name: "wrong verifier", mutate: func(ex *CodeExchange) { ex.Challenge = "challenge-k1x" }, want: ErrBindingMismatch},
		{name: "empty verifier", mutate: func(ex *CodeExchange) { ex.Challenge = "" }, want: ErrBindingMismatch},
		{name: "another resource", mutate: func(ex *CodeExchange) { ex.Resource = "https://other.example/mcp" }, want: ErrResourceMismatch},
		{name: "not the current resource", mutate: func(ex *CodeExchange) { ex.CurrentResource = "https://moved.example/mcp" }, want: ErrGrantRefused},
		{
			name:  "the login changed subject",
			setup: func(f *oauthFixture) { f.exec(`UPDATE identities SET subject = 'other' WHERE login = 'alice'`) },
			want:  ErrGrantRefused,
		},
		{
			name:  "the login changed provider",
			setup: func(f *oauthFixture) { f.exec(`UPDATE identities SET provider = 'static' WHERE login = 'alice'`) },
			want:  ErrGrantRefused,
		},
		{
			name:  "the identity row is gone",
			setup: func(f *oauthFixture) { f.exec(`DELETE FROM identities WHERE login = 'alice'`) },
			want:  ErrGrantRefused,
		},
		{
			name:  "the parent token was revoked",
			setup: func(f *oauthFixture) { f.exec(`UPDATE tokens SET revoked = 5 WHERE hash = 'parent'`) },
			want:  ErrGrantRefused,
		},
		{
			name: "the parent token expired",
			setup: func(f *oauthFixture) {
				f.exec(`UPDATE tokens SET expires = ? WHERE hash = 'parent'`, toNanos(testEpoch))
			},
			want: ErrGrantRefused,
		},
		{
			name:  "the parent token is gone",
			setup: func(f *oauthFixture) { f.exec(`DELETE FROM tokens WHERE hash = 'parent'`) },
			want:  ErrGrantRefused,
		},
		{name: "the policy denies the login", check: func(Identity) error { return errors.New("denied") }, want: ErrGrantRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newOAuthFixture(t)
			f.account("alice")
			f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('parent', 'alice', 'user', 1, 0, 0)`)
			f.issue("alice", "k1", "parent")
			if tc.setup != nil {
				tc.setup(f)
			}
			ex := testExchange("k1", "g1")
			if tc.mutate != nil {
				tc.mutate(&ex)
			}
			g, _, err := f.s.ExchangeCode(ex, tc.check)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ExchangeCode = %+v, %v, want %v", g, err, tc.want)
			}
			if f.rows("oauth_grants") != 0 || f.rows("oauth_tokens") != 0 {
				t.Fatal("a refused exchange left a grant or tokens")
			}
			if code, err := f.s.GetCode("k1"); err == nil && (!code.Used.IsZero() || code.GrantID != "") {
				t.Fatalf("a refused exchange used the code: %+v", code)
			}
		})
	}
}

func TestExchangeCode(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.issue("alice", "k1", "")
	f.clock.Advance(time.Minute)

	// No redirect URI and no resource in the request: both are optional.
	ex := testExchange("k1", "g1")
	ex.RedirectURI = ""
	var seen Identity
	g, _, err := f.s.ExchangeCode(ex, func(id Identity) error { seen = id; return nil })
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if seen.Login != "alice" || seen.Subject != "id-alice" {
		t.Fatalf("check saw %+v", seen)
	}
	now := f.clock.Now()
	want := Grant{
		ID: "g1", ClientID: "client-1", ClientName: "Example Client", Login: "alice", Provider: "github",
		Subject: "id-alice", Resource: testResource, Scope: "bus", Method: "github",
		Created: now, Expires: now.Add(refreshTTL),
	}
	if g != want {
		t.Fatalf("grant = %+v, want %+v", g, want)
	}
	code, _ := f.s.GetCode("k1")
	if !code.Used.Equal(now) || code.GrantID != "g1" {
		t.Fatalf("code = %+v, want it used by g1", code)
	}
	access, grant, err := f.s.LookupFacadeToken("acc-g1")
	if err != nil || access.Kind != KindAccess || !access.Expires.Equal(now.Add(accessTTL)) || grant.ID != "g1" {
		t.Fatalf("access token = %+v, %+v, %v", access, grant, err)
	}
	refresh, _, err := f.s.LookupFacadeToken("ref-g1")
	if err != nil || refresh.Kind != KindRefresh || !refresh.Expires.Equal(now.Add(refreshTTL)) || !refresh.Used.IsZero() {
		t.Fatalf("refresh token = %+v, %v", refresh, err)
	}
	if _, _, err := f.s.LookupFacadeToken("nope"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("LookupFacadeToken(unknown) = %v", err)
	}
}

func TestExchangeCodeCapsTheGrantByTheTokenTTL(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.issue("alice", "k1", "")
	ex := testExchange("k1", "g1")
	ex.TokenTTL = 10 * 24 * time.Hour
	g, _, err := f.s.ExchangeCode(ex, nil)
	if err != nil {
		t.Fatal(err)
	}
	end := testEpoch.Add(ex.TokenTTL)
	if !g.Expires.Equal(end) {
		t.Fatalf("grant expires %v, want %v", g.Expires, end)
	}
	if rt, _, _ := f.s.LookupFacadeToken("ref-g1"); !rt.Expires.Equal(end) {
		t.Fatalf("refresh token expires %v, want the grant's %v", rt.Expires, end)
	}

	// A refresh near the end gets neither a longer access token nor a longer
	// grant than the cap allows.
	f.clock.Advance(10*24*time.Hour - 10*time.Minute)
	r := testRefresh("ref-g1", "acc2", "ref2")
	r.TokenTTL = ex.TokenTTL
	g, err = f.s.Refresh(r, nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !g.Expires.Equal(end) {
		t.Fatalf("grant expires %v after a refresh, want it capped at %v", g.Expires, end)
	}
	if at, _, _ := f.s.LookupFacadeToken("acc2"); !at.Expires.Equal(end) {
		t.Fatalf("access token expires %v, want %v", at.Expires, end)
	}
}

// TestRefreshAfterTheTokenTTLWasLowered: a grant made with no TokenTTL and
// refreshed after the operator set one that its age passes is over: the
// refresh is ErrGrantInvalid and changes nothing, instead of a pair that is
// born expired.
func TestRefreshAfterTheTokenTTLWasLowered(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	f.clock.Advance(2 * time.Hour)
	r := testRefresh("ref-g1", "acc2", "ref2")
	r.TokenTTL = time.Hour
	if _, err := f.s.Refresh(r, nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("Refresh past the lowered TTL: err = %v, want ErrGrantInvalid", err)
	}
	if rt, _, err := f.s.LookupFacadeToken("ref-g1"); err != nil || !rt.Used.IsZero() {
		t.Fatalf("the refresh token = %+v, %v, want it unused", rt, err)
	}
	for _, hash := range []string{"acc2", "ref2"} {
		if _, _, err := f.s.LookupFacadeToken(hash); !errors.Is(err, ErrUnknownToken) {
			t.Fatalf("token %s was stored: %v", hash, err)
		}
	}
	// Exactly at the end of the TTL the grant is over too; with the TTL a
	// little longer the same token rotates.
	r.TokenTTL = 2 * time.Hour
	if _, err := f.s.Refresh(r, nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("Refresh at the TTL: err = %v, want ErrGrantInvalid", err)
	}
	r.TokenTTL = 3 * time.Hour
	g, err := f.s.Refresh(r, nil)
	if err != nil {
		t.Fatalf("Refresh inside the TTL: %v", err)
	}
	if want := testEpoch.Add(3 * time.Hour); !g.Expires.Equal(want) {
		t.Fatalf("grant expires %v, want %v", g.Expires, want)
	}
}

func TestExchangeCodeReuse(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	g := f.grant("alice", "g1", "")

	// A used code presented with a wrong binding changes nothing.
	for name, mutate := range map[string]func(*CodeExchange){
		"wrong verifier":   func(ex *CodeExchange) { ex.Challenge = "challenge-other" },
		"another client":   func(ex *CodeExchange) { ex.ClientID = "client-2" },
		"another redirect": func(ex *CodeExchange) { ex.RedirectURI = testRedirect + "x" },
		"another resource": func(ex *CodeExchange) { ex.Resource = "https://other.example/mcp" },
	} {
		ex := testExchange("code-g1", "g2")
		mutate(&ex)
		if _, _, err := f.s.ExchangeCode(ex, nil); !errors.Is(err, ErrBindingMismatch) && !errors.Is(err, ErrResourceMismatch) {
			t.Fatalf("%s: err = %v, want a binding error", name, err)
		}
		if got := f.getGrant("g1"); !got.Live(f.clock.Now()) {
			t.Fatalf("%s revoked the grant: %+v", name, got)
		}
	}

	// With the right bindings the second use revokes the grant it made.
	f.clock.Advance(time.Minute)
	revoked, _, err := f.s.ExchangeCode(testExchange("code-g1", "g2"), nil)
	if !errors.Is(err, ErrCodeReused) {
		t.Fatalf("second exchange: err = %v, want ErrCodeReused", err)
	}
	if revoked.ID != g.ID || revoked.RevokedReason != RevokedCodeReuse || !revoked.Revoked.Equal(f.clock.Now()) {
		t.Fatalf("the revoked grant = %+v", revoked)
	}
	for _, hash := range []string{"acc-g1", "ref-g1"} {
		if tok, _, _ := f.s.LookupFacadeToken(hash); tok.Revoked.IsZero() {
			t.Fatalf("token %s of the revoked grant is not revoked", hash)
		}
	}
	if f.rows("oauth_grants") != 1 {
		t.Fatal("the reuse created a grant")
	}
	// The third time the grant is already revoked: nothing to report.
	if _, _, err := f.s.ExchangeCode(testExchange("code-g1", "g3"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("third exchange: err = %v, want ErrGrantInvalid", err)
	}
	// Once the code expired it is simply unknown.
	f.exec(`UPDATE oauth_grants SET revoked = 0, revoked_reason = ''`)
	f.clock.Advance(codeTTL)
	if _, _, err := f.s.ExchangeCode(testExchange("code-g1", "g4"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("expired used code: err = %v, want ErrGrantInvalid", err)
	}
	if got := f.getGrant("g1"); !got.Revoked.IsZero() {
		t.Fatalf("an expired code revoked a grant: %+v", got)
	}
}

func TestExchangeCodeRefusedByTheAccountLeavesTheCodeUnused(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.issue("alice", "k1", "")
	deny := true
	check := func(Identity) error {
		if deny {
			return errors.New("denied")
		}
		return nil
	}
	if _, _, err := f.s.ExchangeCode(testExchange("k1", "g1"), check); !errors.Is(err, ErrGrantRefused) {
		t.Fatalf("denied: err = %v", err)
	}
	deny = false
	if _, _, err := f.s.ExchangeCode(testExchange("k1", "g1"), check); err != nil {
		t.Fatalf("after the deny was lifted: %v", err)
	}
}

func TestExchangeCodeInputs(t *testing.T) {
	f := newOAuthFixture(t)
	for name, ex := range map[string]CodeExchange{
		"no code":    {GrantID: "g", AccessHash: "a", RefreshHash: "r", FamilyHash: "f", AccessTTL: 1, RefreshTTL: 1},
		"no grant":   {CodeHash: "c", AccessHash: "a", RefreshHash: "r", FamilyHash: "f", AccessTTL: 1, RefreshTTL: 1},
		"no ttl":     {CodeHash: "c", GrantID: "g", AccessHash: "a", RefreshHash: "r", FamilyHash: "f"},
		"no refresh": {CodeHash: "c", GrantID: "g", AccessHash: "a", FamilyHash: "f", AccessTTL: 1, RefreshTTL: 1},
		"no family":  {CodeHash: "c", GrantID: "g", AccessHash: "a", RefreshHash: "r", AccessTTL: 1, RefreshTTL: 1},
	} {
		if _, _, err := f.s.ExchangeCode(ex, nil); err == nil || errors.Is(err, ErrGrantInvalid) {
			t.Fatalf("%s: err = %v, want an input error", name, err)
		}
	}
	if _, err := f.s.Refresh(RefreshExchange{}, nil); err == nil {
		t.Fatal("Refresh without input succeeded")
	}
}

func TestGrantCapRevokesTheOldest(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.account("bob")
	var superseded []Grant
	exchange := func(login, id string) {
		f.issue(login, "code-"+id, "")
		ex := testExchange("code-"+id, id)
		ex.MaxGrants = 2
		var err error
		if _, superseded, err = f.s.ExchangeCode(ex, nil); err != nil {
			t.Fatalf("ExchangeCode(%s): %v", id, err)
		}
		f.clock.Advance(time.Second)
	}
	exchange("bob", "b1")
	exchange("alice", "g1")
	exchange("alice", "g2")
	if len(superseded) != 0 {
		t.Fatalf("superseded = %+v before the cap", superseded)
	}
	exchange("alice", "g3")
	if len(superseded) != 1 || superseded[0].ID != "g1" || superseded[0].RevokedReason != RevokedSuperseded {
		t.Fatalf("superseded = %+v, want g1 as revoked", superseded)
	}
	if got := f.getGrant("g1"); got.RevokedReason != RevokedSuperseded || got.Revoked.IsZero() {
		t.Fatalf("g1 = %+v, want superseded", got)
	}
	if tok, _, _ := f.s.LookupFacadeToken("ref-g1"); tok.Revoked.IsZero() {
		t.Fatal("the tokens of the superseded grant are not revoked")
	}
	for _, id := range []string{"g2", "g3", "b1"} {
		if got := f.getGrant(id); !got.Live(f.clock.Now()) {
			t.Fatalf("%s = %+v, want live", id, got)
		}
	}
	grants, err := f.s.ListGrants("alice")
	if err != nil || len(grants) != 2 || grants[0].ID != "g2" || grants[1].ID != "g3" {
		t.Fatalf("ListGrants = %+v, %v", grants, err)
	}
}

func TestExpiredGrantsAreNotLive(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	f.clock.Advance(refreshTTL)
	// The refresh token of g1 expired, so g1 is not live: the cap of one does
	// not revoke it, and it is not listed.
	f.issue("alice", "k2", "")
	ex := testExchange("k2", "g2")
	ex.MaxGrants = 1
	if _, _, err := f.s.ExchangeCode(ex, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.getGrant("g1"); got.RevokedReason != "" || !got.Revoked.IsZero() || got.Live(f.clock.Now()) {
		t.Fatalf("g1 = %+v, want expired and not revoked", got)
	}
	grants, err := f.s.ListGrants("alice")
	if err != nil || len(grants) != 1 || grants[0].ID != "g2" {
		t.Fatalf("ListGrants = %+v, %v, want only g2", grants, err)
	}
}

func TestRefreshRotates(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	f.clock.Advance(40 * time.Minute)
	moved := f.clock.Now()

	g, err := f.s.Refresh(testRefresh("ref-g1", "acc2", "ref2"), nil)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !g.Expires.Equal(moved.Add(refreshTTL)) || g.ID != "g1" {
		t.Fatalf("grant = %+v, want its expiry moved to the new refresh token's", g)
	}
	old, _, _ := f.s.LookupFacadeToken("ref-g1")
	if !old.Used.Equal(moved) {
		t.Fatalf("the old refresh token = %+v, want it used", old)
	}
	if tok, _, err := f.s.LookupFacadeToken("ref2"); err != nil || tok.Kind != KindRefresh || !tok.Expires.Equal(moved.Add(refreshTTL)) {
		t.Fatalf("new refresh token = %+v, %v", tok, err)
	}
	if tok, _, err := f.s.LookupFacadeToken("acc2"); err != nil || tok.Kind != KindAccess || !tok.Expires.Equal(moved.Add(accessTTL)) {
		t.Fatalf("new access token = %+v, %v", tok, err)
	}
	// The earlier access token stays live to its own expiry.
	first, _, _ := f.s.LookupFacadeToken("acc-g1")
	if !first.Revoked.IsZero() || first.Expired(f.clock.Now()) {
		t.Fatalf("the earlier access token = %+v", first)
	}
	f.clock.Advance(30 * time.Minute)
	if first, _, _ = f.s.LookupFacadeToken("acc-g1"); !first.Expired(f.clock.Now()) {
		t.Fatal("the earlier access token did not expire with its own lifetime")
	}
}

func TestRefreshRefusals(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(f *oauthFixture)
		mutate func(r *RefreshExchange)
		check  func(Identity) error
		want   error
	}{
		{name: "unknown token", mutate: func(r *RefreshExchange) { r.RefreshHash = "nope" }, want: ErrGrantInvalid},
		{name: "an access token", mutate: func(r *RefreshExchange) { r.RefreshHash = "acc-g1" }, want: ErrGrantInvalid},
		{name: "another client", mutate: func(r *RefreshExchange) { r.ClientID = "client-2" }, want: ErrBindingMismatch},
		{name: "another resource", mutate: func(r *RefreshExchange) { r.Resource = "https://other.example/mcp" }, want: ErrResourceMismatch},
		{name: "not the current resource", mutate: func(r *RefreshExchange) { r.CurrentResource = "https://moved.example/mcp" }, want: ErrGrantRefused},
		{name: "expired", setup: func(f *oauthFixture) { f.clock.Advance(refreshTTL) }, want: ErrGrantInvalid},
		{
			name:  "revoked grant",
			setup: func(f *oauthFixture) { _, _ = f.s.RevokeGrant("g1", RevokedClient) },
			want:  ErrGrantInvalid,
		},
		{
			name:  "the login changed subject",
			setup: func(f *oauthFixture) { f.exec(`UPDATE identities SET subject = 'other' WHERE login = 'alice'`) },
			want:  ErrGrantRefused,
		},
		{
			name:  "the parent token was revoked",
			setup: func(f *oauthFixture) { f.exec(`UPDATE tokens SET revoked = 5 WHERE hash = 'parent'`) },
			want:  ErrGrantRefused,
		},
		{name: "the policy denies the login", check: func(Identity) error { return errors.New("denied") }, want: ErrGrantRefused},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newOAuthFixture(t)
			f.account("alice")
			f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('parent', 'alice', 'user', 1, 0, 0)`)
			f.grant("alice", "g1", "parent")
			if tc.setup != nil {
				tc.setup(f)
			}
			rows := f.rows("oauth_tokens")
			r := testRefresh("ref-g1", "acc2", "ref2")
			if tc.mutate != nil {
				tc.mutate(&r)
			}
			before := f.getGrant("g1")
			if _, err := f.s.Refresh(r, tc.check); !errors.Is(err, tc.want) {
				t.Fatalf("Refresh: err = %v, want %v", err, tc.want)
			}
			if f.rows("oauth_tokens") != rows {
				t.Fatal("a refused refresh stored tokens")
			}
			if after := f.getGrant("g1"); after != before {
				t.Fatalf("a refused refresh changed the grant: %+v -> %+v", before, after)
			}
			if tok, _, _ := f.s.LookupFacadeToken("ref-g1"); !tok.Used.IsZero() {
				t.Fatal("a refused refresh used the token")
			}
		})
	}
}

func TestRefreshWorksAgainWhenTheRefusalIsLifted(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	deny := true
	check := func(Identity) error {
		if deny {
			return errors.New("denied")
		}
		return nil
	}
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc2", "ref2"), check); !errors.Is(err, ErrGrantRefused) {
		t.Fatalf("denied: %v", err)
	}
	deny = false
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc2", "ref2"), check); err != nil {
		t.Fatalf("after the deny was lifted: %v", err)
	}
}

func TestRefreshReuse(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc2", "ref2"), nil); err != nil {
		t.Fatal(err)
	}

	// Inside the grace the old token is invalid and revokes nothing: the
	// other request of a client that raced got the new pair.
	f.clock.Advance(29 * time.Second)
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc3", "ref3"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("inside the grace: err = %v, want ErrGrantInvalid", err)
	}
	if got := f.getGrant("g1"); !got.Revoked.IsZero() {
		t.Fatalf("the grace revoked the grant: %+v", got)
	}
	if _, _, err := f.s.LookupFacadeToken("acc3"); !errors.Is(err, ErrUnknownToken) {
		t.Fatal("a refused refresh stored an access token")
	}
	// The new token still works.
	if _, err := f.s.Refresh(testRefresh("ref2", "acc4", "ref4"), nil); err != nil {
		t.Fatalf("the new token inside the grace of the old: %v", err)
	}

	// At the grace the old token is a reuse: the family goes.
	f.clock.Advance(time.Second)
	g, err := f.s.Refresh(testRefresh("ref-g1", "acc5", "ref5"), nil)
	if !errors.Is(err, ErrTokenReused) {
		t.Fatalf("after the grace: err = %v, want ErrTokenReused", err)
	}
	if g.ID != "g1" || g.RevokedReason != RevokedRefreshReuse || g.Revoked.IsZero() {
		t.Fatalf("revoked grant = %+v", g)
	}
	for _, hash := range []string{"acc-g1", "acc2", "ref2", "acc4", "ref4"} {
		if tok, _, _ := f.s.LookupFacadeToken(hash); tok.Revoked.IsZero() {
			t.Fatalf("token %s of the family is not revoked", hash)
		}
	}
	// A repeat finds the grant revoked and reports nothing new.
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc6", "ref6"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("reuse of a revoked family: %v", err)
	}
}

func TestRefreshKeepsFewRows(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	current := "ref-g1"
	for i := range 100 {
		f.clock.Advance(time.Minute)
		next := fmt.Sprintf("ref-%d", i)
		if _, err := f.s.Refresh(testRefresh(current, fmt.Sprintf("acc-%d", i), next), nil); err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
		current = next
	}
	var rotated, live, refresh int
	now := toNanos(f.clock.Now())
	for query, dest := range map[string]*int{
		`SELECT COUNT(*) FROM oauth_tokens WHERE kind = 'refresh' AND used <> 0`:                     &rotated,
		`SELECT COUNT(*) FROM oauth_tokens WHERE kind = 'refresh' AND used = 0`:                      &refresh,
		fmt.Sprintf(`SELECT COUNT(*) FROM oauth_tokens WHERE kind = 'access' AND expires > %d`, now): &live,
	} {
		if err := f.s.db.QueryRow(query).Scan(dest); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	if rotated != 10 || refresh != 1 || live != 10 {
		t.Fatalf("rotated refresh rows %d, current %d, live access rows %d, want 10, 1 and 10", rotated, refresh, live)
	}
	// The newest rotated token is still recognised as a reuse.
	f.clock.Advance(time.Minute)
	if _, err := f.s.Refresh(testRefresh("ref-98", "acc-x", "ref-x"), nil); !errors.Is(err, ErrTokenReused) {
		t.Fatalf("the newest rotated token: err = %v, want ErrTokenReused", err)
	}
}

// TestRefreshReuseOfAPrunedToken: a rotated refresh token whose row the
// bound of KeepRefresh deleted is still known by the family it carries, and
// presenting it revokes the grant, inside the grace of its rotation too (when
// it was rotated is gone with the row). A token with no row and no known
// family, another client's request and a family whose grant is revoked
// already revoke nothing.
func TestRefreshReuseOfAPrunedToken(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	current := "ref-g1"
	for i := range 11 {
		next := fmt.Sprintf("ref-%d", i)
		if _, err := f.s.Refresh(testRefresh(current, fmt.Sprintf("acc-%d", i), next), nil); err != nil {
			t.Fatalf("rotation %d: %v", i, err)
		}
		current = next
	}
	if tok, _, err := f.s.LookupFacadeToken("ref-g1"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("the first refresh token still has its row: %+v, %v", tok, err)
	}
	pruned := testRefresh("ref-g1", "acc-x", "ref-x")
	if _, err := f.s.Refresh(pruned, nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("no family: err = %v, want ErrGrantInvalid", err)
	}
	pruned.FamilyHash = "fam-other"
	if _, err := f.s.Refresh(pruned, nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("an unknown family: err = %v, want ErrGrantInvalid", err)
	}
	pruned.FamilyHash = "fam-g1"
	pruned.ClientID = "client-2"
	if _, err := f.s.Refresh(pruned, nil); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("another client: err = %v, want ErrBindingMismatch", err)
	}
	if got := f.getGrant("g1"); !got.Revoked.IsZero() {
		t.Fatalf("a refusal revoked the grant: %+v", got)
	}
	pruned.ClientID = "client-1"
	g, err := f.s.Refresh(pruned, nil)
	if !errors.Is(err, ErrTokenReused) {
		t.Fatalf("the pruned token: err = %v, want ErrTokenReused", err)
	}
	if g.ID != "g1" || g.RevokedReason != RevokedRefreshReuse {
		t.Fatalf("revoked grant = %+v", g)
	}
	if _, err := f.s.Refresh(testRefresh(current, "acc-y", "ref-y"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("the current token after the reuse: err = %v, want ErrGrantInvalid", err)
	}
	if _, err := f.s.Refresh(pruned, nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("a repeat on the revoked grant: err = %v, want ErrGrantInvalid", err)
	}
}

func TestLookupGrantAndAccount(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('parent', 'alice', 'user', 1, 0, 0)`)
	g := f.grant("alice", "g1", "parent")
	if _, err := f.s.GetGrant("nope"); !errors.Is(err, ErrUnknownGrant) {
		t.Fatalf("GetGrant(unknown) = %v", err)
	}
	id, err := f.s.GrantAccount(g)
	if err != nil || id.Login != "alice" {
		t.Fatalf("GrantAccount = %+v, %v", id, err)
	}
	// A token whose grant row is gone is unknown.
	f.exec(`DELETE FROM oauth_grants`)
	if _, _, err := f.s.LookupFacadeToken("acc-g1"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("a token without a grant: %v", err)
	}
	for name, setup := range map[string]string{
		"subject":        `UPDATE identities SET subject = 'x'`,
		"provider":       `UPDATE identities SET provider = 'x'`,
		"identity gone":  `DELETE FROM identities`,
		"parent revoked": `UPDATE tokens SET revoked = 5`,
		"parent gone":    `DELETE FROM tokens`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newOAuthFixture(t)
			f.account("alice")
			f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('parent', 'alice', 'user', 1, 0, 0)`)
			g := f.grant("alice", "g1", "parent")
			f.exec(setup)
			if _, err := f.s.GrantAccount(g); !errors.Is(err, ErrGrantRefused) {
				t.Fatalf("GrantAccount = %v, want ErrGrantRefused", err)
			}
		})
	}
}

func TestRevokeGrant(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	if ok, err := f.s.RevokeGrant("nope", RevokedClient); err != nil || ok {
		t.Fatalf("RevokeGrant(unknown) = %v, %v", ok, err)
	}
	f.clock.Advance(time.Minute)
	if ok, err := f.s.RevokeGrant("g1", RevokedClient); err != nil || !ok {
		t.Fatalf("RevokeGrant = %v, %v", ok, err)
	}
	first := f.clock.Now()
	f.clock.Advance(time.Minute)
	if ok, err := f.s.RevokeGrant("g1", RevokedOperator); err != nil || ok {
		t.Fatalf("RevokeGrant again = %v, %v, want false", ok, err)
	}
	if got := f.getGrant("g1"); got.RevokedReason != RevokedClient || !got.Revoked.Equal(first) {
		t.Fatalf("grant = %+v, want the first revocation kept", got)
	}
}

func TestRevokeTokenRevokesGrantsPastedFromIt(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('t1', 'alice', 'user', 1, 0, 0), ('t2', 'alice', 'user', 1, 0, 0)`)
	f.grant("alice", "g1", "t1")
	f.grant("alice", "g2", "t1")
	f.grant("alice", "g3", "t2")
	f.grant("alice", "g4", "")

	n, err := f.s.RevokeToken("t1")
	if err != nil || n != 2 {
		t.Fatalf("RevokeToken = %d, %v, want 2 grants", n, err)
	}
	for _, id := range []string{"g1", "g2"} {
		if got := f.getGrant(id); got.RevokedReason != RevokedLogout || got.Revoked.IsZero() {
			t.Fatalf("%s = %+v, want revoked by logout", id, got)
		}
	}
	for _, id := range []string{"g3", "g4"} {
		if got := f.getGrant(id); !got.Revoked.IsZero() {
			t.Fatalf("%s = %+v, want live", id, got)
		}
	}
	if n, err := f.s.RevokeToken("t1"); err != nil || n != 0 {
		t.Fatalf("RevokeToken again = %d, %v", n, err)
	}
	if _, err := f.s.RevokeToken("nope"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("RevokeToken(unknown) = %v", err)
	}
}

func TestRevokeTokensForCountsGrantsAndCodes(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.account("bob")
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('t1', 'alice', 'user', 1, 0, 0), ('ts', 'alice', 'static', 1, 0, 0)`)
	f.grant("alice", "g1", "ts")
	f.grant("alice", "g2", "")
	f.grant("bob", "gb", "")
	f.issue("alice", "unused", "")
	f.issue("bob", "unused-b", "")

	r, err := f.s.RevokeTokensFor("alice")
	if err != nil {
		t.Fatalf("RevokeTokensFor: %v", err)
	}
	if want := (Revocation{Tokens: 1, SkippedStatic: 1, Grants: 2, Codes: 1}); r != want {
		t.Fatalf("RevokeTokensFor = %+v, want %+v", r, want)
	}
	for _, id := range []string{"g1", "g2"} {
		if got := f.getGrant(id); got.RevokedReason != RevokedOperator {
			t.Fatalf("%s = %+v, want revoked by the operator", id, got)
		}
	}
	if got := f.getGrant("gb"); !got.Revoked.IsZero() {
		t.Fatalf("bob's grant = %+v", got)
	}
	if _, err := f.s.GetCode("unused"); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("the unused code of alice: %v, want it deleted", err)
	}
	if _, err := f.s.GetCode("code-g1"); err != nil {
		t.Fatalf("a used code was deleted: %v", err)
	}
	if _, err := f.s.GetCode("unused-b"); err != nil {
		t.Fatalf("the code of bob: %v", err)
	}
	// Nothing to do the second time, and the static token is still skipped.
	if r, err = f.s.RevokeTokensFor("alice"); err != nil || r != (Revocation{SkippedStatic: 1}) {
		t.Fatalf("RevokeTokensFor again = %+v, %v", r, err)
	}
}

func TestRevokeTokensOfChecksTheAccount(t *testing.T) {
	f := newOAuthFixture(t)
	alice := f.account("alice")
	f.grant("alice", "g1", "")
	f.issue("alice", "approved", "")

	// The re-check judged an account that no longer holds the name.
	other := alice
	other.Subject = "somebody-else"
	if r, err := f.s.RevokeTokensOf(other, RevokedLeftOrg, ""); !errors.Is(err, ErrUnknownIdentity) || r != (Revocation{}) {
		t.Fatalf("RevokeTokensOf(other subject) = %+v, %v, want ErrUnknownIdentity", r, err)
	}
	if got := f.getGrant("g1"); !got.Revoked.IsZero() {
		t.Fatalf("the grant of the holder was revoked: %+v", got)
	}
	if _, err := f.s.GetCode("approved"); err != nil {
		t.Fatalf("the code of the holder was deleted: %v", err)
	}

	r, err := f.s.RevokeTokensOf(alice, RevokedLeftOrg, "")
	if err != nil || r.Grants != 1 || r.Codes != 1 {
		t.Fatalf("RevokeTokensOf(holder) = %+v, %v, want one grant and one code", r, err)
	}
	if got := f.getGrant("g1"); got.RevokedReason != RevokedLeftOrg {
		t.Fatalf("g1 = %+v, want left_org", got)
	}
	// A code approved before the re-check cannot be exchanged after it.
	if _, _, err := f.s.ExchangeCode(testExchange("approved", "g2"), nil); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("exchange of a deleted code: %v, want ErrGrantInvalid", err)
	}
}

func TestPruneOAuthCodes(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.issue("alice", "k1", "")
	end := testEpoch.Add(codeTTL)

	f.clock.Set(end.Add(time.Hour - time.Nanosecond))
	if p, err := f.s.PruneOAuth(f.clock.Now()); err != nil || p.Codes != 0 {
		t.Fatalf("just before the age: %+v, %v", p, err)
	}
	f.clock.Set(end.Add(time.Hour))
	if p, err := f.s.PruneOAuth(f.clock.Now()); err != nil || p.Codes != 1 {
		t.Fatalf("at the age: %+v, %v", p, err)
	}
	if f.rows("oauth_codes") != 0 {
		t.Fatal("the code is still stored")
	}
}

func TestPruneOAuthGrantsAndTokens(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "revoked", "")
	f.grant("alice", "expiring", "")
	f.grant("alice", "kept", "")
	f.clock.Advance(time.Hour)
	if _, err := f.s.RevokeGrant("revoked", RevokedClient); err != nil {
		t.Fatal(err)
	}
	revokedAt := f.clock.Now()

	// Access tokens go as soon as they expired, whatever else holds.
	f.clock.Set(testEpoch.Add(accessTTL - time.Nanosecond))
	p, _ := f.s.PruneOAuth(f.clock.Now())
	if p.Tokens != 0 {
		t.Fatalf("an unexpired access token was pruned: %+v", p)
	}
	f.clock.Set(testEpoch.Add(accessTTL))
	p, err := f.s.PruneOAuth(f.clock.Now())
	if err != nil || p.Tokens != 3 {
		t.Fatalf("expired access tokens: %+v, %v, want 3 deleted", p, err)
	}

	// A grant revoked less than a day ago stays, at a day it goes with its
	// refresh token.
	f.clock.Set(revokedAt.Add(24*time.Hour - time.Nanosecond))
	if p, _ = f.s.PruneOAuth(f.clock.Now()); p.Grants != 0 || p.Tokens != 0 {
		t.Fatalf("just before the age: %+v", p)
	}
	f.clock.Set(revokedAt.Add(24 * time.Hour))
	if p, _ = f.s.PruneOAuth(f.clock.Now()); p.Grants != 1 || p.Tokens != 1 {
		t.Fatalf("at the age: %+v, want the revoked grant and its refresh token", p)
	}
	if _, err := f.s.GetGrant("revoked"); !errors.Is(err, ErrUnknownGrant) {
		t.Fatalf("GetGrant(revoked) = %v", err)
	}

	// Expired grants go a day after their expiry, with their refresh tokens.
	end := testEpoch.Add(refreshTTL)
	f.clock.Set(end.Add(24*time.Hour - time.Nanosecond))
	if p, _ = f.s.PruneOAuth(f.clock.Now()); p.Grants != 0 || p.Tokens != 0 {
		t.Fatalf("expired grants before the age: %+v", p)
	}
	f.clock.Set(end.Add(24 * time.Hour))
	if p, _ = f.s.PruneOAuth(f.clock.Now()); p.Grants != 2 || p.Tokens != 2 {
		t.Fatalf("expired grants at the age: %+v, want two grants and two refresh tokens", p)
	}
	if f.rows("oauth_grants") != 0 || f.rows("oauth_tokens") != 0 {
		t.Fatal("rows of pruned grants remain")
	}
}

func TestPruneOAuthRotatedRefreshTokens(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.grant("alice", "g1", "")
	if _, err := f.s.Refresh(testRefresh("ref-g1", "acc2", "ref2"), nil); err != nil {
		t.Fatal(err)
	}
	// The rotated token expires a day before the grant would be pruned only
	// when the grant is refreshed again: here it is the one refresh token that
	// expired more than a day ago while the grant lives on.
	f.clock.Advance(20 * 24 * time.Hour)
	if _, err := f.s.Refresh(testRefresh("ref2", "acc3", "ref3"), nil); err != nil {
		t.Fatal(err)
	}
	old := testEpoch.Add(refreshTTL)
	f.clock.Set(old.Add(24*time.Hour - time.Nanosecond))
	if p, _ := f.s.PruneOAuth(f.clock.Now()); p.Tokens != 0 && f.rows("oauth_tokens") < 3 {
		t.Fatalf("pruned too early: %+v", p)
	}
	before := f.rows("oauth_tokens")
	f.clock.Set(old.Add(24 * time.Hour))
	p, err := f.s.PruneOAuth(f.clock.Now())
	if err != nil || p.Tokens < 1 || f.rows("oauth_tokens") >= before {
		t.Fatalf("at the age: %+v, %v, rows %d -> %d", p, err, before, f.rows("oauth_tokens"))
	}
	if _, _, err := f.s.LookupFacadeToken("ref-g1"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("the first rotated refresh token: %v, want it pruned", err)
	}
	if _, _, err := f.s.LookupFacadeToken("ref3"); err != nil {
		t.Fatalf("the current refresh token was pruned: %v", err)
	}
}

func TestPruneOAuthRevokesGrantsOfAGoneParent(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.exec(`INSERT INTO tokens (hash, login, label, created, expires, revoked) VALUES ('gone', 'alice', 'static', 1, 0, 0), ('revoked', 'alice', 'user', 1, 0, 0), ('alive', 'alice', 'user', 1, 0, 0), ('moved', 'alice', 'user', 1, 0, 0)`)
	f.grant("alice", "g-gone", "gone")
	f.grant("alice", "g-revoked", "revoked")
	f.grant("alice", "g-alive", "alive")
	f.grant("alice", "g-none", "")
	f.grant("alice", "g-moved", "moved")
	f.exec(`DELETE FROM tokens WHERE hash = 'gone'`)
	f.exec(`UPDATE tokens SET revoked = 5 WHERE hash = 'revoked'`)
	// The token row is alive but is bob's now: alice's grant lost its parent.
	f.exec(`UPDATE tokens SET login = 'bob' WHERE hash = 'moved'`)

	f.clock.Advance(time.Minute)
	p, err := f.s.PruneOAuth(f.clock.Now())
	if err != nil || len(p.Orphaned) != 3 {
		t.Fatalf("PruneOAuth = %+v, %v, want three orphaned grants", p, err)
	}
	if p.Orphaned[0].ID != "g-gone" || p.Orphaned[1].ID != "g-revoked" || p.Orphaned[2].ID != "g-moved" ||
		p.Orphaned[0].RevokedReason != RevokedParentGone || p.Orphaned[0].Login != "alice" {
		t.Fatalf("orphaned = %+v", p.Orphaned)
	}
	for _, id := range []string{"g-gone", "g-revoked", "g-moved"} {
		if got := f.getGrant(id); got.RevokedReason != RevokedParentGone || !got.Revoked.Equal(f.clock.Now()) {
			t.Fatalf("%s = %+v", id, got)
		}
		if tok, _, _ := f.s.LookupFacadeToken("ref-" + id); tok.Revoked.IsZero() {
			t.Fatalf("the refresh token of %s is not revoked", id)
		}
	}
	for _, id := range []string{"g-alive", "g-none"} {
		if got := f.getGrant(id); !got.Revoked.IsZero() {
			t.Fatalf("%s = %+v, want live", id, got)
		}
	}
	// Once revoked they are not reported again.
	if p, _ = f.s.PruneOAuth(f.clock.Now()); len(p.Orphaned) != 0 {
		t.Fatalf("second prune = %+v", p)
	}
}

func TestPruneOAuthClients(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	for _, id := range []string{"unexchanged", "exchanged", "busy"} {
		if _, err := registerClient(t, f.s, id, 10); err != nil {
			t.Fatal(err)
		}
	}
	// "exchanged" had a code exchanged and is idle; "busy" has a live grant.
	if err := f.s.TouchClient("exchanged", true); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE oauth_clients SET exchanged = 1 WHERE id = 'busy'`)
	f.issue("alice", "k1", "")
	f.exec(`UPDATE oauth_codes SET client_id = 'busy'`)
	ex := testExchange("k1", "g1")
	ex.ClientID = "busy"
	if _, _, err := f.s.ExchangeCode(ex, nil); err != nil {
		t.Fatal(err)
	}

	// Never exchanged: gone at a day.
	f.clock.Set(testEpoch.Add(24*time.Hour - time.Nanosecond))
	if p, _ := f.s.PruneOAuth(f.clock.Now()); p.Clients != 0 {
		t.Fatalf("just before a day: %+v", p)
	}
	f.clock.Set(testEpoch.Add(24 * time.Hour))
	if p, _ := f.s.PruneOAuth(f.clock.Now()); p.Clients != 1 {
		t.Fatalf("at a day: %+v, want the unexchanged client", p)
	}
	if _, err := f.s.GetClient("unexchanged"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("GetClient(unexchanged) = %v", err)
	}

	// Exchanged but idle: gone 365 days after its last use. "busy" keeps its
	// row while its grant is live.
	used := testEpoch
	f.clock.Set(used.Add(365*24*time.Hour - time.Nanosecond))
	f.exec(`UPDATE oauth_grants SET expires = ?`, toNanos(used.Add(400*24*time.Hour)))
	if p, _ := f.s.PruneOAuth(f.clock.Now()); p.Clients != 0 {
		t.Fatalf("just before a year: %+v", p)
	}
	f.clock.Set(used.Add(365 * 24 * time.Hour))
	p, _ := f.s.PruneOAuth(f.clock.Now())
	if p.Clients != 1 {
		t.Fatalf("at a year: %+v, want the idle client", p)
	}
	if _, err := f.s.GetClient("exchanged"); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("GetClient(exchanged) = %v", err)
	}
	if _, err := f.s.GetClient("busy"); err != nil {
		t.Fatalf("the client with a live grant was pruned: %v", err)
	}
}

func TestOAuthSurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth.db")
	clock := newFakeClock()
	s, err := Open(path, WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	f := &oauthFixture{t: t, s: s, clock: clock}
	f.account("alice")
	f.grant("alice", "g1", "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, _, err := s.LookupFacadeToken("acc-g1"); err != nil {
		t.Fatalf("LookupFacadeToken after a reopen: %v", err)
	}
}

func TestDeleteCodeAndCountCodes(t *testing.T) {
	f := newOAuthFixture(t)
	f.account("alice")
	f.account("bob")
	f.issue("alice", "c1", "")
	f.issue("alice", "c2", "")
	f.issue("bob", "c3", "")

	if n, err := f.s.CountCodes("alice"); err != nil || n != 2 {
		t.Fatalf("CountCodes(alice) = %d, %v, want 2", n, err)
	}
	if ok, err := f.s.DeleteCode("c1"); err != nil || !ok {
		t.Fatalf("DeleteCode(c1) = %v, %v", ok, err)
	}
	if ok, err := f.s.DeleteCode("c1"); err != nil || ok {
		t.Fatalf("DeleteCode(c1) again = %v, %v, want false", ok, err)
	}
	if _, err := f.s.GetCode("c1"); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("GetCode(c1) = %v, want ErrGrantInvalid", err)
	}
	if n, _ := f.s.CountCodes("alice"); n != 1 {
		t.Fatalf("CountCodes(alice) = %d, want 1", n)
	}
	if n, _ := f.s.CountCodes("bob"); n != 1 {
		t.Fatalf("CountCodes(bob) = %d, want bob's code untouched", n)
	}
}
