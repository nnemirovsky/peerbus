package main

import (
	"bytes"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// run runs one command of the binary and returns its exit code and what it
// printed.
func run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = dispatch(args, &out, &errb)
	return code, out.String(), errb.String()
}

// issuedHash returns the hash of a made-up token the broker could have
// issued. The hash is what the store holds.
func issuedHash(name string) string {
	return identity.HashToken("issued-token-" + name + "-" + strings.Repeat("z", 24))
}

// tokenDB creates the database of a GitHub broker that alice logged in to
// three times: one token is live, one was revoked and one has expired. bob
// never got a token. It returns the path and the hashes of alice's tokens.
func tokenDB(t *testing.T) (path string, live, revoked, expired string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "peerbus.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()
	for _, id := range []store.Identity{
		{Login: "alice", Provider: identity.ProviderGitHub, Subject: "1001", Via: identity.ViaOrg("example-org")},
		{Login: "bob", Provider: identity.ProviderGitHub, Subject: "2002", Via: identity.ViaUser},
	} {
		if _, _, err := st.UpsertIdentity(id); err != nil {
			t.Fatalf("UpsertIdentity(%s): %v", id.Login, err)
		}
	}
	live, revoked, expired = issuedHash("live"), issuedHash("revoked"), issuedHash("expired")
	for hash, expires := range map[string]time.Time{
		live:    {},
		revoked: {},
		expired: time.Now().Add(-time.Hour),
	} {
		if _, err := st.CreateToken(store.Token{Hash: hash, Login: "alice", Label: "login", Expires: expires}); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}
	if _, err := st.RevokeToken(revoked); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	return path, live, revoked, expired
}

// auditCount returns the number of rows in the audit log of a database.
func auditCount(t *testing.T, path string) int64 {
	t.Helper()
	st, err := store.OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit: %v", err)
	}
	defer func() { _ = st.Close() }()
	n, err := st.AuditCount()
	if err != nil {
		t.Fatalf("AuditCount: %v", err)
	}
	return n
}

// usableTokens returns the hashes of the tokens of a login that still work,
// sorted.
func usableTokens(t *testing.T, path, login string) []string {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	rows, err := st.ListTokens(login)
	if err != nil {
		t.Fatalf("ListTokens: %v", err)
	}
	var usable []string
	for _, row := range rows {
		if !row.Revoked() && !row.Expired(time.Now()) {
			usable = append(usable, row.Hash)
		}
	}
	slices.Sort(usable)
	return usable
}

// TestTokenList: `token list` shows the identity and every token row of a
// login with its state, and never a hash in full.
func TestTokenList(t *testing.T) {
	db, live, revoked, expired := tokenDB(t)

	code, out, errb := run("token", "list", "--login", "alice", "--db", db)
	if code != 0 {
		t.Fatalf("token list exit %d (stderr=%q)", code, errb)
	}
	if !strings.Contains(out, "login alice, provider github, admitted via org:example-org") {
		t.Errorf("stdout does not describe the identity:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[1], "HASH") {
		t.Fatalf("stdout = %d lines, want the identity, a header and three tokens:\n%s", len(lines), out)
	}
	for hash, state := range map[string]string{live: "active", revoked: "revoked ", expired: "expired"} {
		var line string
		for _, l := range lines[2:] {
			if strings.HasPrefix(l, hash[:tokenHashShown]+"…") {
				line = l
			}
		}
		switch {
		case line == "":
			t.Errorf("no line starts with the first %d characters of %s:\n%s", tokenHashShown, hash, out)
		case !strings.Contains(line, state) || !strings.Contains(line, "login"):
			t.Errorf("line %q, want the label login and the state %q", line, state)
		}
		if strings.Contains(out, hash) {
			t.Errorf("stdout holds a hash in full:\n%s", out)
		}
	}
	if !strings.Contains(out, "never") {
		t.Errorf("a token without an expiry is not shown as such:\n%s", out)
	}

	// The login is matched without regard to case, and the flags may come
	// before the verb.
	if code, again, _ := run("token", "--db", db, "--login", "Alice", "list"); code != 0 || again != out {
		t.Errorf("token --login Alice list = exit %d with\n%s\nwant the same as before", code, again)
	}
	// A login without tokens.
	code, out, _ = run("token", "list", "--login", "bob", "--db", db)
	if code != 0 || !strings.Contains(out, "login bob, provider github, admitted via user") || !strings.Contains(out, "no tokens") {
		t.Errorf("token list for a login without tokens = exit %d with\n%s", code, out)
	}
	if n := auditCount(t, db); n != 0 {
		t.Errorf("token list appended %d audit rows", n)
	}
}

// TestTokenRevoke: `token revoke` revokes the tokens the broker issued to a
// login, says how many, and appends nothing to the audit log.
func TestTokenRevoke(t *testing.T) {
	db, live, _, _ := tokenDB(t)
	if got := usableTokens(t, db, "alice"); !slices.Equal(got, []string{live}) {
		t.Fatalf("usable tokens before = %v, want the live one", got)
	}

	code, out, errb := run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 || errb != "" {
		t.Fatalf("token revoke exit %d (stdout=%q stderr=%q)", code, out, errb)
	}
	// The live one and the expired one were not revoked yet.
	if !strings.Contains(out, "revoked 2 token(s) of alice") {
		t.Errorf("stdout = %q, want the number of revoked tokens", out)
	}
	if got := usableTokens(t, db, "alice"); len(got) != 0 {
		t.Errorf("usable tokens after = %v, want none", got)
	}

	// Nothing is left to revoke: that is no failure.
	code, out, errb = run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 || errb != "" || !strings.Contains(out, "revoked 0 token(s) of alice") {
		t.Errorf("second token revoke = exit %d (stdout=%q stderr=%q)", code, out, errb)
	}
	if n := auditCount(t, db); n != 0 {
		t.Errorf("token revoke appended %d audit rows", n)
	}
	if strings.Contains(out, live) {
		t.Errorf("stdout holds a hash in full: %q", out)
	}
}

// TestTokenRevoke_NextToRunningBroker: the command works on the database of
// a broker that is running. A token the broker issued stops working at the
// next request; a token of the static configuration is refused, with a
// message that names the variable it is controlled by, and goes on working.
func TestTokenRevoke_NextToRunningBroker(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	b, _ := assemble(t, db, map[string]string{
		broker.EnvStaticTokens: "alice:" + staticToken("alice") + ",bob:" + staticToken("bob"),
	})
	srv := httptest.NewServer(b.svc.Handler())
	t.Cleanup(srv.Close)
	issued, _, err := b.svc.IssueToken("alice", "login")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	for _, token := range []string{issued, staticToken("alice")} {
		if status, _ := whoami(t, srv.URL, token); status != http.StatusOK {
			t.Fatalf("whoami before the revocation = %d, want 200", status)
		}
	}
	before := auditEvents(t, b.store)

	// bob has static tokens only: nothing is revoked, and that is a failure.
	code, out, errb := run("token", "revoke", "--login", "bob", "--db", db)
	if code != 1 {
		t.Errorf("token revoke for a static login exit %d, want 1 (stdout=%q stderr=%q)", code, out, errb)
	}
	if !strings.Contains(out, "revoked 0 token(s) of bob") ||
		!strings.Contains(errb, "1 static token(s) of bob were not revoked") || !strings.Contains(errb, broker.EnvStaticTokens) {
		t.Errorf("stdout=%q stderr=%q, want the refusal that names %s", out, errb, broker.EnvStaticTokens)
	}
	if status, _ := whoami(t, srv.URL, staticToken("bob")); status != http.StatusOK {
		t.Errorf("whoami with the refused static token = %d, want 200", status)
	}

	// alice has both kinds: the issued one goes, the static one stays.
	code, out, errb = run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 {
		t.Errorf("token revoke exit %d, want 0 (stdout=%q stderr=%q)", code, out, errb)
	}
	if !strings.Contains(out, "revoked 1 token(s) of alice") || !strings.Contains(errb, broker.EnvStaticTokens) {
		t.Errorf("stdout=%q stderr=%q, want one revoked token and the note on the static one", out, errb)
	}
	if status, _ := whoami(t, srv.URL, issued); status != http.StatusUnauthorized {
		t.Errorf("whoami with the revoked token = %d, want 401", status)
	}
	if status, _ := whoami(t, srv.URL, staticToken("alice")); status != http.StatusOK {
		t.Errorf("whoami with the static token = %d, want 200", status)
	}

	// The list shows both, next to the broker as well.
	code, out, _ = run("token", "list", "--login", "alice", "--db", db)
	if code != 0 || !strings.Contains(out, "static") || !strings.Contains(out, "revoked ") {
		t.Errorf("token list = exit %d with\n%s", code, out)
	}
	// The audit log belongs to the broker process: the command wrote nothing.
	if after := auditEvents(t, b.store); !slices.Equal(after, before) {
		t.Errorf("the token commands appended audit rows: %v", after[len(before):])
	}
	for _, text := range []string{out, errb} {
		if strings.Contains(text, issued) || strings.Contains(text, staticToken("alice")) {
			t.Errorf("the output holds a token: %q", text)
		}
	}
}

// TestToken_Failures: a login nobody knows, a path without a database and a
// v1 database fail with exit 1, and none of them changes anything.
func TestToken_Failures(t *testing.T) {
	db, live, _, _ := tokenDB(t)

	for _, verb := range []string{"list", "revoke"} {
		code, out, errb := run("token", verb, "--login", "carol", "--db", db)
		if code != 1 || out != "" || !strings.Contains(errb, `the login "carol" has never logged in`) {
			t.Errorf("token %s for an unknown login = exit %d (stdout=%q stderr=%q)", verb, code, out, errb)
		}

		missing := filepath.Join(t.TempDir(), "missing.db")
		code, out, errb = run("token", verb, "--login", "alice", "--db", missing)
		if code != 1 || out != "" || !strings.Contains(errb, "open the database") {
			t.Errorf("token %s without a database = exit %d (stdout=%q stderr=%q)", verb, code, out, errb)
		}
		if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("token %s created %s (stat: %v)", verb, missing, err)
		}

		v1 := buildV1(t)
		code, out, errb = run("token", verb, "--login", "alice", "--db", v1)
		if code != 1 || out != "" || !strings.Contains(errb, "is a v1 database") || !strings.Contains(errb, "peerbus serve") {
			t.Errorf("token %s on a v1 database = exit %d (stdout=%q stderr=%q)", verb, code, out, errb)
		}
		if got := v1State(t, v1); got != v1Untouched {
			t.Errorf("token %s changed the v1 database: it holds %q, want %q", verb, got, v1Untouched)
		}
	}
	if got := usableTokens(t, db, "alice"); !slices.Equal(got, []string{live}) {
		t.Errorf("usable tokens after the failed commands = %v, want the live one", got)
	}
}

// TestToken_Usage: a missing verb, a missing login and anything the command
// does not take are usage errors, and none of them touches a database.
func TestToken_Usage(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no verb", []string{"token"}, "usage: peerbus token"},
		{"flags and no verb", []string{"token", "--login", "alice", "--db", db}, "usage: peerbus token"},
		{"an unknown verb", []string{"token", "issue", "--login", "alice", "--db", db}, "usage: peerbus token"},
		{"list without a login", []string{"token", "list", "--db", db}, "--login is required"},
		{"revoke without a login", []string{"token", "revoke", "--db", db}, "--login is required"},
		{"an empty login", []string{"token", "list", "--login", "", "--db", db}, "--login is required"},
		{"a malformed login", []string{"token", "revoke", "--login", "alice/laptop", "--db", db}, "--login"},
		{"an extra argument", []string{"token", "list", "--login", "alice", "--db", db, "extra"}, "usage: peerbus token"},
		{"an unknown flag", []string{"token", "list", "--login", "alice", "--all"}, "usage: peerbus token"},
		{"an unknown flag before the verb", []string{"token", "--all", "list", "--login", "alice"}, "usage: peerbus token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errb := run(tt.args...)
			if code != 2 {
				t.Errorf("exit %d, want 2 (stderr=%q)", code, errb)
			}
			if !strings.Contains(errb, tt.want) || out != "" {
				t.Errorf("stdout=%q stderr=%q, want %q on stderr and nothing on stdout", out, errb, tt.want)
			}
			if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a usage error created %s (stat: %v)", db, err)
			}
		})
	}
}

// TestAuditVerify_V1Database: `audit verify` reads the chain of a v1
// database and changes nothing in it.
func TestAuditVerify_V1Database(t *testing.T) {
	v1 := buildV1(t)
	code, out, errb := run("audit", "verify", "--db", v1)
	if code != 0 || !strings.Contains(out, "audit chain OK") {
		t.Errorf("audit verify on a v1 database = exit %d (stdout=%q stderr=%q)", code, out, errb)
	}
	if got := v1State(t, v1); got != v1Untouched {
		t.Errorf("audit verify changed the v1 database: it holds %q, want %q", got, v1Untouched)
	}
	// It is still a v1 database for everything else.
	if _, err := store.Open(v1); !errors.Is(err, store.ErrNeedsMigration) {
		t.Errorf("store.Open after audit verify = %v, want ErrNeedsMigration", err)
	}
}

// grantDB adds two facade grants to alice in the database of tokenDB: one
// pasted from her live token, one from a GitHub sign-in, and one unused
// authorization code. The name of the second grant's client holds a line
// break and an escape written straight into its row. It returns the ids.
func grantDB(t *testing.T, path, parent string) (pasted, signedIn string) {
	t.Helper()
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	expires := time.Now().Add(5 * time.Minute)
	for i, g := range []struct{ id, code, parent, method string }{
		{"pbgr_pasted", "code-1", parent, "token"},
		{"pbgr_github", "code-2", "", "github"},
	} {
		if _, err := st.IssueCode("alice", store.Code{
			Hash: g.code, ClientID: "client-1", ClientName: "Example Client", RedirectURI: "http://127.0.0.1/cb",
			Challenge: "challenge-" + g.code, Resource: "https://broker.example/mcp", Scope: "bus",
			Parent: g.parent, Method: g.method, Expires: expires,
		}); err != nil {
			t.Fatalf("IssueCode %d: %v", i, err)
		}
		if _, _, err := st.ExchangeCode(store.CodeExchange{
			CodeHash: g.code, ClientID: "client-1", RedirectURI: "http://127.0.0.1/cb", Challenge: "challenge-" + g.code,
			GrantID: g.id, AccessHash: "acc-" + g.id, RefreshHash: "ref-" + g.id, FamilyHash: "fam-" + g.id,
			AccessTTL: time.Hour, RefreshTTL: 30 * 24 * time.Hour, MaxGrants: 50,
		}, nil); err != nil {
			t.Fatalf("ExchangeCode %d: %v", i, err)
		}
	}
	if _, err := st.IssueCode("alice", store.Code{
		Hash: "code-3", ClientID: "client-1", RedirectURI: "http://127.0.0.1/cb", Challenge: "challenge-3",
		Resource: "https://broker.example/mcp", Scope: "bus", Method: "github", Expires: expires,
	}); err != nil {
		t.Fatalf("IssueCode unused: %v", err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`UPDATE oauth_grants SET client_name = ? WHERE id = ?`,
		"Evil\nCLIENT\x1b[31m", "pbgr_github"); err != nil {
		t.Fatalf("write the client name: %v", err)
	}
	return "pbgr_pasted", "pbgr_github"
}

// TestTokenList_Grants: `token list` adds one line per live grant, with the
// name of its client made safe for one line. A revoked grant is not listed.
func TestTokenList_Grants(t *testing.T) {
	db, live, _, _ := tokenDB(t)
	pasted, signedIn := grantDB(t, db, live)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevokeGrant(pasted, store.RevokedClient); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	code, out, errb := run("token", "list", "--login", "alice", "--db", db)
	if code != 0 || errb != "" {
		t.Fatalf("token list exit %d (stderr=%q)", code, errb)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.HasPrefix(l, "oauth") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 {
		t.Fatalf("grant lines = %q, want one:\n%s", lines, out)
	}
	want := "oauth  " + signedIn + `  client client-1 "Evil CLIENT [31m"  created `
	if !strings.HasPrefix(lines[0], want) || !strings.Contains(lines[0], "  expires ") {
		t.Errorf("grant line = %q, want it to start with %q", lines[0], want)
	}
	if strings.ContainsAny(out, "\x1b\r") || strings.Count(out, "\n") != 6 {
		t.Errorf("stdout holds a control character or a stray line:\n%q", out)
	}
}

// TestTokenRevoke_Grants: `token revoke` ends the facade grants and deletes
// the unused codes of the login, says how many, and writes no audit row.
func TestTokenRevoke_Grants(t *testing.T) {
	db, live, _, _ := tokenDB(t)
	grantDB(t, db, live)

	code, out, errb := run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 || errb != "" {
		t.Fatalf("token revoke exit %d (stdout=%q stderr=%q)", code, out, errb)
	}
	if !strings.Contains(out, "revoked 2 OAuth grant(s) of alice and deleted 1 unused authorization code(s)") {
		t.Errorf("stdout = %q, want the grant and code counts", out)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if grants, err := st.ListGrants("alice"); err != nil || len(grants) != 0 {
		t.Errorf("live grants after = %v, %v, want none", grants, err)
	}
	if _, err := st.GetCode("code-3"); !errors.Is(err, store.ErrGrantInvalid) {
		t.Errorf("unused code after = %v, want it gone", err)
	}
	if n := auditCount(t, db); n != 0 {
		t.Errorf("token revoke appended %d audit rows", n)
	}

	code, out, _ = run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 || !strings.Contains(out, "revoked 0 OAuth grant(s) of alice and deleted 0 unused") {
		t.Errorf("second token revoke = exit %d with %q", code, out)
	}
}

// TestTokenRevoke_OIDC: revoking an OIDC login deletes its stored refresh
// token and releases its name, and says so.
func TestTokenRevoke_OIDC(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	alice := store.Identity{Login: "alice", Provider: store.ProviderOIDC, Subject: "https://idp.example#1", Via: "user"}
	if _, _, _, err := st.Login(alice, store.Token{Hash: issuedHash("oidc"), Label: "login"},
		&store.SealedRefresh{ID: "g1", Sealed: []byte("sealed")}, store.NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	code, out, errb := run("token", "revoke", "--login", "alice", "--db", db)
	if code != 0 || errb != "" {
		t.Fatalf("token revoke exit %d (stdout=%q stderr=%q)", code, out, errb)
	}
	if !strings.Contains(out, "released the login name alice") {
		t.Errorf("stdout = %q, want the release", out)
	}
	if st, err = store.Open(db); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if rows, err := st.ListRefresh(store.ProviderOIDC); err != nil || len(rows) != 0 {
		t.Errorf("refresh rows after = %+v, %v, want none", rows, err)
	}
	// Another account of the issuer takes the name now.
	bob := alice
	bob.Subject = "https://idp.example#2"
	if _, _, handover, err := st.Login(bob, store.Token{Hash: issuedHash("oidc-2"), Label: "login"},
		nil, store.NameRule{Protect: "https://idp.example#"}); err != nil || handover == nil {
		t.Errorf("Login of another account = %+v, %v, want a hand-over", handover, err)
	}

	// A GitHub login has nothing to release.
	gh, _, _, _ := tokenDB(t)
	if _, out, _ := run("token", "revoke", "--login", "alice", "--db", gh); strings.Contains(out, "released") {
		t.Errorf("stdout = %q, a GitHub login released a name", out)
	}
}

// TestTokenList_OIDCRefresh: the list of an OIDC login shows its stored
// refresh token (never the token), its last use, and a stalled re-check with
// the time the login has to log in again before its tokens end.
func TestTokenList_OIDCRefresh(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	st, err := store.Open(db, store.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	alice := store.Identity{Login: "alice", Provider: store.ProviderOIDC, Subject: "https://idp.example#1", Via: "user"}
	sealed := &store.SealedRefresh{ID: "g1", Sealed: []byte("sealed-value-that-must-not-print")}
	if _, _, _, err := st.Login(alice, store.Token{Hash: issuedHash("oidc"), Label: "login"}, sealed, store.NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	_, out, errb := run("token", "list", "--login", "alice", "--db", db)
	if errb != "" || !strings.Contains(out, "oidc refresh token stored 2026-12-22T10:00:00Z, last refreshed never") {
		t.Fatalf("list = %q (stderr %q), want the refresh line", out, errb)
	}
	if strings.Contains(out, "stalled") || strings.Contains(out, "sealed-value") {
		t.Errorf("list = %q, want no stall line and no token", out)
	}

	// A re-check that stalled after a lost answer.
	later := now.Add(time.Hour)
	st, err = store.Open(db, store.WithClock(func() time.Time { return later }))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	rows, err := st.ListRefresh(store.ProviderOIDC)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListRefresh = %+v, %v", rows, err)
	}
	if err := st.RotateRefresh(rows[0], store.RefreshUpdate{State: store.RefreshStalled}, later); err != nil {
		t.Fatalf("RotateRefresh: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_, out, _ = run("token", "list", "--login", "alice", "--db", db)
	want := "re-check stalled after a lost answer since 2026-12-22T11:00:00Z: log in again before 2026-12-23T11:00:00Z"
	if !strings.Contains(out, want) {
		t.Errorf("list = %q, want %q", out, want)
	}

	// A GitHub login has no such line.
	gh, _, _, _ := tokenDB(t)
	if _, out, _ := run("token", "list", "--login", "alice", "--db", gh); strings.Contains(out, "refresh") {
		t.Errorf("list = %q, a GitHub login shows a refresh token", out)
	}
}
