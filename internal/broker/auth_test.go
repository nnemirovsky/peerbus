package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// allowAlice is the policy of most GitHub brokers in these tests.
var allowAlice = identity.Policy{AllowedUsers: []string{"alice"}}

func TestNewService_Errors(t *testing.T) {
	tb := newTestBroker(t)
	provider := identity.NewStatic(nil)
	tests := []struct {
		name     string
		cfg      Config
		st       *store.Store
		provider identity.Provider
	}{
		{"no store", Config{}, nil, provider},
		{"no provider", Config{}, tb.store, nil},
		{"negative token lifetime", Config{TokenTTL: -time.Second}, tb.store, provider},
		{"message size limit too large", Config{MaxMessageBytes: MaxMessageBytesLimit + 1}, tb.store, provider},
		{"negative read timeout", Config{readTimeout: -time.Second}, tb.store, provider},
		{"negative page budget", Config{pageBytes: -1}, tb.store, provider},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if svc, err := NewService(tc.cfg, tc.st, tc.provider, nil); err == nil {
				t.Fatalf("NewService = %v, want an error", svc)
			}
		})
	}
}

func TestInfo(t *testing.T) {
	t.Run("static broker with defaults", func(t *testing.T) {
		tb := newTestBroker(t)
		want := wire.InfoReply{
			ProtocolVersion:   "v2",
			BrokerVersion:     version.Version,
			Auth:              wire.InfoAuth{Provider: "static", DeviceFlow: false},
			Limits:            wire.InfoLimits{MaxMessageBytes: 262144, RateLimit: 30, RateWindowSeconds: 600},
			RetentionSeconds:  2592000,
			SessionTTLSeconds: 2592000,
			KeepaliveSeconds:  20,
			Signing:           wire.InfoSigning{Algorithms: []string{"hmac-sha256", "sshsig"}},
		}
		if got := tb.svc.Info(); !reflect.DeepEqual(got, want) {
			t.Errorf("Info() = %+v, want %+v", got, want)
		}
	})

	t.Run("github broker with its own limits", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(allowAlice), withConfig(func(c *Config) {
			c.MaxMessageBytes = 4096
			c.RateLimit = -1
			c.RateWindow = time.Minute
			c.Retention = time.Hour
			c.SessionTTL = 2 * time.Hour
			c.keepAlive = 50 * time.Millisecond
			c.RequireSigned = true
		}))
		want := wire.InfoReply{
			ProtocolVersion:   "v2",
			BrokerVersion:     version.Version,
			Auth:              wire.InfoAuth{Provider: "github", DeviceFlow: true},
			Limits:            wire.InfoLimits{MaxMessageBytes: 4096, RateLimit: 0, RateWindowSeconds: 60},
			RetentionSeconds:  3600,
			SessionTTLSeconds: 7200,
			KeepaliveSeconds:  1,
			Signing:           wire.InfoSigning{Algorithms: []string{"hmac-sha256", "sshsig"}, RequireSigned: true},
		}
		if got := tb.svc.Info(); !reflect.DeepEqual(got, want) {
			t.Errorf("Info() = %+v, want %+v", got, want)
		}
	})
}

func TestIssueToken(t *testing.T) {
	t.Run("without a lifetime the token never expires", func(t *testing.T) {
		tb := newTestBroker(t)
		token, row, err := tb.svc.IssueToken("alice", "test")
		if err != nil {
			t.Fatalf("IssueToken: %v", err)
		}
		// "pbt_" and 32 random bytes in unpadded base64url: 43 characters.
		rest, ok := strings.CutPrefix(token, TokenPrefix)
		if !ok || len(rest) != 43 || strings.Trim(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			t.Errorf("token %q is not pbt_ and 43 base64url characters", token)
		}
		if row.Hash != identity.HashToken(token) || row.Login != "alice" || row.Label != "test" {
			t.Errorf("row = %+v, want the hash of the token for alice with the label test", row)
		}
		if !row.Expires.IsZero() || !row.Created.Equal(tb.clock.Now()) {
			t.Errorf("row = %+v, want no expiry and the clock's time as Created", row)
		}
		stored, err := tb.store.LookupToken(row.Hash)
		if err != nil || !reflect.DeepEqual(stored, row) {
			t.Errorf("LookupToken = %+v, %v, want the returned row", stored, err)
		}

		other, _, err := tb.svc.IssueToken("alice", "test")
		if err != nil || other == token {
			t.Errorf("second IssueToken = %v, same token: %v", err, other == token)
		}
	})

	t.Run("with a lifetime the token expires after it", func(t *testing.T) {
		tb := newTestBroker(t, withConfig(func(c *Config) { c.TokenTTL = 36 * time.Hour }))
		_, row, err := tb.svc.IssueToken("bob", labelLogin)
		if err != nil {
			t.Fatalf("IssueToken: %v", err)
		}
		if want := tb.clock.Now().Add(36 * time.Hour); !row.Expires.Equal(want) {
			t.Errorf("Expires = %v, want %v", row.Expires, want)
		}
	})

	t.Run("a login without an identity gets no token", func(t *testing.T) {
		tb := newTestBroker(t)
		if _, _, err := tb.svc.IssueToken("nobody", "test"); !errors.Is(err, store.ErrUnknownIdentity) {
			t.Errorf("IssueToken(nobody) = %v, want ErrUnknownIdentity", err)
		}
	})
}

func TestAuthenticate(t *testing.T) {
	tb := newTestBroker(t)
	ctx := context.Background()

	caller, err := tb.svc.Authenticate(ctx, tb.token(t, "alice"))
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	want := Caller{Login: "alice", TokenHash: identity.HashToken(tb.token(t, "alice"))}
	if caller != want {
		t.Errorf("Authenticate = %+v, want %+v", caller, want)
	}

	t.Run("a request that was given up is not looked up", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := tb.svc.Authenticate(cancelled, tb.token(t, "alice"))
		var apiErr *wire.Error
		if !errors.Is(err, context.Canceled) || errors.As(err, &apiErr) {
			t.Errorf("Authenticate with a cancelled context = %v, want context.Canceled and no API error", err)
		}
	})
}

// TestBearer_Refused covers every token the broker turns away with 401.
// TestRecheck: the check an event stream repeats on every keep-alive is the
// one of Authenticate, for the caller the stream started with.
func TestRecheck(t *testing.T) {
	tb := newTestBroker(t)
	alice, err := tb.svc.Authenticate(context.Background(), tb.token(t, "alice"))
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if err := tb.svc.recheck(alice); err != nil {
		t.Errorf("recheck of a caller that just authenticated = %v", err)
	}

	codeOf := func(err error) string {
		var apiErr *wire.Error
		if !errors.As(err, &apiErr) {
			return fmt.Sprintf("no API error: %v", err)
		}
		return apiErr.Code
	}
	// A token that stands for another login than the stream started with.
	if got := codeOf(tb.svc.recheck(Caller{Login: "bob", TokenHash: alice.TokenHash})); got != wire.CodeUnauthorized {
		t.Errorf("recheck with the token of another login = %s, want unauthorized", got)
	}
	if got := codeOf(tb.svc.recheck(Caller{Login: "alice", TokenHash: identity.HashToken("pbt_unknown")})); got != wire.CodeUnauthorized {
		t.Errorf("recheck with an unknown token = %s, want unauthorized", got)
	}
	if _, err := tb.store.RevokeToken(alice.TokenHash); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if got := codeOf(tb.svc.recheck(alice)); got != wire.CodeUnauthorized {
		t.Errorf("recheck after the revocation = %s, want unauthorized", got)
	}
}

func TestBearer_Refused(t *testing.T) {
	tb := newTestBroker(t, withConfig(func(c *Config) { c.TokenTTL = time.Hour }))

	revoked, row, err := tb.svc.IssueToken("alice", "test")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if _, err := tb.store.RevokeToken(row.Hash); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	expiring, _, err := tb.svc.IssueToken("alice", "test")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if r := tb.whoami(t, expiring); r.status != http.StatusOK {
		t.Fatalf("whoami with a fresh token = %d: %s", r.status, r.body)
	}
	// One hour later the token is exactly at the end of its life.
	tb.clock.Advance(time.Hour)

	unknown := TokenPrefix + strings.Repeat("A", 43)
	tests := []struct {
		name          string
		authorization string // the header as sent; "" sends none
		message       string // part of the error message
	}{
		{"no header", "", "required"},
		{"scheme without a token", "Bearer", "required"},
		{"scheme with a blank token", "Bearer   ", "required"},
		{"another scheme", "Basic " + tb.token(t, "alice"), "required"},
		{"no scheme", tb.token(t, "alice"), "required"},
		{"unknown token", "Bearer " + unknown, "unknown token"},
		{"garbled token", "Bearer " + tb.token(t, "alice") + "x", "unknown token"},
		{"two tokens", "Bearer " + tb.token(t, "alice") + " " + tb.token(t, "bob"), "unknown token"},
		{"revoked token", "Bearer " + revoked, "revoked"},
		{"expired token", "Bearer " + expiring, "expired"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]string{"Content-Type": "application/json"}
			if tc.authorization != "" {
				header["Authorization"] = tc.authorization
			}
			r := tb.send(t, http.MethodPost, wire.PathWhoAmI, header, []byte(`{}`))
			apiErr := errorOf(t, r, wire.CodeUnauthorized)
			if !strings.Contains(apiErr.Message, tc.message) {
				t.Errorf("message %q does not mention %q", apiErr.Message, tc.message)
			}
			if got := r.header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, want Bearer", got)
			}
			assertNoSecret(t, "the error reply", string(r.body),
				tb.token(t, "alice"), tb.token(t, "bob"), unknown, revoked, expiring)
		})
	}

	// The static tokens are not touched by any of this.
	if r := tb.whoami(t, tb.token(t, "alice")); r.status != http.StatusOK {
		t.Errorf("whoami with the static token = %d: %s", r.status, r.body)
	}
}

func TestStaticToken_FreshDatabase(t *testing.T) {
	tb := newTestBroker(t)
	if len(tb.staticSync.Handovers) != 0 || len(tb.staticSync.Orphaned) != 0 {
		t.Fatalf("SyncStaticTokens on a fresh database reported changes: %+v", tb.staticSync)
	}
	for _, login := range []string{"alice", "bob"} {
		r := tb.whoami(t, tb.token(t, login))
		got := decodeReply[wire.WhoAmIReply](t, r)
		want := wire.WhoAmIReply{
			Login:    login,
			Provider: "static",
			Via:      "static",
			Token:    wire.TokenInfo{CreatedAt: tb.clock.Now()},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("whoami of %s = %+v, want %+v", login, got, want)
		}
		// A token that never expires is written as null, not left out.
		if !strings.Contains(string(r.body), `"expires_at":null`) {
			t.Errorf("whoami of %s: body %s has no \"expires_at\":null", login, r.body)
		}
	}

	// The scheme of the Authorization header is not case-sensitive.
	r := tb.send(t, http.MethodPost, wire.PathWhoAmI, map[string]string{
		"Content-Type":  "application/json; charset=utf-8",
		"Authorization": "bearer " + tb.token(t, "alice"),
	}, []byte(`{}`))
	if got := decodeReply[wire.WhoAmIReply](t, r); got.Login != "alice" {
		t.Errorf("whoami with a lowercase scheme = %+v, want alice", got)
	}
	if events := tb.auditEvents(t); len(events) != 0 {
		t.Errorf("whoami wrote audit rows: %v", events)
	}
}

func TestStaticToken_RefusedUnderGitHubProvider(t *testing.T) {
	static := newTestBroker(t, withStatic("alice"))
	token := static.token(t, "alice")
	if r := static.whoami(t, token); r.status != http.StatusOK {
		t.Fatalf("whoami on the static broker = %d: %s", r.status, r.body)
	}

	github := newTestBroker(t, rebuiltFrom(static), withGitHub(allowAlice))
	apiErr := errorOf(t, github.whoami(t, token), wire.CodeUnauthorized)
	if !strings.Contains(apiErr.Message, "another identity provider") {
		t.Errorf("message %q does not say why the token is refused", apiErr.Message)
	}

	// The same holds the other way round: a GitHub login on a static broker.
	github.gh.AddUser("alice", 1001)
	issued := github.login(t, "alice")
	back := newTestBroker(t, rebuiltFrom(github), withStatic("bob"))
	wantError(t, back.whoami(t, issued), wire.CodeUnauthorized)
}

func TestDeniedUser_RefusedOnExistingToken(t *testing.T) {
	first := newTestBroker(t, withGitHub(allowAlice))
	first.gh.AddUser("alice", 1001)
	token := first.login(t, "alice")
	if r := first.whoami(t, token); r.status != http.StatusOK {
		t.Fatalf("whoami before the denial = %d: %s", r.status, r.body)
	}

	denied := newTestBroker(t, rebuiltFrom(first), withGitHub(identity.Policy{
		AllowedUsers: []string{"alice"},
		DeniedUsers:  []string{"Alice"},
	}))
	apiErr := errorOf(t, denied.whoami(t, token), wire.CodeForbidden)
	if strings.Contains(apiErr.Message, "alice") {
		t.Errorf("message %q names the login", apiErr.Message)
	}
	// The token row is untouched: the policy refuses, nothing was revoked.
	row, err := denied.store.LookupToken(identity.HashToken(token))
	if err != nil || row.Revoked() || row.Expired(denied.clock.Now()) {
		t.Errorf("token row = %+v, %v, want a usable row", row, err)
	}
}

func TestOrgRemovedFromConfig_RefusedOnExistingToken(t *testing.T) {
	first := newTestBroker(t, withGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}))
	first.gh.AddUser("bob", 2002, "example-org")
	token := first.login(t, "bob")
	got := decodeReply[wire.WhoAmIReply](t, first.whoami(t, token))
	if got.Login != "bob" || got.Provider != "github" || got.Via != "org:example-org" {
		t.Fatalf("whoami = %+v, want bob admitted through org:example-org", got)
	}

	second := newTestBroker(t, rebuiltFrom(first), withGitHub(identity.Policy{AllowedOrgs: []string{"other-org"}}))
	wantError(t, second.whoami(t, token), wire.CodeForbidden)
}

func TestDeviceFlow_PendingThenOK(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice), withConfig(func(c *Config) { c.TokenTTL = 24 * time.Hour }))
	tb.gh.AddUser("Alice", 1001)

	start := tb.startLogin(t)
	if start.Handle == "" || start.UserCode == "" || !strings.HasPrefix(start.VerificationURI, "http") {
		t.Fatalf("start = %+v, want a handle, a user code and a verification address", start)
	}
	if start.Interval != 5 || start.ExpiresIn != 900 {
		t.Errorf("interval = %d, expires_in = %d, want the fake's 5 and 900", start.Interval, start.ExpiresIn)
	}

	pending := tb.poll(t, start.Handle)
	if got := decodeReply[wire.DevicePollReply](t, pending); got != (wire.DevicePollReply{Status: "pending"}) {
		t.Fatalf("poll before the approval = %+v, want pending", got)
	}
	if string(pending.body) != `{"status":"pending"}`+"\n" {
		t.Errorf("pending body = %s, want only the status", pending.body)
	}

	tb.gh.Approve(start.UserCode, "alice")
	// A poll that comes before the interval is over does not reach GitHub.
	if got := decodeReply[wire.DevicePollReply](t, tb.poll(t, start.Handle)); got.Status != "pending" {
		t.Fatalf("early poll = %+v, want pending", got)
	}
	tb.clock.Advance(time.Duration(start.Interval) * time.Second)

	ok := tb.poll(t, start.Handle)
	got := decodeReply[wire.DevicePollReply](t, ok)
	wantExpiry := tb.clock.Now().Add(24 * time.Hour)
	if got.Status != "ok" || got.Login != "alice" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("poll after the approval = %+v, want ok for alice expiring at %v", got, wantExpiry)
	}
	if !strings.HasPrefix(got.Token, TokenPrefix) {
		t.Errorf("token does not start with %q", TokenPrefix)
	}
	if cc := ok.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control of the reply with the token = %q, want no-store", cc)
	}

	who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, got.Token))
	want := wire.WhoAmIReply{
		Login:    "alice",
		Provider: "github",
		Via:      "user",
		Token:    wire.TokenInfo{CreatedAt: tb.clock.Now(), ExpiresAt: &wantExpiry},
	}
	if !reflect.DeepEqual(who, want) {
		t.Errorf("whoami = %+v, want %+v", who, want)
	}

	id, err := tb.store.GetIdentity("alice")
	if err != nil || id.Provider != "github" || id.Subject != "1001" || id.Via != "user" {
		t.Errorf("identity = %+v, %v, want github subject 1001 via user", id, err)
	}
	wantAudit := []string{`{"event":"login","login":"alice","provider":"github","via":"user"}`}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, wantAudit) {
		t.Errorf("audit = %v, want %v", events, wantAudit)
	}

	// The handle is spent: it cannot hand out a second token.
	wantError(t, tb.poll(t, start.Handle), wire.CodeUnknownHandle)

	// The token ends with its lifetime.
	tb.clock.Advance(24 * time.Hour)
	wantError(t, tb.whoami(t, got.Token), wire.CodeUnauthorized)
}

func TestDeviceFlow_WithoutTokenLifetime(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	start := tb.startLogin(t)
	tb.gh.Approve(start.UserCode, "alice")
	r := tb.poll(t, start.Handle)
	if got := decodeReply[wire.DevicePollReply](t, r); got.Status != "ok" || got.ExpiresAt != nil {
		t.Errorf("poll = %+v, want ok without an expiry", got)
	}
	if strings.Contains(string(r.body), "expires_at") {
		t.Errorf("body %s names an expiry for a token that has none", r.body)
	}
}

// TestDeviceFlow_GitHubTokenStaysInTheBroker: the access token GitHub issues
// for a login tells the broker who logged in and is then dropped. No reply
// hands it to the client, the database holds neither it nor the broker's own
// token (only the hash of that one), and the broker does not take a GitHub
// token as a bearer token.
func TestDeviceFlow_GitHubTokenStaysInTheBroker(t *testing.T) {
	tb := newTestBroker(t, withGitHub(identity.Policy{AllowedOrgs: []string{"example-org"}}))
	tb.gh.AddUser("bob", 2002, "example-org")

	start := tb.post(t, wire.PathDeviceStart, "", wire.Empty{})
	started := decodeReply[wire.DeviceStartReply](t, start)
	tb.gh.Approve(started.UserCode, "bob")
	done := tb.poll(t, started.Handle)
	got := decodeReply[wire.DevicePollReply](t, done)
	if got.Status != wire.DeviceStatusOK || got.Login != "bob" || got.Token == "" {
		t.Fatalf("poll after the approval: status %q, login %q, token set: %v", got.Status, got.Login, got.Token != "")
	}
	who := tb.whoami(t, got.Token)
	if who.status != http.StatusOK {
		t.Fatalf("whoami with the broker's token = %d: %s", who.status, who.body)
	}

	githubTokens := tb.gh.Tokens()
	if len(githubTokens) != 1 {
		t.Fatalf("the fake GitHub issued %d tokens, want 1", len(githubTokens))
	}
	githubToken := githubTokens[0]
	if githubToken == got.Token {
		t.Fatal("the broker handed out the token of GitHub as its own")
	}
	for what, r := range map[string]reply{"device/start": start, "device/poll": done, "whoami": who} {
		assertNoSecret(t, "the reply of "+what, string(r.body), githubToken)
		for name, values := range r.header {
			assertNoSecret(t, "the header "+name+" of "+what, strings.Join(values, "\n"), githubToken)
		}
	}
	wantError(t, tb.whoami(t, githubToken), wire.CodeUnauthorized)

	// The database as it is on disk, the write-ahead log included.
	var stored strings.Builder
	for _, path := range []string{tb.dbPath, tb.dbPath + "-wal"} {
		data, err := os.ReadFile(path)
		if err != nil && (path == tb.dbPath || !errors.Is(err, os.ErrNotExist)) {
			t.Fatalf("read %s: %v", filepath.Base(path), err)
		}
		stored.Write(data)
	}
	assertNoSecret(t, "the database", stored.String(), githubToken, got.Token)
	// The search above finds what is stored: the hash of the token is there.
	if !strings.Contains(stored.String(), identity.HashToken(got.Token)) {
		t.Error("the database does not hold the hash of the issued token, so searching it proves nothing")
	}
}

func TestDeviceFlow_Refusals(t *testing.T) {
	policy := identity.Policy{AllowedUsers: []string{"alice"}, AllowedOrgs: []string{"example-org"}, DeniedUsers: []string{"eve"}}

	t.Run("a login that is not on the allowlist", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		tb.gh.AddUser("mallory", 3003, "other-org")
		start := tb.startLogin(t)
		tb.gh.Approve(start.UserCode, "mallory")
		apiErr := errorOf(t, tb.poll(t, start.Handle), wire.CodeNotAllowed)
		if strings.Contains(apiErr.Message, "mallory") {
			t.Errorf("message %q names the login", apiErr.Message)
		}
		// The refusal leaves nothing behind, and the handle is spent.
		if _, err := tb.store.GetIdentity("mallory"); !errors.Is(err, store.ErrUnknownIdentity) {
			t.Errorf("GetIdentity(mallory) = %v, want ErrUnknownIdentity", err)
		}
		wantError(t, tb.poll(t, start.Handle), wire.CodeUnknownHandle)
		if events := tb.auditEvents(t); len(events) != 0 {
			t.Errorf("a refused login wrote audit rows: %v", events)
		}
	})

	t.Run("a denied user who is a member of an allowed org", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		tb.gh.AddUser("eve", 4004, "example-org")
		start := tb.startLogin(t)
		tb.gh.Approve(start.UserCode, "eve")
		wantError(t, tb.poll(t, start.Handle), wire.CodeNotAllowed)
	})

	t.Run("a handle that was never issued", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		for _, handle := range []string{"", "no-such-handle"} {
			wantError(t, tb.poll(t, handle), wire.CodeUnknownHandle)
		}
	})

	t.Run("a code the user refused", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		start := tb.startLogin(t)
		tb.gh.Deny(start.UserCode)
		wantError(t, tb.poll(t, start.Handle), wire.CodeUnknownHandle)
		wantError(t, tb.poll(t, start.Handle), wire.CodeUnknownHandle)
	})

	t.Run("a code that expired", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		start := tb.startLogin(t)
		tb.clock.Advance(time.Duration(start.ExpiresIn) * time.Second)
		wantError(t, tb.poll(t, start.Handle), wire.CodeUnknownHandle)
	})

	t.Run("github fails", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(policy))
		tb.gh.FailNext(http.StatusBadGateway)
		apiErr := errorOf(t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}), wire.CodeInternal)
		if apiErr.Message != "internal error" {
			t.Errorf("message = %q, want nothing but \"internal error\"", apiErr.Message)
		}
		if !strings.Contains(tb.log.String(), "request failed") {
			t.Errorf("the failure was not logged: %s", tb.log.String())
		}

		start := tb.startLogin(t)
		tb.gh.FailNext(http.StatusBadGateway)
		wantError(t, tb.poll(t, start.Handle), wire.CodeInternal)
	})
}

func TestDeviceFlow_UnsupportedOnStaticBroker(t *testing.T) {
	tb := newTestBroker(t)
	for _, call := range []struct {
		path    string
		request any
	}{
		{wire.PathDeviceStart, wire.Empty{}},
		{wire.PathDevicePoll, wire.DevicePollRequest{Handle: "anything"}},
	} {
		apiErr := errorOf(t, tb.post(t, call.path, "", call.request), wire.CodeUnsupported)
		if !strings.Contains(apiErr.Message, "static") {
			t.Errorf("%s: message %q does not name the provider", call.path, apiErr.Message)
		}
	}
}

// TestLoginReuse_SubjectChanged: the GitHub account alice is renamed and the
// name is taken by somebody else, who then signs in.
func TestLoginReuse_SubjectChanged(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	oldToken := tb.login(t, "alice")
	secondOldToken := tb.login(t, "alice")
	for _, session := range []string{"laptop", "desk"} {
		if _, _, err := tb.store.EnsureSession(store.SessionKey{Login: "alice", Name: session}, false); err != nil {
			t.Fatalf("EnsureSession: %v", err)
		}
	}

	tb.gh.Rename("alice", "alice-was-here")
	tb.gh.AddUser("alice", 9009)
	newToken := tb.login(t, "alice")

	for _, token := range []string{oldToken, secondOldToken} {
		wantError(t, tb.whoami(t, token), wire.CodeUnauthorized)
		if _, err := tb.store.LookupToken(identity.HashToken(token)); !errors.Is(err, store.ErrUnknownToken) {
			t.Errorf("a token of the former holder is still stored: %v", err)
		}
	}
	for _, session := range []string{"laptop", "desk"} {
		if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: session}); !errors.Is(err, store.ErrUnknownSession) {
			t.Errorf("GetSession(alice, %s) = %v, want ErrUnknownSession", session, err)
		}
	}
	if got := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, newToken)); got.Login != "alice" {
		t.Errorf("whoami of the new holder = %+v", got)
	}
	if id, err := tb.store.GetIdentity("alice"); err != nil || id.Subject != "9009" {
		t.Errorf("identity = %+v, %v, want subject 9009", id, err)
	}

	login := `{"event":"login","login":"alice","provider":"github","via":"user"}`
	want := []string{
		login,
		login,
		`{"event":"token_revoke","login":"alice","reason":"subject_changed"}`,
		`{"event":"session_delete","session":"alice/desk","reason":"subject_changed"}`,
		`{"event":"session_delete","session":"alice/laptop","reason":"subject_changed"}`,
		login,
	}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, want) {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(events, "\n"), strings.Join(want, "\n"))
	}

	// The same holder signing in again loses nothing.
	again := tb.login(t, "alice")
	for _, token := range []string{newToken, again} {
		if r := tb.whoami(t, token); r.status != http.StatusOK {
			t.Errorf("whoami after a second login of the same holder = %d: %s", r.status, r.body)
		}
	}
	if events := tb.auditEvents(t); len(events) != len(want)+1 || events[len(events)-1] != login {
		t.Errorf("a second login of the same holder wrote %v", events[len(want):])
	}
}

// TestLoginReuse_ProviderChanged: alice had a static token; the broker was
// rebuilt with the GitHub provider and a GitHub user alice signs in.
func TestLoginReuse_ProviderChanged(t *testing.T) {
	static := newTestBroker(t, withStatic("alice", "bob"))
	staticToken := static.token(t, "alice")
	if _, _, err := static.store.EnsureSession(store.SessionKey{Login: "alice", Name: "laptop"}, false); err != nil {
		t.Fatalf("EnsureSession: %v", err)
	}
	if _, _, err := static.store.EnsureSession(store.SessionKey{Login: "bob", Name: "laptop"}, false); err != nil {
		t.Fatalf("EnsureSession: %v", err)
	}

	tb := newTestBroker(t, rebuiltFrom(static), withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	// Before anybody signs in the static token is only refused; its row and
	// alice's session are still there.
	wantError(t, tb.whoami(t, staticToken), wire.CodeUnauthorized)
	if _, err := tb.store.LookupToken(identity.HashToken(staticToken)); err != nil {
		t.Fatalf("the static token row is gone before the hand-over: %v", err)
	}

	newToken := tb.login(t, "alice")

	// The identity row says github now. Were the static token still stored,
	// it would authenticate as the GitHub user.
	wantError(t, tb.whoami(t, staticToken), wire.CodeUnauthorized)
	if _, err := tb.store.LookupToken(identity.HashToken(staticToken)); !errors.Is(err, store.ErrUnknownToken) {
		t.Errorf("the static token survived the hand-over: %v", err)
	}
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); !errors.Is(err, store.ErrUnknownSession) {
		t.Errorf("the session of the former holder survived: %v", err)
	}
	if _, err := tb.store.GetSession(store.SessionKey{Login: "bob", Name: "laptop"}); err != nil {
		t.Errorf("the session of another login is gone: %v", err)
	}
	if got := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, newToken)); got.Provider != "github" {
		t.Errorf("whoami of the new holder = %+v", got)
	}

	want := []string{
		`{"event":"token_revoke","login":"alice","reason":"provider_changed"}`,
		`{"event":"session_delete","session":"alice/laptop","reason":"provider_changed"}`,
		`{"event":"login","login":"alice","provider":"github","via":"user"}`,
	}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, want) {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(events, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(tb.log.String(), "login changed hands") {
		t.Errorf("the hand-over was not logged: %s", tb.log.String())
	}
}

func TestLogout(t *testing.T) {
	t.Run("a broker-issued token is revoked", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(allowAlice))
		tb.gh.AddUser("alice", 1001)
		token := tb.login(t, "alice")
		other := tb.login(t, "alice")

		r := tb.post(t, wire.PathLogout, token, wire.Empty{})
		decodeReply[wire.Empty](t, r)
		if string(r.body) != "{}\n" {
			t.Errorf("logout body = %s, want {}", r.body)
		}

		apiErr := errorOf(t, tb.whoami(t, token), wire.CodeUnauthorized)
		if !strings.Contains(apiErr.Message, "revoked") {
			t.Errorf("message %q does not say the token was revoked", apiErr.Message)
		}
		wantError(t, tb.post(t, wire.PathLogout, token, wire.Empty{}), wire.CodeUnauthorized)
		// Only the presented token is revoked.
		if r := tb.whoami(t, other); r.status != http.StatusOK {
			t.Errorf("whoami with the other token = %d: %s", r.status, r.body)
		}

		events := tb.auditEvents(t)
		want := `{"event":"token_revoke","login":"alice","reason":"logout"}`
		if len(events) != 3 || events[2] != want {
			t.Errorf("audit = %v, want two logins and then %s", events, want)
		}
	})

	t.Run("a static token cannot be revoked", func(t *testing.T) {
		tb := newTestBroker(t)
		token := tb.token(t, "alice")
		apiErr := errorOf(t, tb.post(t, wire.PathLogout, token, wire.Empty{}), wire.CodeUnsupported)
		if !strings.Contains(apiErr.Message, EnvStaticTokens) {
			t.Errorf("message %q does not name %s", apiErr.Message, EnvStaticTokens)
		}
		if r := tb.whoami(t, token); r.status != http.StatusOK {
			t.Errorf("whoami after the refused logout = %d: %s", r.status, r.body)
		}
		if events := tb.auditEvents(t); len(events) != 0 {
			t.Errorf("a refused logout wrote audit rows: %v", events)
		}
	})

	t.Run("a token that vanished", func(t *testing.T) {
		tb := newTestBroker(t)
		caller := Caller{Login: "alice", TokenHash: identity.HashToken("no such token")}
		var apiErr *wire.Error
		if err := tb.svc.Logout(caller); !errors.As(err, &apiErr) || apiErr.Code != wire.CodeUnauthorized {
			t.Errorf("Logout = %v, want unauthorized", err)
		}
		if _, err := tb.svc.WhoAmI(caller); !errors.As(err, &apiErr) || apiErr.Code != wire.CodeUnauthorized {
			t.Errorf("WhoAmI = %v, want unauthorized", err)
		}
		caller.Login = "nobody"
		if _, err := tb.svc.WhoAmI(caller); !errors.As(err, &apiErr) || apiErr.Code != wire.CodeUnauthorized {
			t.Errorf("WhoAmI of a login without an identity = %v, want unauthorized", err)
		}
	})
}

func TestDeviceStart_RateLimit(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	for i := range deviceStartLimit {
		if r := tb.post(t, wire.PathDeviceStart, "", wire.Empty{}); r.status != http.StatusOK {
			t.Fatalf("start %d = %d: %s", i+1, r.status, r.body)
		}
	}
	seen := len(tb.gh.Requests())

	r := tb.post(t, wire.PathDeviceStart, "", wire.Empty{})
	apiErr := errorOf(t, r, wire.CodeRateLimited)
	// The bucket gains 30 starts a minute, so the next one is 2 s away.
	if apiErr.RetryAfterSeconds != 2 || r.header.Get("Retry-After") != "2" {
		t.Errorf("retry_after_seconds = %d, Retry-After = %q, want 2", apiErr.RetryAfterSeconds, r.header.Get("Retry-After"))
	}
	if got := len(tb.gh.Requests()); got != seen {
		t.Errorf("a refused start reached GitHub: %d requests, want %d", got, seen)
	}

	tb.clock.Advance(3 * time.Second)
	tb.startLogin(t)
	apiErr = errorOf(t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}), wire.CodeRateLimited)
	if apiErr.RetryAfterSeconds != 1 {
		t.Errorf("retry_after_seconds = %d, want 1", apiErr.RetryAfterSeconds)
	}

	tb.clock.Advance(time.Hour)
	for i := range deviceStartLimit {
		if r := tb.post(t, wire.PathDeviceStart, "", wire.Empty{}); r.status != http.StatusOK {
			t.Fatalf("start %d after the pause = %d: %s", i+1, r.status, r.body)
		}
	}
	wantError(t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}), wire.CodeRateLimited)
}

// TestConcurrentCallers runs the service from many goroutines at once: the
// limit on login starts holds exactly, and no caller sees another's identity.
func TestConcurrentCallers(t *testing.T) {
	const callers = deviceStartLimit + 10
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()

	t.Run("login starts", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(allowAlice))
		results := make(chan error, callers)
		for range callers {
			go func() {
				_, err := tb.svc.DeviceStart(ctx)
				results <- err
			}()
		}
		started, limited := 0, 0
		for range callers {
			err := <-results
			var apiErr *wire.Error
			switch {
			case err == nil:
				started++
			case errors.As(err, &apiErr) && apiErr.Code == wire.CodeRateLimited:
				limited++
			default:
				t.Errorf("DeviceStart: %v", err)
			}
		}
		if started != deviceStartLimit || limited != callers-deviceStartLimit {
			t.Errorf("%d starts and %d refusals, want %d and %d", started, limited, deviceStartLimit, callers-deviceStartLimit)
		}
	})

	t.Run("authentication", func(t *testing.T) {
		tb := newTestBroker(t)
		logins := []string{"alice", "bob"}
		tokens := []string{tb.token(t, "alice"), tb.token(t, "bob")}
		results := make(chan error, callers)
		for i := range callers {
			go func() {
				caller, err := tb.svc.Authenticate(ctx, tokens[i%2])
				if err == nil && caller.Login != logins[i%2] {
					err = errors.New("the token of " + logins[i%2] + " authenticated as " + caller.Login)
				}
				if err == nil {
					_, err = tb.svc.WhoAmI(caller)
				}
				results <- err
			}()
		}
		for range callers {
			if err := <-results; err != nil {
				t.Errorf("concurrent caller: %v", err)
			}
		}
	})
}

// brokenEvent is an audit event that cannot be encoded: JSON has no channel.
type brokenEvent struct {
	C chan int `json:"c"`
}

func (brokenEvent) kind() string { return "broken" }

func TestAuditEvents(t *testing.T) {
	// One row per kind of event: its struct is recorded under its own kind,
	// with its members in the order the audit chain hashes them.
	tests := []struct {
		name  string
		event auditable
		want  string
	}{
		{
			"login",
			loginEvent{Login: "alice", Provider: "github", Via: "org:example-org"},
			`{"event":"login","login":"alice","provider":"github","via":"org:example-org"}`,
		},
		{
			"token revoke",
			tokenRevokeEvent{Login: "alice", Reason: reasonLogout},
			`{"event":"token_revoke","login":"alice","reason":"logout"}`,
		},
		{"session create", sessionCreateEvent{Session: "alice/laptop"}, `{"event":"session_create","session":"alice/laptop"}`},
		{
			"session delete",
			sessionDeleteEvent{Session: "alice/laptop", Reason: reasonProviderChanged},
			`{"event":"session_delete","session":"alice/laptop","reason":"provider_changed"}`,
		},
		{"topic create", topicCreateEvent{Topic: "notes", By: "alice/laptop"}, `{"event":"topic_create","topic":"notes","by":"alice/laptop"}`},
		{"topic delete", topicDeleteEvent{Topic: "notes"}, `{"event":"topic_delete","topic":"notes"}`},
		{
			"post",
			postEvent{
				ID: "12345678", LogKind: "topic", LogName: "notes", Seq: 3, From: "alice/laptop",
				SigAlg: wire.AlgHMAC, SigCheck: wire.SigCheckUnverified, PayloadHash: "ab",
			},
			`{"event":"post","id":"12345678","log_kind":"topic","log_name":"notes","seq":3,"from":"alice/laptop",` +
				`"sig_alg":"hmac-sha256","sig_check":"unverified","key_fp":"","payload_hash":"ab"}`,
		},
		{
			"deliver",
			deliverEvent{ID: "12345678", To: "bob/desk", Via: viaStream},
			`{"event":"deliver","id":"12345678","to":"bob/desk","via":"stream"}`,
		},
		{
			"ack",
			ackEvent{Session: "bob/desk", LogKind: "topic", LogName: "notes", Seq: 3},
			`{"event":"ack","session":"bob/desk","log_kind":"topic","log_name":"notes","seq":3}`,
		},
		{
			"migrate",
			migrateEvent{From: 1, To: 2, DroppedMessages: 4},
			`{"event":"migrate","from":1,"to":2,"dropped_messages":4}`,
		},
		{"empty fields are written", loginEvent{}, `{"event":"login","login":"","provider":"","via":""}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeAuditEvent(tc.event)
			if err != nil || string(got) != tc.want {
				t.Errorf("encodeAuditEvent = %s, %v, want %s", got, err, tc.want)
			}
		})
	}
	for name, fields := range map[string]any{"no fields": struct{}{}, "nil fields": nil} {
		t.Run(name, func(t *testing.T) {
			got, err := encodeEvent("noop", fields)
			if want := `{"event":"noop"}`; err != nil || string(got) != want {
				t.Errorf("encodeEvent = %s, %v, want %s", got, err, want)
			}
		})
	}

	t.Run("fields that cannot be encoded write nothing", func(t *testing.T) {
		tb := newTestBroker(t)
		tb.svc.auditEvent(brokenEvent{C: make(chan int)})
		if events := tb.auditEvents(t); len(events) != 0 {
			t.Errorf("audit = %v, want nothing", events)
		}
		if !strings.Contains(tb.log.String(), "audit event not encoded") {
			t.Errorf("the failure was not logged: %s", tb.log.String())
		}
	})

	t.Run("without an appender nothing is written and nothing fails", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(allowAlice), withoutAudit())
		tb.gh.AddUser("alice", 1001)
		token := tb.login(t, "alice")
		decodeReply[wire.Empty](t, tb.post(t, wire.PathLogout, token, wire.Empty{}))
		if events := tb.auditEvents(t); len(events) != 0 {
			t.Errorf("audit = %v, want nothing", events)
		}
	})

	t.Run("a failed append is logged and fails nothing", func(t *testing.T) {
		tb := newTestBroker(t)
		// An appender whose store is closed cannot write.
		closed, err := store.Open(filepath.Join(t.TempDir(), "closed.db"))
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		if err := closed.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		svc, err := NewService(Config{}, tb.store, identity.NewStatic(tb.tokens), audit.NewAppender(closed),
			WithLogger(tb.log.logger()))
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		svc.auditEvent(loginEvent{Login: "alice", Provider: "static", Via: "static"})
		if !strings.Contains(tb.log.String(), "audit append failed") {
			t.Errorf("the failure was not logged: %s", tb.log.String())
		}
		if events := tb.auditEvents(t); len(events) != 0 {
			t.Errorf("audit = %v, want nothing", events)
		}
	})
}

// TestLogs_HoldNoSecret runs the flows that log and checks that neither a
// token nor a device-flow handle reached a log line.
func TestLogs_HoldNoSecret(t *testing.T) {
	static := newTestBroker(t, withStatic("alice"))
	staticSecret := static.token(t, "alice")
	static.whoami(t, staticSecret)
	wantError(t, static.post(t, wire.PathLogout, staticSecret, wire.Empty{}), wire.CodeUnsupported)

	tb := newTestBroker(t, rebuiltFrom(static), withGitHub(identity.Policy{
		AllowedUsers: []string{"alice"},
		AllowedOrgs:  []string{"example-org"},
	}))
	tb.gh.AddUser("alice", 1001)
	tb.gh.AddUser("bob", 2002, "example-org")
	tb.gh.AddUser("mallory", 3003)

	secrets := []string{staticSecret}
	wantError(t, tb.whoami(t, staticSecret), wire.CodeUnauthorized)

	// A login that takes a static login over, and a member of an org.
	issued := make(map[string]string)
	for _, login := range []string{"alice", "bob"} {
		start := tb.startLogin(t)
		tb.gh.Approve(start.UserCode, login)
		got := decodeReply[wire.DevicePollReply](t, tb.poll(t, start.Handle))
		issued[login] = got.Token
		secrets = append(secrets, start.Handle, start.UserCode, got.Token)
	}
	// A login the policy refuses.
	refused := tb.startLogin(t)
	tb.gh.Approve(refused.UserCode, "mallory")
	wantError(t, tb.poll(t, refused.Handle), wire.CodeNotAllowed)
	// A failure of GitHub in the middle of a login.
	failing := tb.startLogin(t)
	tb.gh.Approve(failing.UserCode, "alice")
	tb.gh.FailNext(http.StatusInternalServerError)
	wantError(t, tb.poll(t, failing.Handle), wire.CodeInternal)
	secrets = append(secrets, refused.Handle, refused.UserCode, failing.Handle, failing.UserCode)

	// A logout, and a failure of the store on a request that carries a token.
	decodeReply[wire.Empty](t, tb.post(t, wire.PathLogout, issued["alice"], wire.Empty{}))
	wantError(t, tb.whoami(t, issued["alice"]), wire.CodeUnauthorized)
	if err := tb.store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	wantError(t, tb.whoami(t, issued["bob"]), wire.CodeInternal)

	githubTokens := tb.gh.Tokens()
	if len(githubTokens) != 3 {
		t.Fatalf("the fake GitHub issued %d tokens, want 3", len(githubTokens))
	}
	secrets = append(secrets, githubTokens...)
	assertNoSecret(t, "the log of the static broker", static.log.String(), secrets...)
	assertNoSecret(t, "the log of the github broker", tb.log.String(), secrets...)

	// The check above is worth something only when these flows did log.
	for _, line := range []string{"login changed hands", "msg=login ", "msg=logout ", "request failed", "github login refused"} {
		if !strings.Contains(tb.log.String(), line) {
			t.Errorf("the log does not hold %q:\n%s", line, tb.log.String())
		}
	}
}

// TestKeyResolver: the service takes the resolver of its provider, and an
// injected one replaces it.
func TestKeyResolver(t *testing.T) {
	t.Run("static broker reads the configured keys", func(t *testing.T) {
		pub := authorizedKey(t)
		tb := newTestBroker(t, withConfig(func(c *Config) { c.StaticKeys = "alice=" + pub }))
		if _, ok := tb.svc.KeyResolver().(*keys.Static); !ok {
			t.Fatalf("resolver = %T, want *keys.Static", tb.svc.KeyResolver())
		}
		set, err := tb.svc.KeyResolver().Keys(context.Background(), "Alice", "")
		if err != nil || len(set.Keys) != 1 {
			t.Fatalf("Keys(alice) = %v, %v, want one key", set, err)
		}
		if set, err := tb.svc.KeyResolver().Keys(context.Background(), "bob", ""); err != nil || len(set.Keys) != 0 {
			t.Errorf("Keys(bob) = %v, %v, want an empty set", set, err)
		}
	})
	t.Run("a bad static list is refused", func(t *testing.T) {
		tb := newTestBroker(t)
		cfg := Config{StaticKeys: "alice=ssh-ed25519 nope"}
		if _, err := NewService(cfg, tb.store, identity.NewStatic(nil), nil); err == nil {
			t.Error("NewService accepted a bad static key list")
		}
	})
	t.Run("github broker asks the fake github through a cache", func(t *testing.T) {
		tb := newTestBroker(t, withGitHub(allowAlice), withOrgToken("org-token"))
		if _, ok := tb.svc.KeyResolver().(*keys.Cache); !ok {
			t.Fatalf("resolver = %T, want *keys.Cache", tb.svc.KeyResolver())
		}
		key := publicKey(t)
		tb.gh.AddUser("alice", 1001)
		tb.gh.AddSigningKey("alice", key)
		set, err := tb.svc.KeyResolver().Keys(context.Background(), "alice", ssh.FingerprintSHA256(key))
		if err != nil || len(set.Keys) != 1 || set.Source[ssh.FingerprintSHA256(key)] != keys.SourceGitHubSigning {
			t.Fatalf("Keys = %+v, %v, want the signing key", set, err)
		}
		requests := tb.gh.Requests()
		if len(requests) == 0 {
			t.Fatal("the fake GitHub saw no request")
		}
	})
	t.Run("a github provider with no api url still gets a cache", func(t *testing.T) {
		tb := newTestBroker(t)
		st := tb.store
		svc, err := NewService(Config{GitHubClientID: "x"}, st, stubProvider{name: identity.ProviderGitHub}, nil)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if _, ok := svc.KeyResolver().(*keys.Cache); !ok {
			t.Errorf("resolver = %T, want *keys.Cache", svc.KeyResolver())
		}
	})
	t.Run("another provider has no key source", func(t *testing.T) {
		tb := newTestBroker(t)
		svc, err := NewService(Config{}, tb.store, stubProvider{name: "other"}, nil)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if svc.KeyResolver() != nil {
			t.Errorf("resolver = %T, want nil", svc.KeyResolver())
		}
	})
	t.Run("an injected resolver wins", func(t *testing.T) {
		tb := newTestBroker(t, withOption(WithKeyResolver(newCountingKeys())))
		if _, ok := tb.svc.KeyResolver().(*countingKeys); !ok {
			t.Errorf("resolver = %T, want the injected one", tb.svc.KeyResolver())
		}
	})
}

// publicKey returns a fresh ed25519 public key.
func publicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return key
}
