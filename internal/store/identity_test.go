package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func mustIdentity(t *testing.T, s *Store, login, provider string) Identity {
	t.Helper()
	id, err := s.UpsertIdentity(Identity{Login: login, Provider: provider, Subject: "id-" + login, Via: "user"})
	if err != nil {
		t.Fatalf("UpsertIdentity(%q): %v", login, err)
	}
	return id
}

func mustToken(t *testing.T, s *Store, tok Token) Token {
	t.Helper()
	stored, err := s.CreateToken(tok)
	if err != nil {
		t.Fatalf("CreateToken(%q): %v", tok.Hash, err)
	}
	return stored
}

func mustLookup(t *testing.T, s *Store, hash string) Token {
	t.Helper()
	tok, err := s.LookupToken(hash)
	if err != nil {
		t.Fatalf("LookupToken(%q): %v", hash, err)
	}
	return tok
}

func mustSync(t *testing.T, s *Store, tokens map[string]string) {
	t.Helper()
	if err := s.SyncStaticTokens(tokens); err != nil {
		t.Fatalf("SyncStaticTokens(%v): %v", tokens, err)
	}
}

func TestUpsertIdentity(t *testing.T) {
	s, clock := openClocked(t)

	first, err := s.UpsertIdentity(Identity{
		Login: "alice", Provider: "github", Subject: "1001", Via: "org:example-org",
		// The time fields of the argument are ignored.
		FirstSeen: testEpoch.Add(-time.Hour), LastLogin: testEpoch.Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	want := Identity{
		Login: "alice", Provider: "github", Subject: "1001", Via: "org:example-org",
		FirstSeen: testEpoch, LastLogin: testEpoch, CheckedAt: testEpoch,
	}
	if first != want {
		t.Fatalf("first upsert = %+v, want %+v", first, want)
	}

	clock.Advance(time.Hour)
	second, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "2002", Via: "user"})
	if err != nil {
		t.Fatalf("second UpsertIdentity: %v", err)
	}
	later := testEpoch.Add(time.Hour)
	want = Identity{
		Login: "alice", Provider: "github", Subject: "2002", Via: "user",
		FirstSeen: testEpoch, LastLogin: later, CheckedAt: later,
	}
	if second != want {
		t.Fatalf("second upsert = %+v, want %+v (first_seen kept)", second, want)
	}

	got, err := s.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	if got != want {
		t.Fatalf("GetIdentity = %+v, want %+v", got, want)
	}
}

func TestUpsertIdentityRejects(t *testing.T) {
	s := openTemp(t)
	tests := []struct {
		name string
		id   Identity
	}{
		{"empty login", Identity{Provider: "github"}},
		{"empty provider", Identity{Login: "alice"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.UpsertIdentity(tc.id); err == nil {
				t.Fatal("UpsertIdentity: want an error, got nil")
			}
		})
	}
	if ids, err := s.ListIdentities("github"); err != nil || len(ids) != 0 {
		t.Fatalf("ListIdentities = (%v, %v), want nothing stored", ids, err)
	}
}

func TestGetIdentityUnknown(t *testing.T) {
	s := openTemp(t)
	mustIdentity(t, s, "alice", "github")
	for _, login := range []string{"bob", "", "Alice"} {
		if _, err := s.GetIdentity(login); !errors.Is(err, ErrUnknownIdentity) {
			t.Fatalf("GetIdentity(%q): got %v, want ErrUnknownIdentity", login, err)
		}
	}
}

func TestListIdentities(t *testing.T) {
	s := openTemp(t)
	mustIdentity(t, s, "carol", "github")
	mustIdentity(t, s, "alice", "github")
	mustIdentity(t, s, "bob", Static)

	tests := []struct {
		provider string
		want     []string
	}{
		{"github", []string{"alice", "carol"}},
		{Static, []string{"bob"}},
		{"other", nil},
	}
	for _, tc := range tests {
		t.Run(tc.provider, func(t *testing.T) {
			ids, err := s.ListIdentities(tc.provider)
			if err != nil {
				t.Fatalf("ListIdentities: %v", err)
			}
			var got []string
			for _, id := range ids {
				if id.Provider != tc.provider {
					t.Fatalf("identity %+v listed under %q", id, tc.provider)
				}
				got = append(got, id.Login)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("logins = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSetIdentityChecked(t *testing.T) {
	s, _ := openClocked(t)
	mustIdentity(t, s, "alice", "github")

	at := testEpoch.Add(3 * time.Hour)
	if err := s.SetIdentityChecked("alice", "org:example-org", at); err != nil {
		t.Fatalf("SetIdentityChecked: %v", err)
	}
	got, err := s.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	if got.Via != "org:example-org" || !got.CheckedAt.Equal(at) {
		t.Fatalf("identity = %+v, want via org:example-org checked at %v", got, at)
	}
	if !got.FirstSeen.Equal(testEpoch) || !got.LastLogin.Equal(testEpoch) || got.Subject != "id-alice" {
		t.Fatalf("identity = %+v, want first_seen, last_login and subject untouched", got)
	}

	if err := s.SetIdentityChecked("bob", "user", at); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("SetIdentityChecked(unknown): got %v, want ErrUnknownIdentity", err)
	}
}

func TestCreateToken(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	clock.Advance(time.Minute)

	expires := testEpoch.Add(48 * time.Hour)
	stored, err := s.CreateToken(Token{
		Hash: "h1", Login: "alice", Label: "device", Expires: expires,
		// Created and RevokedAt of the argument are ignored.
		Created: testEpoch.Add(-time.Hour), RevokedAt: testEpoch,
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	want := Token{Hash: "h1", Login: "alice", Label: "device", Created: testEpoch.Add(time.Minute), Expires: expires}
	if stored != want {
		t.Fatalf("stored = %+v, want %+v", stored, want)
	}
	if got := mustLookup(t, s, "h1"); got != want {
		t.Fatalf("LookupToken = %+v, want %+v", got, want)
	}

	tests := []struct {
		name    string
		tok     Token
		wantErr error
	}{
		{"login without an identity", Token{Hash: "h2", Login: "bob"}, ErrUnknownIdentity},
		{"empty hash", Token{Login: "alice"}, nil},
		{"empty login", Token{Hash: "h3"}, nil},
		{"hash already stored", Token{Hash: "h1", Login: "alice", Label: "other"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.CreateToken(tc.tok)
			if err == nil {
				t.Fatal("CreateToken: want an error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("CreateToken: got %v, want %v", err, tc.wantErr)
			}
		})
	}
	if got := mustLookup(t, s, "h1"); got != want {
		t.Fatalf("after the rejected inserts LookupToken = %+v, want %+v", got, want)
	}
	if toks, err := s.ListTokens("alice"); err != nil || len(toks) != 1 {
		t.Fatalf("ListTokens = (%v, %v), want the one token", toks, err)
	}
}

// TestLookupToken covers the three ways a presented token does not
// authenticate: it is unknown, it expired, it was revoked.
func TestLookupToken(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	mustToken(t, s, Token{Hash: "forever", Login: "alice"})
	mustToken(t, s, Token{Hash: "short", Login: "alice", Expires: testEpoch.Add(time.Hour)})
	mustToken(t, s, Token{Hash: "revoked", Login: "alice"})
	if err := s.RevokeToken("revoked"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	if _, err := s.LookupToken("nope"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("LookupToken(unknown): got %v, want ErrUnknownToken", err)
	}

	tests := []struct {
		name        string
		hash        string
		after       time.Duration
		wantUsable  bool
		wantExpired bool
		wantRevoked bool
	}{
		{"never expires", "forever", 10000 * time.Hour, true, false, false},
		{"before expiry", "short", time.Hour - time.Nanosecond, true, false, false},
		{"at expiry", "short", time.Hour, false, true, false},
		{"after expiry", "short", 2 * time.Hour, false, true, false},
		{"revoked", "revoked", 0, false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tok := mustLookup(t, s, tc.hash)
			now := clock.Now().Add(tc.after)
			if tok.Usable(now) != tc.wantUsable || tok.Expired(now) != tc.wantExpired || tok.Revoked() != tc.wantRevoked {
				t.Fatalf("token %+v at +%v: usable=%v expired=%v revoked=%v, want %v %v %v",
					tok, tc.after, tok.Usable(now), tok.Expired(now), tok.Revoked(),
					tc.wantUsable, tc.wantExpired, tc.wantRevoked)
			}
		})
	}
}

func TestRevokeToken(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	mustToken(t, s, Token{Hash: "h1", Login: "alice"})
	mustToken(t, s, Token{Hash: "h2", Login: "alice"})
	mustToken(t, s, Token{Hash: "hs", Login: "alice", Label: Static})

	clock.Advance(time.Hour)
	if err := s.RevokeToken("h1"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	first := testEpoch.Add(time.Hour)
	if got := mustLookup(t, s, "h1"); !got.RevokedAt.Equal(first) {
		t.Fatalf("RevokedAt = %v, want %v", got.RevokedAt, first)
	}

	// A second revocation keeps the time of the first.
	clock.Advance(time.Hour)
	if err := s.RevokeToken("h1"); err != nil {
		t.Fatalf("second RevokeToken: %v", err)
	}
	if got := mustLookup(t, s, "h1"); !got.RevokedAt.Equal(first) {
		t.Fatalf("RevokedAt after the second revoke = %v, want %v", got.RevokedAt, first)
	}

	if got := mustLookup(t, s, "h2"); got.Revoked() {
		t.Fatalf("the other token was revoked too: %+v", got)
	}

	// RevokeToken works on a hash, whatever its label.
	if err := s.RevokeToken("hs"); err != nil {
		t.Fatalf("RevokeToken(static): %v", err)
	}
	if got := mustLookup(t, s, "hs"); !got.Revoked() {
		t.Fatalf("static token not revoked: %+v", got)
	}

	if err := s.RevokeToken("nope"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("RevokeToken(unknown): got %v, want ErrUnknownToken", err)
	}
}

func TestRevokeTokensFor(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "a1", Login: "alice"})
	mustToken(t, s, Token{Hash: "a2", Login: "alice", Label: "device"})
	mustToken(t, s, Token{Hash: "a-old", Login: "alice"})
	mustToken(t, s, Token{Hash: "a-static", Login: "alice", Label: Static})
	mustToken(t, s, Token{Hash: "b1", Login: "bob"})
	if err := s.RevokeToken("a-old"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	clock.Advance(time.Hour)
	tests := []struct {
		name        string
		login       string
		wantRevoked int
		wantSkipped int
	}{
		{"revokes the live tokens and skips the static one", "alice", 2, 1},
		{"a second call finds nothing left to revoke", "alice", 0, 1},
		{"a login without tokens", "carol", 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			revoked, skipped, err := s.RevokeTokensFor(tc.login)
			if err != nil {
				t.Fatalf("RevokeTokensFor: %v", err)
			}
			if revoked != tc.wantRevoked || skipped != tc.wantSkipped {
				t.Fatalf("RevokeTokensFor = (%d, %d), want (%d, %d)", revoked, skipped, tc.wantRevoked, tc.wantSkipped)
			}
		})
	}

	at := testEpoch.Add(time.Hour)
	for _, hash := range []string{"a1", "a2"} {
		if got := mustLookup(t, s, hash); !got.RevokedAt.Equal(at) {
			t.Fatalf("%s RevokedAt = %v, want %v", hash, got.RevokedAt, at)
		}
	}
	if got := mustLookup(t, s, "a-old"); !got.RevokedAt.Equal(testEpoch) {
		t.Fatalf("already revoked token moved to %v, want %v", got.RevokedAt, testEpoch)
	}
	for _, hash := range []string{"a-static", "b1"} {
		if got := mustLookup(t, s, hash); got.Revoked() {
			t.Fatalf("%s was revoked: %+v", hash, got)
		}
	}
}

func TestListTokens(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "z-first", Login: "alice"})
	clock.Advance(time.Minute)
	mustToken(t, s, Token{Hash: "b-second", Login: "alice", Label: "device"})
	mustToken(t, s, Token{Hash: "a-second", Login: "alice", Expires: testEpoch.Add(time.Hour)})
	mustToken(t, s, Token{Hash: "bob-1", Login: "bob"})
	if err := s.RevokeToken("z-first"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	toks, err := s.ListTokens("alice")
	if err != nil {
		t.Fatalf("ListTokens: %v", err)
	}
	var got []string
	for _, tok := range toks {
		if tok.Login != "alice" {
			t.Fatalf("token %+v listed for alice", tok)
		}
		got = append(got, tok.Hash)
	}
	// Oldest first, the hash breaking a tie; the revoked one is listed.
	if want := []string{"z-first", "a-second", "b-second"}; !slices.Equal(got, want) {
		t.Fatalf("hashes = %v, want %v", got, want)
	}
	if !toks[0].Revoked() || toks[2].Label != "device" || !toks[1].Expires.Equal(testEpoch.Add(time.Hour)) {
		t.Fatalf("rows lost their fields: %+v", toks)
	}

	if toks, err := s.ListTokens("carol"); err != nil || len(toks) != 0 {
		t.Fatalf("ListTokens(unknown) = (%v, %v), want none", toks, err)
	}
}

func TestPruneTokens(t *testing.T) {
	s, clock := openClocked(t)
	mustIdentity(t, s, "alice", "github")

	// Revocation times are set by moving the clock back before each revoke.
	revokedAgo := map[string]time.Duration{
		"revoked-25h": 25 * time.Hour,
		"revoked-24h": 24 * time.Hour,
		"revoked-23h": 23 * time.Hour,
	}
	now := testEpoch.Add(100 * time.Hour)
	for hash, ago := range revokedAgo {
		mustToken(t, s, Token{Hash: hash, Login: "alice"})
		clock.Set(now.Add(-ago))
		if err := s.RevokeToken(hash); err != nil {
			t.Fatalf("RevokeToken(%s): %v", hash, err)
		}
	}
	mustToken(t, s, Token{Hash: "expired", Login: "alice", Expires: now.Add(-time.Minute)})
	mustToken(t, s, Token{Hash: "expires-now", Login: "alice", Expires: now})
	mustToken(t, s, Token{Hash: "expires-later", Login: "alice", Expires: now.Add(time.Nanosecond)})
	mustToken(t, s, Token{Hash: "forever", Login: "alice"})
	mustToken(t, s, Token{Hash: "static", Login: "alice", Label: Static})

	n, err := s.PruneTokens(now)
	if err != nil {
		t.Fatalf("PruneTokens: %v", err)
	}
	if n != 3 {
		t.Fatalf("PruneTokens deleted %d rows, want 3", n)
	}

	tests := []struct {
		hash string
		kept bool
	}{
		{"revoked-25h", false},
		{"revoked-24h", true},
		{"revoked-23h", true},
		{"expired", false},
		{"expires-now", false},
		{"expires-later", true},
		{"forever", true},
		{"static", true},
	}
	for _, tc := range tests {
		t.Run(tc.hash, func(t *testing.T) {
			_, err := s.LookupToken(tc.hash)
			switch {
			case tc.kept && err != nil:
				t.Fatalf("LookupToken: %v, want the row kept", err)
			case !tc.kept && !errors.Is(err, ErrUnknownToken):
				t.Fatalf("LookupToken: got %v, want ErrUnknownToken", err)
			}
		})
	}

	if n, err := s.PruneTokens(now); err != nil || n != 0 {
		t.Fatalf("second PruneTokens = (%d, %v), want (0, nil)", n, err)
	}
}

// TestSyncStaticTokensFreshDatabase: the sync alone makes a fresh database
// authenticate a configured token, because it writes the identity row too.
func TestSyncStaticTokensFreshDatabase(t *testing.T) {
	s, _ := openClocked(t)
	mustSync(t, s, map[string]string{"alice": "hash-a", "bob": "hash-b"})

	for login, hash := range map[string]string{"alice": "hash-a", "bob": "hash-b"} {
		tok := mustLookup(t, s, hash)
		want := Token{Hash: hash, Login: login, Label: Static, Created: testEpoch}
		if tok != want || !tok.Usable(testEpoch.Add(10000*time.Hour)) {
			t.Fatalf("token = %+v, want %+v, usable forever", tok, want)
		}
		id, err := s.GetIdentity(tok.Login)
		if err != nil {
			t.Fatalf("GetIdentity(%q): %v", tok.Login, err)
		}
		wantID := Identity{
			Login: login, Provider: Static, Subject: login, Via: Static,
			FirstSeen: testEpoch, LastLogin: testEpoch, CheckedAt: testEpoch,
		}
		if id != wantID {
			t.Fatalf("identity = %+v, want %+v", id, wantID)
		}
	}
}

// TestSyncStaticTokens walks one database through a series of configuration
// changes; the configuration always wins.
func TestSyncStaticTokens(t *testing.T) {
	s, clock := openClocked(t)

	// A broker-issued token of a login outside the configuration is not the
	// sync's business.
	mustIdentity(t, s, "dave", "github")
	mustToken(t, s, Token{Hash: "dave-device", Login: "dave", Label: "device"})

	mustSync(t, s, map[string]string{"alice": "hash-a", "bob": "hash-b"})

	t.Run("add a login", func(t *testing.T) {
		clock.Advance(time.Hour)
		mustSync(t, s, map[string]string{"alice": "hash-a", "bob": "hash-b", "carol": "hash-c"})
		if got := mustLookup(t, s, "hash-c"); got.Login != "carol" || got.Label != Static {
			t.Fatalf("carol's token = %+v", got)
		}
		// Rows that were already there keep their creation times.
		if got := mustLookup(t, s, "hash-a"); !got.Created.Equal(testEpoch) {
			t.Fatalf("alice's token created = %v, want %v", got.Created, testEpoch)
		}
		id, err := s.GetIdentity("alice")
		if err != nil {
			t.Fatalf("GetIdentity: %v", err)
		}
		if !id.FirstSeen.Equal(testEpoch) || !id.CheckedAt.Equal(testEpoch.Add(time.Hour)) {
			t.Fatalf("alice = %+v, want first_seen kept and checked_at moved", id)
		}
	})

	t.Run("remove a login", func(t *testing.T) {
		mustSync(t, s, map[string]string{"alice": "hash-a", "carol": "hash-c"})
		if _, err := s.LookupToken("hash-b"); !errors.Is(err, ErrUnknownToken) {
			t.Fatalf("bob's token: got %v, want ErrUnknownToken", err)
		}
		if toks, err := s.ListTokens("bob"); err != nil || len(toks) != 0 {
			t.Fatalf("ListTokens(bob) = (%v, %v), want none", toks, err)
		}
	})

	t.Run("rotate a token", func(t *testing.T) {
		mustSync(t, s, map[string]string{"alice": "hash-a2", "carol": "hash-c"})
		if _, err := s.LookupToken("hash-a"); !errors.Is(err, ErrUnknownToken) {
			t.Fatalf("alice's old token: got %v, want ErrUnknownToken", err)
		}
		if got := mustLookup(t, s, "hash-a2"); got.Login != "alice" || got.Revoked() {
			t.Fatalf("alice's new token = %+v", got)
		}
	})

	t.Run("un-revoke a configured hash", func(t *testing.T) {
		if err := s.RevokeToken("hash-c"); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		mustSync(t, s, map[string]string{"alice": "hash-a2", "carol": "hash-c"})
		if got := mustLookup(t, s, "hash-c"); got.Revoked() {
			t.Fatalf("carol's configured token is still revoked: %+v", got)
		}
	})

	t.Run("move a hash to another login", func(t *testing.T) {
		mustSync(t, s, map[string]string{"alice": "hash-a2", "bob": "hash-c"})
		if got := mustLookup(t, s, "hash-c"); got.Login != "bob" || got.Label != Static {
			t.Fatalf("moved token = %+v, want it to belong to bob", got)
		}
		if toks, err := s.ListTokens("carol"); err != nil || len(toks) != 0 {
			t.Fatalf("ListTokens(carol) = (%v, %v), want none", toks, err)
		}
	})

	t.Run("an invalid configuration changes nothing", func(t *testing.T) {
		for name, tokens := range map[string]map[string]string{
			"empty login":      {"": "hash-x", "alice": "hash-a3"},
			"empty hash":       {"erin": "", "alice": "hash-a3"},
			"one hash for two": {"erin": "hash-a3", "alice": "hash-a3"},
		} {
			if err := s.SyncStaticTokens(tokens); err == nil {
				t.Fatalf("%s: want an error, got nil", name)
			}
		}
		if got := mustLookup(t, s, "hash-a2"); got.Login != "alice" {
			t.Fatalf("alice's token = %+v, want it untouched", got)
		}
		if _, err := s.LookupToken("hash-a3"); !errors.Is(err, ErrUnknownToken) {
			t.Fatalf("a token of a refused configuration was stored: %v", err)
		}
		if _, err := s.GetIdentity("erin"); !errors.Is(err, ErrUnknownIdentity) {
			t.Fatalf("an identity of a refused configuration was stored: %v", err)
		}
	})

	t.Run("an empty configuration removes every static token", func(t *testing.T) {
		mustSync(t, s, nil)
		for _, hash := range []string{"hash-a2", "hash-c"} {
			if _, err := s.LookupToken(hash); !errors.Is(err, ErrUnknownToken) {
				t.Fatalf("%s: got %v, want ErrUnknownToken", hash, err)
			}
		}
		// The identity rows stay; without a token they authenticate nobody.
		if _, err := s.GetIdentity("alice"); err != nil {
			t.Fatalf("GetIdentity(alice): %v", err)
		}
	})

	if got := mustLookup(t, s, "dave-device"); got.Login != "dave" || got.Label != "device" || got.Revoked() {
		t.Fatalf("dave's broker-issued token = %+v, want it untouched", got)
	}
	if id, err := s.GetIdentity("dave"); err != nil || id.Provider != "github" {
		t.Fatalf("dave = (%+v, %v), want the github identity untouched", id, err)
	}
}

// TestSyncStaticTokensProviderChange: a login that another provider admitted
// and that the static configuration now names changes hands. The tokens the
// other provider issued must stop working, or they would authenticate as the
// static login.
func TestSyncStaticTokensProviderChange(t *testing.T) {
	s, _ := openClocked(t)
	mustIdentity(t, s, "alice", "github")
	mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})
	mustToken(t, s, Token{Hash: "alice-unlabelled", Login: "alice"})
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "bob-device", Login: "bob", Label: "device"})

	mustSync(t, s, map[string]string{"alice": "hash-a"})

	id, err := s.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	if id.Provider != Static || id.Subject != "alice" || id.Via != Static {
		t.Fatalf("alice = %+v, want a static identity", id)
	}
	for _, hash := range []string{"alice-device", "alice-unlabelled"} {
		if _, err := s.LookupToken(hash); !errors.Is(err, ErrUnknownToken) {
			t.Fatalf("%s: got %v, want ErrUnknownToken", hash, err)
		}
	}
	if got := mustLookup(t, s, "hash-a"); got.Login != "alice" || got.Label != Static {
		t.Fatalf("alice's static token = %+v", got)
	}
	if got := mustLookup(t, s, "bob-device"); got.Revoked() {
		t.Fatalf("bob is not configured, his token must stay: %+v", got)
	}
}

// TestAuditOnlyStore: a store from OpenAudit serves the audit log and refuses
// everything else.
func TestAuditOnlyStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peerbus.db")
	full, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := full.AuditAppend(AuditRow{Seq: 0, PrevHash: "g", Hash: "h0", Event: []byte("e0")}); err != nil {
		t.Fatalf("AuditAppend: %v", err)
	}
	if err := full.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s, err := OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	for name, call := range nonAuditCalls(s) {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrAuditOnly) {
				t.Fatalf("%s on an audit-only store: got %v, want ErrAuditOnly", name, err)
			}
		})
	}

	if err := s.AuditAppend(AuditRow{Seq: 1, PrevHash: "h0", Hash: "h1", Event: []byte("e1")}); err != nil {
		t.Fatalf("AuditAppend: %v", err)
	}
	if n, err := s.AuditCount(); err != nil || n != 2 {
		t.Fatalf("AuditCount = (%d, %v), want (2, nil)", n, err)
	}
	if last, ok, err := s.AuditLast(); err != nil || !ok || last.Hash != "h1" {
		t.Fatalf("AuditLast = (%+v, %v, %v), want the appended row", last, ok, err)
	}
	if rows, err := s.AuditRows(); err != nil || len(rows) != 2 {
		t.Fatalf("AuditRows = (%v, %v), want 2 rows", rows, err)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := s.GetIdentity("alice"); !errors.Is(err, ErrClosed) {
		t.Fatalf("GetIdentity after Close: got %v, want ErrClosed", err)
	}
}
