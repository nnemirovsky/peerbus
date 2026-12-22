package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// mustIdentity records login as a new login or as the same holder as
// before. A call that makes the login change hands fails the test.
func mustIdentity(t *testing.T, s *Store, login, provider string) Identity {
	t.Helper()
	id, handover, err := s.UpsertIdentity(Identity{Login: login, Provider: provider, Subject: "id-" + login, Via: "user"})
	if err != nil {
		t.Fatalf("UpsertIdentity(%q): %v", login, err)
	}
	if handover != nil {
		t.Fatalf("UpsertIdentity(%q): unexpected hand-over %+v", login, handover)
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

// mustSync syncs the static configuration and returns the hand-overs.
func mustSync(t *testing.T, s *Store, tokens map[string]string) []Handover {
	t.Helper()
	return mustSyncAll(t, s, tokens).Handovers
}

// mustSyncAll syncs the static configuration and returns what it changed.
func mustSyncAll(t *testing.T, s *Store, tokens map[string]string) StaticSync {
	t.Helper()
	sync, err := s.SyncStaticTokens(tokens)
	if err != nil {
		t.Fatalf("SyncStaticTokens(%v): %v", tokens, err)
	}
	return sync
}

// mustNoToken fails the test unless no token row has the hash.
func mustNoToken(t *testing.T, s *Store, hash string) {
	t.Helper()
	if tok, err := s.LookupToken(hash); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("LookupToken(%q) = (%+v, %v), want ErrUnknownToken", hash, tok, err)
	}
}

func TestUpsertIdentity(t *testing.T) {
	s, clock := openClocked(t)

	first, handover, err := s.UpsertIdentity(Identity{
		Login: "alice", Provider: "github", Subject: "1001", Via: "org:example-org",
		// The time fields of the argument are ignored.
		FirstSeen: testEpoch.Add(-time.Hour), LastLogin: testEpoch.Add(-time.Hour),
	})
	if err != nil || handover != nil {
		t.Fatalf("UpsertIdentity = (_, %+v, %v), want no hand-over and no error", handover, err)
	}
	want := Identity{
		Login: "alice", Provider: "github", Subject: "1001", Via: "org:example-org",
		FirstSeen: testEpoch, LastLogin: testEpoch, CheckedAt: testEpoch,
	}
	if first != want {
		t.Fatalf("first upsert = %+v, want %+v", first, want)
	}

	// The same holder logs in again: the tokens and sessions stay.
	mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})
	mustSession(t, s, "alice", "laptop")
	clock.Advance(time.Hour)
	second, handover, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"})
	if err != nil || handover != nil {
		t.Fatalf("second UpsertIdentity = (_, %+v, %v), want no hand-over and no error", handover, err)
	}
	later := testEpoch.Add(time.Hour)
	want = Identity{
		Login: "alice", Provider: "github", Subject: "1001", Via: "user",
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
	if tok := mustLookup(t, s, "alice-device"); tok.Revoked() {
		t.Fatalf("token of the same holder = %+v, want it untouched", tok)
	}
	if _, err := s.GetSession(SessionKey{"alice", "laptop"}); err != nil {
		t.Fatalf("session of the same holder: %v", err)
	}
}

// TestUpsertIdentityHandover: a login recorded with another provider or
// another subject belongs to someone else. Everything the former holder had
// goes in the same call: every token, static ones included (RevokeTokensFor
// skips those, so a static token would otherwise authenticate as the new
// holder), and every session with its inbox, so the new holder reads none of
// the former holder's direct messages.
func TestUpsertIdentityHandover(t *testing.T) {
	tests := []struct {
		name string
		// seed makes alice a holder with tokens, and returns their hashes.
		seed func(t *testing.T, s *Store) []string
		next Identity
	}{
		{
			name: "static to github",
			seed: func(t *testing.T, s *Store) []string {
				mustSync(t, s, map[string]string{"alice": "alice-static", "bob": "bob-token"})
				// The only by-login revoker leaves the static token alone.
				if got, err := s.RevokeTokensFor("alice"); err != nil || got.Tokens != 0 || got.SkippedStatic != 1 {
					t.Fatalf("RevokeTokensFor = (%+v, %v), want 0 revoked and 1 skipped", got, err)
				}
				return []string{"alice-static"}
			},
			next: Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"},
		},
		{
			name: "another subject under one provider",
			seed: func(t *testing.T, s *Store) []string {
				if _, _, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"}); err != nil {
					t.Fatalf("UpsertIdentity: %v", err)
				}
				mustIdentity(t, s, "bob", "github")
				mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})
				mustToken(t, s, Token{Hash: "alice-revoked", Login: "alice"})
				mustToken(t, s, Token{Hash: "alice-static", Login: "alice", Label: Static})
				mustToken(t, s, Token{Hash: "bob-token", Login: "bob", Label: "device"})
				if _, err := s.RevokeToken("alice-revoked"); err != nil {
					t.Fatalf("RevokeToken: %v", err)
				}
				return []string{"alice-device", "alice-revoked", "alice-static"}
			},
			next: Identity{Login: "alice", Provider: "github", Subject: "2002", Via: "org:example-org"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, clock := openClocked(t)
			hashes := tc.seed(t, s)
			previous, err := s.GetIdentity("alice")
			if err != nil {
				t.Fatalf("GetIdentity: %v", err)
			}
			mustSession(t, s, "alice", "laptop")
			mustSession(t, s, "alice", "desk")
			mustSession(t, s, "bob", "desk")
			mustSubscribe(t, s, "alice", "desk", "notes", From{})
			mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
			mustAppend(t, s, "direct-0002", "alice/desk", inboxRef("bob/desk"))
			mustAppend(t, s, "notes-0001", "bob/desk", topicRef("notes"))

			clock.Advance(time.Hour)
			stored, handover, err := s.UpsertIdentity(tc.next)
			if err != nil {
				t.Fatalf("UpsertIdentity: %v", err)
			}
			later := testEpoch.Add(time.Hour)
			want := tc.next
			want.FirstSeen, want.LastLogin, want.CheckedAt = later, later, later
			if stored != want {
				t.Fatalf("stored = %+v, want %+v (a new row for the new holder)", stored, want)
			}
			if handover == nil {
				t.Fatal("UpsertIdentity reported no hand-over")
			}
			wantSessions := []DeletedSession{{SessionKey: SessionKey{Login: "alice", Name: "desk"}}, {SessionKey: SessionKey{Login: "alice", Name: "laptop"}}}
			if handover.Previous != previous || handover.Tokens != len(hashes) || !slices.Equal(handover.Sessions, wantSessions) {
				t.Fatalf("hand-over = %+v, want previous %+v, %d tokens, sessions %v", handover, previous, len(hashes), wantSessions)
			}

			for _, hash := range hashes {
				mustNoToken(t, s, hash)
			}
			if toks, err := s.ListTokens("alice"); err != nil || len(toks) != 0 {
				t.Fatalf("ListTokens(alice) = (%v, %v), want none", toks, err)
			}
			for _, name := range []string{"laptop", "desk"} {
				if _, err := s.GetSession(SessionKey{"alice", name}); !errors.Is(err, ErrUnknownSession) {
					t.Fatalf("GetSession(alice/%s): got %v, want ErrUnknownSession", name, err)
				}
			}
			if _, err := s.GetMessage("direct-0001"); !errors.Is(err, ErrUnknownMessage) {
				t.Fatalf("direct message to the former holder: got %v, want ErrUnknownMessage", err)
			}

			// The new holder starts a session under the old name and reads
			// nothing the former holder was sent.
			mustSession(t, s, "alice", "laptop")
			if got, more := mustUnread(t, s, "alice", "laptop", 10, nil); len(got) != 0 || more {
				t.Fatalf("unread of the new holder = (%v, %v), want nothing", got, more)
			}

			// The other login and the shared logs are not touched.
			if tok := mustLookup(t, s, "bob-token"); tok.Login != "bob" || tok.Revoked() {
				t.Fatalf("bob's token = %+v, want it untouched", tok)
			}
			if got, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(got, []string{"direct-0002"}) {
				t.Fatalf("unread of bob/desk = %v, want direct-0002", got)
			}
			if _, err := s.GetMessage("notes-0001"); err != nil {
				t.Fatalf("topic message: %v", err)
			}

			// The new holder logging in again is no hand-over.
			mustToken(t, s, Token{Hash: "alice-new", Login: "alice", Label: "device"})
			if _, handover, err := s.UpsertIdentity(tc.next); err != nil || handover != nil {
				t.Fatalf("second UpsertIdentity = (_, %+v, %v), want no hand-over and no error", handover, err)
			}
			if tok := mustLookup(t, s, "alice-new"); tok.Revoked() {
				t.Fatalf("token of the new holder = %+v, want it untouched", tok)
			}
		})
	}
}

// TestUpsertIdentityHandoverRollsBack: a hand-over that cannot complete
// deletes nothing.
func TestUpsertIdentityHandoverRollsBack(t *testing.T) {
	s := openTemp(t)
	mustIdentity(t, s, "alice", "github")
	mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})
	mustSession(t, s, "alice", "laptop")
	// The hand-over deletes tokens first, then sessions: without a sessions
	// table it fails after the first delete.
	if _, err := s.db.Exec(`ALTER TABLE sessions RENAME TO sessions_gone`); err != nil {
		t.Fatalf("rename: %v", err)
	}

	if _, _, err := s.UpsertIdentity(Identity{Login: "alice", Provider: Static, Subject: "alice", Via: Static}); err == nil {
		t.Fatal("UpsertIdentity: want an error, got nil")
	}
	if tok := mustLookup(t, s, "alice-device"); tok.Login != "alice" {
		t.Fatalf("token after the failed hand-over = %+v, want it kept", tok)
	}
	if id, err := s.GetIdentity("alice"); err != nil || id.Provider != "github" {
		t.Fatalf("identity after the failed hand-over = (%+v, %v), want the github row", id, err)
	}
}

// TestLogin: a login is recorded and gets its token in one call. The token
// belongs to the login of the identity whatever the token argument names.
func TestLogin(t *testing.T) {
	s, clock := openClocked(t)
	clock.Advance(time.Minute)
	expires := testEpoch.Add(48 * time.Hour)

	id, tok, handover, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"},
		Token{Hash: "h1", Login: "somebody-else", Label: "login", Expires: expires}, nil, NameRule{})
	if err != nil || handover != nil {
		t.Fatalf("Login = (_, _, %+v, %v), want no hand-over and no error", handover, err)
	}
	at := testEpoch.Add(time.Minute)
	if want := (Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user", FirstSeen: at, LastLogin: at, CheckedAt: at}); id != want {
		t.Fatalf("identity = %+v, want %+v", id, want)
	}
	want := Token{Hash: "h1", Login: "alice", Label: "login", Created: at, Expires: expires}
	if tok != want {
		t.Fatalf("token = %+v, want %+v", tok, want)
	}
	if got := mustLookup(t, s, "h1"); got != want {
		t.Fatalf("LookupToken = %+v, want %+v", got, want)
	}

	// The same holder again: a second token, the first one stays.
	if _, _, handover, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"}, Token{Hash: "h2"}, nil, NameRule{}); err != nil || handover != nil {
		t.Fatalf("second Login = (_, _, %+v, %v), want no hand-over and no error", handover, err)
	}
	if toks, err := s.ListTokens("alice"); err != nil || len(toks) != 2 {
		t.Fatalf("ListTokens = (%v, %v), want both tokens", toks, err)
	}

	rejects := []struct {
		name string
		id   Identity
		tok  Token
	}{
		{"empty login", Identity{Provider: "github"}, Token{Hash: "h3"}},
		{"empty provider", Identity{Login: "bob"}, Token{Hash: "h3"}},
		{"empty token hash", Identity{Login: "bob", Provider: "github"}, Token{}},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := s.Login(tc.id, tc.tok, nil, NameRule{}); err == nil {
				t.Fatal("Login: want an error, got nil")
			}
			if _, err := s.GetIdentity("bob"); !errors.Is(err, ErrUnknownIdentity) {
				t.Fatalf("GetIdentity(bob) = %v, want ErrUnknownIdentity", err)
			}
		})
	}
}

// TestLoginHandover: a login that changes hands in Login leaves exactly one
// token behind, the one of the new holder. Everything of the former holder
// goes, and the new token is not swept up with it.
func TestLoginHandover(t *testing.T) {
	s := openTemp(t)
	if _, _, _, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"}, Token{Hash: "old"}, nil, NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	mustSession(t, s, "alice", "laptop")

	id, tok, handover, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "9009", Via: "user"}, Token{Hash: "new"}, nil, NameRule{})
	if err != nil {
		t.Fatalf("Login of the new holder: %v", err)
	}
	if handover == nil || handover.Previous.Subject != "1001" || handover.Tokens != 1 ||
		!slices.Equal(handover.Sessions, []DeletedSession{{SessionKey: SessionKey{Login: "alice", Name: "laptop"}}}) {
		t.Fatalf("hand-over = %+v, want the former holder with one token and one session", handover)
	}
	if id.Subject != "9009" || tok.Hash != "new" || tok.Login != "alice" {
		t.Fatalf("Login = (%+v, %+v), want the new holder and its token", id, tok)
	}
	mustNoToken(t, s, "old")
	toks, err := s.ListTokens("alice")
	if err != nil || len(toks) != 1 || toks[0].Hash != "new" {
		t.Fatalf("ListTokens = (%+v, %v), want the token of the new holder alone", toks, err)
	}
}

// TestLoginRollsBack: when the token cannot be stored, the identity is not
// recorded either and no hand-over happens: a login is all of it or nothing.
func TestLoginRollsBack(t *testing.T) {
	s := openTemp(t)
	if _, _, _, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"}, Token{Hash: "old"}, nil, NameRule{}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	mustSession(t, s, "alice", "laptop")

	// The hash is taken (by bob), so the insert of the token fails after the
	// hand-over has deleted what alice had.
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "taken", Login: "bob"})
	if _, _, _, err := s.Login(
		Identity{Login: "alice", Provider: "github", Subject: "9009", Via: "user"}, Token{Hash: "taken"}, nil, NameRule{}); err == nil {
		t.Fatal("Login with a hash that is stored already: want an error, got nil")
	}
	if id, err := s.GetIdentity("alice"); err != nil || id.Subject != "1001" {
		t.Fatalf("identity after the failed login = (%+v, %v), want the former holder", id, err)
	}
	if tok := mustLookup(t, s, "old"); tok.Login != "alice" {
		t.Fatalf("token after the failed login = %+v, want it kept", tok)
	}
	if _, err := s.GetSession(SessionKey{Login: "alice", Name: "laptop"}); err != nil {
		t.Fatalf("session after the failed login: %v", err)
	}
	if tok := mustLookup(t, s, "taken"); tok.Login != "bob" {
		t.Fatalf("the token of bob = %+v", tok)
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
			if _, _, err := s.UpsertIdentity(tc.id); err == nil {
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
	alice := mustIdentity(t, s, "alice", "github")

	at := testEpoch.Add(3 * time.Hour)
	checked := alice
	checked.Via = "org:example-org"
	if err := s.SetIdentityChecked(checked, at); err != nil {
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

	if err := s.SetIdentityChecked(Identity{Login: "bob", Provider: "github", Subject: "id-bob", Via: "user"}, at); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatalf("SetIdentityChecked(unknown): got %v, want ErrUnknownIdentity", err)
	}
}

// TestSetIdentityChecked_OtherHolder: a check of one account is not recorded
// on the row of the next holder of the name.
func TestSetIdentityChecked_OtherHolder(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Identity)
	}{
		{"another subject", func(id *Identity) { id.Subject = "id-former-alice" }},
		{"another provider", func(id *Identity) { id.Provider = Static }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openClocked(t)
			alice := mustIdentity(t, s, "alice", "github")
			former := alice
			tc.edit(&former)
			former.Via = "org:example-org"
			if err := s.SetIdentityChecked(former, testEpoch.Add(time.Hour)); !errors.Is(err, ErrUnknownIdentity) {
				t.Fatalf("SetIdentityChecked(former holder) = %v, want ErrUnknownIdentity", err)
			}
			got, err := s.GetIdentity("alice")
			if err != nil {
				t.Fatalf("GetIdentity: %v", err)
			}
			if got.Via != "user" || !got.CheckedAt.Equal(alice.CheckedAt) {
				t.Fatalf("identity = %+v, want the holder's row untouched", got)
			}
		})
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
	if _, err := s.RevokeToken("revoked"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	if _, err := s.LookupToken("nope"); !errors.Is(err, ErrUnknownToken) {
		t.Fatalf("LookupToken(unknown): got %v, want ErrUnknownToken", err)
	}

	tests := []struct {
		name        string
		hash        string
		after       time.Duration
		wantExpired bool
		wantRevoked bool
	}{
		{"never expires", "forever", 10000 * time.Hour, false, false},
		{"before expiry", "short", time.Hour - time.Nanosecond, false, false},
		{"at expiry", "short", time.Hour, true, false},
		{"after expiry", "short", 2 * time.Hour, true, false},
		{"revoked", "revoked", 0, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tok := mustLookup(t, s, tc.hash)
			now := clock.Now().Add(tc.after)
			if tok.Expired(now) != tc.wantExpired || tok.Revoked() != tc.wantRevoked {
				t.Fatalf("token %+v at +%v: expired=%v revoked=%v, want %v %v",
					tok, tc.after, tok.Expired(now), tok.Revoked(), tc.wantExpired, tc.wantRevoked)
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
	if _, err := s.RevokeToken("h1"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	first := testEpoch.Add(time.Hour)
	if got := mustLookup(t, s, "h1"); !got.RevokedAt.Equal(first) {
		t.Fatalf("RevokedAt = %v, want %v", got.RevokedAt, first)
	}

	// A second revocation keeps the time of the first.
	clock.Advance(time.Hour)
	if _, err := s.RevokeToken("h1"); err != nil {
		t.Fatalf("second RevokeToken: %v", err)
	}
	if got := mustLookup(t, s, "h1"); !got.RevokedAt.Equal(first) {
		t.Fatalf("RevokedAt after the second revoke = %v, want %v", got.RevokedAt, first)
	}

	if got := mustLookup(t, s, "h2"); got.Revoked() {
		t.Fatalf("the other token was revoked too: %+v", got)
	}

	// RevokeToken works on a hash, whatever its label.
	if _, err := s.RevokeToken("hs"); err != nil {
		t.Fatalf("RevokeToken(static): %v", err)
	}
	if got := mustLookup(t, s, "hs"); !got.Revoked() {
		t.Fatalf("static token not revoked: %+v", got)
	}

	if _, err := s.RevokeToken("nope"); !errors.Is(err, ErrUnknownToken) {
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
	if _, err := s.RevokeToken("a-old"); err != nil {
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
			got, err := s.RevokeTokensFor(tc.login)
			if err != nil {
				t.Fatalf("RevokeTokensFor: %v", err)
			}
			if got.Tokens != tc.wantRevoked || got.SkippedStatic != tc.wantSkipped {
				t.Fatalf("RevokeTokensFor = (%d, %d), want (%d, %d)", got.Tokens, got.SkippedStatic, tc.wantRevoked, tc.wantSkipped)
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

// TestRevokeTokensOf: the revoke of a re-check is bound to the account it
// decided about. While the login is that account's it revokes like
// RevokeTokensFor; once the login is held by somebody else it revokes
// nothing.
func TestRevokeTokensOf(t *testing.T) {
	s, clock := openClocked(t)
	alice := mustIdentity(t, s, "alice", "github")
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "a1", Login: "alice"})
	mustToken(t, s, Token{Hash: "a-static", Login: "alice", Label: Static})
	mustToken(t, s, Token{Hash: "b1", Login: "bob"})
	clock.Advance(time.Hour)

	for _, tc := range []struct {
		name string
		id   Identity
	}{
		{"another subject", Identity{Login: "alice", Provider: "github", Subject: "id-former-alice"}},
		{"another provider", Identity{Login: "alice", Provider: Static, Subject: alice.Subject}},
		{"a login without a row", Identity{Login: "carol", Provider: "github", Subject: "id-carol"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n, err := s.RevokeTokensOf(tc.id, RevokedLeftOrg, ""); !errors.Is(err, ErrUnknownIdentity) || n != (Revocation{}) {
				t.Fatalf("RevokeTokensOf = %+v, %v, want nothing and ErrUnknownIdentity", n, err)
			}
			if got := mustLookup(t, s, "a1"); got.Revoked() {
				t.Fatalf("the token of the holder was revoked: %+v", got)
			}
		})
	}

	if n, err := s.RevokeTokensOf(alice, RevokedLeftOrg, ""); err != nil || n.Tokens != 1 {
		t.Fatalf("RevokeTokensOf(holder) = %+v, %v, want 1 revoked", n, err)
	}
	if got := mustLookup(t, s, "a1"); !got.RevokedAt.Equal(testEpoch.Add(time.Hour)) {
		t.Fatalf("a1 RevokedAt = %v, want %v", got.RevokedAt, testEpoch.Add(time.Hour))
	}
	for _, hash := range []string{"a-static", "b1"} {
		if got := mustLookup(t, s, hash); got.Revoked() {
			t.Fatalf("%s was revoked: %+v", hash, got)
		}
	}
	if n, err := s.RevokeTokensOf(alice, RevokedLeftOrg, ""); err != nil || n.Tokens != 0 {
		t.Fatalf("RevokeTokensOf(holder) again = %+v, %v, want 0 revoked", n, err)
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
	if _, err := s.RevokeToken("z-first"); err != nil {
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
		if _, err := s.RevokeToken(hash); err != nil {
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
		if tok != want || tok.Revoked() || tok.Expired(testEpoch.Add(10000*time.Hour)) {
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
		if _, err := s.RevokeToken("hash-c"); err != nil {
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
			if _, err := s.SyncStaticTokens(tokens); err == nil {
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

// TestSyncStaticTokensOrphansPastedGrants: a grant pasted from a static
// token is revoked (parent_gone), and the unused codes pasted from it are
// deleted, by the sync that removes the token or moves it to another login,
// so a configuration restored before any sweep does not bring them back. A
// grant of the login that keeps the token is left alone.
func TestSyncStaticTokensOrphansPastedGrants(t *testing.T) {
	f := newOAuthFixture(t)
	mustSync(t, f.s, map[string]string{"alice": "hash-a", "bob": "hash-b"})
	f.grant("alice", "g-alice", "hash-a")
	f.issue("alice", "code-alice", "hash-a")
	f.grant("bob", "g-bob", "hash-b")
	f.issue("bob", "code-bob", "hash-b")
	f.grant("bob", "g-github", "")

	// alice's token leaves the configuration, bob's moves to carol.
	sync := mustSyncAll(t, f.s, map[string]string{"alice": "hash-a2", "carol": "hash-b"})
	var orphaned []string
	for _, g := range sync.Orphaned {
		if g.RevokedReason != RevokedParentGone || g.Revoked.IsZero() {
			t.Errorf("orphaned grant %s = %+v, want it revoked for parent_gone", g.ID, g)
		}
		orphaned = append(orphaned, g.ID)
	}
	if want := []string{"g-bob", "g-alice"}; !slices.Equal(orphaned, want) {
		t.Fatalf("orphaned = %v, want %v", orphaned, want)
	}
	for _, code := range []string{"code-alice", "code-bob"} {
		if _, err := f.s.GetCode(code); !errors.Is(err, ErrGrantInvalid) {
			t.Errorf("the unused code %s pasted from a token that went: %v", code, err)
		}
	}
	if g := f.getGrant("g-github"); !g.Revoked.IsZero() {
		t.Errorf("a grant that was not pasted was revoked: %+v", g)
	}

	// The configuration comes back before any sweep: nothing comes back with
	// it, and a sync that changes nothing orphans nothing.
	mustSync(t, f.s, map[string]string{"alice": "hash-a", "bob": "hash-b"})
	for _, id := range []string{"g-alice", "g-bob"} {
		if g := f.getGrant(id); g.Revoked.IsZero() {
			t.Errorf("grant %s works again with its token: %+v", id, g)
		}
	}
	f.grant("bob", "g-bob2", "hash-b")
	if again := mustSyncAll(t, f.s, map[string]string{"alice": "hash-a", "bob": "hash-b"}); len(again.Orphaned) != 0 {
		t.Fatalf("a sync that changed nothing orphaned %+v", again.Orphaned)
	}
	if g := f.getGrant("g-bob2"); !g.Revoked.IsZero() {
		t.Errorf("the grant of the login that keeps its token was revoked: %+v", g)
	}
}

// TestSyncStaticTokensProviderChange: a login that another provider admitted
// and that the static configuration now names changes hands. The tokens the
// other provider issued must stop working, or they would authenticate as the
// static login, and the sessions go with them, or the static holder would
// read the direct messages queued for the former one.
func TestSyncStaticTokensProviderChange(t *testing.T) {
	s, clock := openClocked(t)
	alice := mustIdentity(t, s, "alice", "github")
	mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})
	mustToken(t, s, Token{Hash: "alice-unlabelled", Login: "alice"})
	mustIdentity(t, s, "bob", "github")
	mustToken(t, s, Token{Hash: "bob-device", Login: "bob", Label: "device"})
	carol := mustIdentity(t, s, "carol", "github")
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "direct-0002", "alice/laptop", inboxRef("bob/desk"))

	clock.Advance(time.Hour)
	handovers := mustSync(t, s, map[string]string{"alice": "hash-a", "carol": "hash-c", "dave": "hash-d"})

	// alice had tokens and sessions, carol had neither, dave is new.
	want := []Handover{
		{Previous: alice, Tokens: 2, Sessions: []DeletedSession{{SessionKey: SessionKey{Login: "alice", Name: "desk"}}, {SessionKey: SessionKey{Login: "alice", Name: "laptop"}}}},
		{Previous: carol},
	}
	if len(handovers) != len(want) {
		t.Fatalf("hand-overs = %+v, want %+v", handovers, want)
	}
	for i, got := range handovers {
		if got.Previous != want[i].Previous || got.Tokens != want[i].Tokens || !slices.Equal(got.Sessions, want[i].Sessions) {
			t.Fatalf("hand-over %d = %+v, want %+v", i, got, want[i])
		}
	}

	later := testEpoch.Add(time.Hour)
	id, err := s.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	wantID := Identity{
		Login: "alice", Provider: Static, Subject: "alice", Via: Static,
		FirstSeen: later, LastLogin: later, CheckedAt: later,
	}
	if id != wantID {
		t.Fatalf("alice = %+v, want %+v", id, wantID)
	}
	for _, hash := range []string{"alice-device", "alice-unlabelled"} {
		mustNoToken(t, s, hash)
	}
	if got := mustLookup(t, s, "hash-a"); got.Login != "alice" || got.Label != Static {
		t.Fatalf("alice's static token = %+v", got)
	}

	// The static holder of the login gets none of the former holder's
	// sessions, cursors or direct messages.
	for _, name := range []string{"laptop", "desk"} {
		if _, err := s.GetSession(SessionKey{"alice", name}); !errors.Is(err, ErrUnknownSession) {
			t.Fatalf("GetSession(alice/%s): got %v, want ErrUnknownSession", name, err)
		}
	}
	if _, err := s.GetMessage("direct-0001"); !errors.Is(err, ErrUnknownMessage) {
		t.Fatalf("direct message to the former holder: got %v, want ErrUnknownMessage", err)
	}
	mustSession(t, s, "alice", "laptop")
	if got, more := mustUnread(t, s, "alice", "laptop", 10, nil); len(got) != 0 || more {
		t.Fatalf("unread of the static holder = (%v, %v), want nothing", got, more)
	}
	if _, ok := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); ok {
		t.Fatal("the static holder inherited a topic subscription")
	}

	// bob is not configured: his row, token, session and inbox stay.
	if got := mustLookup(t, s, "bob-device"); got.Revoked() {
		t.Fatalf("bob is not configured, his token must stay: %+v", got)
	}
	if got, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(got, []string{"direct-0002"}) {
		t.Fatalf("unread of bob/desk = %v, want direct-0002", got)
	}

	// The next start with the same configuration hands nothing over.
	if again := mustSync(t, s, map[string]string{"alice": "hash-a", "carol": "hash-c", "dave": "hash-d"}); len(again) != 0 {
		t.Fatalf("second sync reported hand-overs: %+v", again)
	}
	if _, err := s.GetSession(SessionKey{"alice", "laptop"}); err != nil {
		t.Fatalf("session of the static holder after the second sync: %v", err)
	}
}

// TestSyncStaticTokensBackToGitHub walks one login through static, github
// and static again: no token of an earlier holder survives a change.
func TestSyncStaticTokensBackToGitHub(t *testing.T) {
	s, _ := openClocked(t)
	mustSync(t, s, map[string]string{"alice": "hash-a"})

	// The broker now runs the github provider; alice signs in there.
	if _, handover, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "1001", Via: "user"}); err != nil || handover == nil || handover.Tokens != 1 {
		t.Fatalf("UpsertIdentity = (_, %+v, %v), want a hand-over of one token", handover, err)
	}
	mustNoToken(t, s, "hash-a")
	mustToken(t, s, Token{Hash: "alice-device", Login: "alice", Label: "device"})

	// Back to the static provider with the same configuration.
	handovers := mustSync(t, s, map[string]string{"alice": "hash-a"})
	if len(handovers) != 1 || handovers[0].Previous.Provider != "github" || handovers[0].Tokens != 1 {
		t.Fatalf("hand-overs = %+v, want one from github with one token", handovers)
	}
	mustNoToken(t, s, "alice-device")
	if got := mustLookup(t, s, "hash-a"); got.Login != "alice" || got.Label != Static || got.Revoked() {
		t.Fatalf("alice's static token = %+v, want it live again", got)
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
