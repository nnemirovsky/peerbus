package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// testEpoch is where every fake clock starts.
var testEpoch = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

// fakeClock is a settable clock for WithClock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: testEpoch} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// openTemp opens a fresh temp-file store for a test and registers it for
// cleanup. A temp file (not :memory:) is used so WAL behaviour is exercised.
func openTemp(t *testing.T, opts ...Option) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "peerbus-test.db")
	s, err := Open(path, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// openClocked opens a temp-file store on a fake clock.
func openClocked(t *testing.T) (*Store, *fakeClock) {
	t.Helper()
	clock := newFakeClock()
	return openTemp(t, WithClock(clock.Now)), clock
}

// nonAuditCalls lists one call of every method outside the audit log, for
// the tests that expect all of them to be refused the same way.
func nonAuditCalls(s *Store) map[string]func() error {
	return map[string]func() error{
		"UpsertIdentity": func() error {
			_, _, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github"})
			return err
		},
		"PutWebhook": func() error {
			_, err := s.PutWebhook(Webhook{Login: "alice", Session: "laptop", ID: "w1"})
			return err
		},
		"GetWebhook": func() error {
			_, err := s.GetWebhook(SessionKey{"alice", "laptop"})
			return err
		},
		"GetWebhookByID": func() error {
			_, err := s.GetWebhookByID("w1")
			return err
		},
		"DeleteWebhook": func() error {
			_, err := s.DeleteWebhook(SessionKey{"alice", "laptop"})
			return err
		},
		"ListWebhooks": func() error {
			_, err := s.ListWebhooks()
			return err
		},
		"RecordWebhookSuccess": func() error { return s.RecordWebhookSuccess("w1") },
		"RecordWebhookFailure": func() error {
			_, _, err := s.RecordWebhookFailure("w1", "timeout")
			return err
		},
		"DisableWebhook": func() error {
			_, err := s.DisableWebhook("w1", "timeout")
			return err
		},
		"Rewinds": func() error {
			_, err := s.Rewinds(SessionKey{"alice", "laptop"})
			return err
		},
		"GetIdentity": func() error {
			_, err := s.GetIdentity("alice")
			return err
		},
		"ListIdentities": func() error {
			_, err := s.ListIdentities("github")
			return err
		},
		"SetIdentityChecked": func() error {
			return s.SetIdentityChecked(Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}, testEpoch)
		},
		"CreateToken": func() error {
			_, err := s.CreateToken(Token{Hash: "h1", Login: "alice"})
			return err
		},
		"Login": func() error {
			_, _, _, err := s.Login(Identity{Login: "alice", Provider: "github"}, Token{Hash: "h1"}, nil, NameRule{})
			return err
		},
		"LookupToken": func() error {
			_, err := s.LookupToken("h1")
			return err
		},
		"RevokeToken": func() error {
			_, err := s.RevokeToken("h1")
			return err
		},
		"RevokeTokensFor": func() error {
			_, err := s.RevokeTokensFor("alice")
			return err
		},
		"RevokeTokensOf": func() error {
			_, err := s.RevokeTokensOf(Identity{Login: "alice", Provider: "github", Subject: "1"}, RevokedLeftOrg, "")
			return err
		},
		"ListTokens": func() error {
			_, err := s.ListTokens("alice")
			return err
		},
		"PruneTokens": func() error {
			_, err := s.PruneTokens(testEpoch)
			return err
		},
		"SyncStaticTokens": func() error {
			_, err := s.SyncStaticTokens(map[string]string{"alice": "h1"})
			return err
		},
		"EnsureSession": func() error {
			_, _, err := s.EnsureSession(SessionKey{"alice", "laptop"}, false)
			return err
		},
		"GetSession": func() error {
			_, err := s.GetSession(SessionKey{"alice", "laptop"})
			return err
		},
		"ListSessions": func() error {
			_, err := s.ListSessions(time.Time{})
			return err
		},
		"TouchSession": func() error {
			return s.TouchSession(SessionKey{"alice", "laptop"})
		},
		"DeleteSession": func() error {
			_, err := s.DeleteSession(SessionKey{"alice", "laptop"})
			return err
		},
		"EnsureTopic": func() error {
			_, _, err := s.EnsureTopic("notes", "alice/laptop")
			return err
		},
		"GetLog": func() error {
			_, err := s.GetLog(topicRef("notes"))
			return err
		},
		"ListTopics": func() error {
			_, err := s.ListTopics("")
			return err
		},
		"Append": func() error {
			_, err := s.Append(MessageRow{
				ID: "msg-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{}`),
			}, true)
			return err
		},
		"GetMessage": func() error {
			_, err := s.GetMessage("msg-0001")
			return err
		},
		"Subscribe": func() error {
			_, _, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), From{}, true)
			return err
		},
		"Unsubscribe": func() error {
			return s.Unsubscribe(SessionKey{"alice", "laptop"}, topicRef("notes"))
		},
		"Subscriptions": func() error {
			_, err := s.Subscriptions(SessionKey{"alice", "laptop"})
			return err
		},
		"Subscribers": func() error {
			_, err := s.Subscribers(1)
			return err
		},
		"Unread": func() error {
			_, _, err := s.Unread(SessionKey{"alice", "laptop"}, 10, anyBytes, nil)
			return err
		},
		"Ack": func() error {
			_, err := s.Ack(SessionKey{"alice", "laptop"}, topicRef("notes"), 1)
			return err
		},
		"Replays": func() error {
			_, err := s.Replays(SessionKey{"alice", "laptop"})
			return err
		},
		"Handed": func() error {
			return s.Handed(SessionKey{"alice", "laptop"}, 1, 1, 1)
		},
		"PruneMessages": func() error {
			_, err := s.PruneMessages(testEpoch)
			return err
		},
		"PruneTopics": func() error {
			_, err := s.PruneTopics(testEpoch)
			return err
		},
		"PruneSessions": func() error {
			_, err := s.PruneSessions(testEpoch)
			return err
		},
		"RegisterClient": func() error {
			_, err := s.RegisterClient(Client{ID: "c1", RedirectURIs: []string{"https://client.example/cb"}}, 10)
			return err
		},
		"GetClient": func() error {
			_, err := s.GetClient("c1")
			return err
		},
		"TouchClient": func() error {
			return s.TouchClient("c1", true)
		},
		"LoginWithCode": func() error {
			_, _, _, err := s.LoginWithCode(Identity{Login: "alice", Provider: "github"}, testCode("k1"), nil, NameRule{})
			return err
		},
		"IssueCode": func() error {
			_, err := s.IssueCode("alice", testCode("k1"))
			return err
		},
		"GetCode": func() error {
			_, err := s.GetCode("k1")
			return err
		},
		"ExchangeCode": func() error {
			_, _, err := s.ExchangeCode(testExchange("k1", "g1"), nil)
			return err
		},
		"Refresh": func() error {
			_, err := s.Refresh(testRefresh("r1", "a2", "r2"), nil)
			return err
		},
		"LookupFacadeToken": func() error {
			_, _, err := s.LookupFacadeToken("a1")
			return err
		},
		"GetGrant": func() error {
			_, err := s.GetGrant("g1")
			return err
		},
		"GrantAccount": func() error {
			_, err := s.GrantAccount(Grant{Login: "alice", Provider: "github", Subject: "1"})
			return err
		},
		"RevokeGrant": func() error {
			_, err := s.RevokeGrant("g1", RevokedClient)
			return err
		},
		"ListGrants": func() error {
			_, err := s.ListGrants("alice")
			return err
		},
		"ListRefresh": func() error {
			_, err := s.ListRefresh(ProviderOIDC)
			return err
		},
		"RotateRefresh": func() error {
			return s.RotateRefresh(RefreshRow{Login: "alice", Provider: ProviderOIDC, Subject: "s", ID: "g1"},
				RefreshUpdate{}, testEpoch)
		},
		"PruneRefresh": func() error {
			_, err := s.PruneRefresh(testEpoch)
			return err
		},
		"PruneOAuth": func() error {
			_, err := s.PruneOAuth(testEpoch)
			return err
		},
	}
}

// auditCalls lists one call of every audit method.
func auditCalls(s *Store) map[string]func() error {
	return map[string]func() error{
		"AuditAppend": func() error { return s.AuditAppend(AuditRow{Seq: 0, PrevHash: "g", Hash: "h"}) },
		"AuditRows": func() error {
			_, err := s.AuditRows()
			return err
		},
		"AuditCount": func() error {
			_, err := s.AuditCount()
			return err
		},
		"AuditLast": func() error {
			_, _, err := s.AuditLast()
			return err
		},
		"AuditTamper": func() error { return s.AuditTamper(0, []byte("x"), "h") },
	}
}

func TestOpenMemory(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer func() { _ = s.Close() }()

	if _, _, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	got, err := s.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	if got.Subject != "1" {
		t.Fatalf("identity = %+v, want subject 1", got)
	}
}

// TestWithClock: the store stamps its rows with the injected clock, and
// without one it uses the wall clock.
func TestWithClock(t *testing.T) {
	s, clock := openClocked(t)
	clock.Advance(90 * time.Minute)
	id, _, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github"})
	if err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if want := testEpoch.Add(90 * time.Minute); !id.FirstSeen.Equal(want) {
		t.Fatalf("FirstSeen = %v, want %v", id.FirstSeen, want)
	}

	wall := openTemp(t)
	before := time.Now()
	id, _, err = wall.UpsertIdentity(Identity{Login: "alice", Provider: "github"})
	if err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if id.FirstSeen.Before(before.Add(-time.Second)) || id.FirstSeen.After(time.Now().Add(time.Second)) {
		t.Fatalf("FirstSeen = %v, want the wall clock around %v", id.FirstSeen, before)
	}
}

func TestNanosRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   time.Time
		want int64
	}{
		{"zero time is stored as 0", time.Time{}, 0},
		{"a set time", testEpoch, testEpoch.UnixNano()},
		{"another zone is the same instant", testEpoch.In(time.FixedZone("x", 3600)), testEpoch.UnixNano()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := toNanos(tc.in)
			if n != tc.want {
				t.Fatalf("toNanos = %d, want %d", n, tc.want)
			}
			back := fromNanos(n)
			if !back.Equal(tc.in) || back.IsZero() != tc.in.IsZero() {
				t.Fatalf("fromNanos(%d) = %v, want %v", n, back, tc.in)
			}
			if !back.IsZero() && back.Location() != time.UTC {
				t.Fatalf("fromNanos location = %v, want UTC", back.Location())
			}
		})
	}
}

// TestClosedStore: Close is idempotent and every method fails with ErrClosed
// afterwards.
func TestClosedStore(t *testing.T) {
	s := openTemp(t)
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	for name, call := range nonAuditCalls(s) {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrClosed) {
				t.Fatalf("%s after Close: got %v, want ErrClosed", name, err)
			}
		})
	}
}

// TestDatabaseErrors: a failure of the database itself comes back as an
// error from every method, and never as one of the sentinels.
func TestDatabaseErrors(t *testing.T) {
	s := openTemp(t)
	for _, table := range []string{
		"identities", "tokens", "sessions", "logs", "messages", "subscriptions", "audit", "replays", "retired_logs",
		"webhooks", "placements", "oauth_clients", "oauth_codes", "oauth_grants", "oauth_tokens",
		"oidc_groups_seen", "oidc_refresh", "oidc_released",
	} {
		if _, err := s.db.Exec(`DROP TABLE ` + table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	calls := nonAuditCalls(s)
	for name, call := range auditCalls(s) {
		calls[name] = call
	}
	sentinels := []error{
		ErrClosed, ErrAuditOnly, ErrUnknownIdentity, ErrUnknownToken,
		ErrUnknownSession, ErrSessionExists, ErrUnknownLog, ErrIDConflict, ErrUnknownMessage,
		ErrBuiltinSubscription, ErrForeignInbox, ErrBadSeq, ErrUnknownWebhook,
		ErrUnknownClient, ErrUnknownGrant, ErrClientLimit, ErrGrantInvalid, ErrGrantRefused, ErrStale, ErrNameHeld,
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			if err == nil {
				t.Fatalf("%s on a broken database: want an error, got nil", name)
			}
			for _, sentinel := range sentinels {
				if errors.Is(err, sentinel) {
					t.Fatalf("%s on a broken database: got the sentinel %v", name, err)
				}
			}
		})
	}
}

func TestAuditAppendAndRead(t *testing.T) {
	s := openTemp(t)

	// Empty log: no rows, count 0, no last.
	rows, err := s.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows empty: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("want 0 audit rows, got %d", len(rows))
	}
	if n, err := s.AuditCount(); err != nil || n != 0 {
		t.Fatalf("AuditCount empty = (%d, %v), want (0, nil)", n, err)
	}
	if _, ok, err := s.AuditLast(); err != nil || ok {
		t.Fatalf("AuditLast empty = (ok=%v, %v), want (false, nil)", ok, err)
	}

	// Append two rows.
	for i, r := range []AuditRow{
		{Seq: 0, PrevHash: "g", Hash: "h0", Event: []byte("e0")},
		{Seq: 1, PrevHash: "h0", Hash: "h1", Event: []byte("e1")},
	} {
		if err := s.AuditAppend(r); err != nil {
			t.Fatalf("AuditAppend #%d: %v", i, err)
		}
	}

	rows, err = s.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	if len(rows) != 2 || rows[0].Seq != 0 || rows[1].Seq != 1 {
		t.Fatalf("AuditRows ordering wrong: %+v", rows)
	}
	if string(rows[1].Event) != "e1" || rows[1].Hash != "h1" {
		t.Fatalf("AuditRows content wrong: %+v", rows[1])
	}

	last, ok, err := s.AuditLast()
	if err != nil || !ok {
		t.Fatalf("AuditLast = (ok=%v, %v)", ok, err)
	}
	if last.Seq != 1 || last.Hash != "h1" {
		t.Fatalf("AuditLast wrong row: %+v", last)
	}
	if n, err := s.AuditCount(); err != nil || n != 2 {
		t.Fatalf("AuditCount = (%d, %v), want (2, nil)", n, err)
	}
}

// TestAuditAppendStampsTheStoreClock: the time of an audit row comes from the
// clock the store was opened with, like every other time the store writes.
func TestAuditAppendStampsTheStoreClock(t *testing.T) {
	s, clock := openClocked(t)
	stamps := []time.Time{testEpoch, testEpoch.Add(90 * time.Minute)}
	for i, at := range stamps {
		clock.Set(at)
		row := AuditRow{Seq: int64(i), PrevHash: fmt.Sprintf("p%d", i), Hash: fmt.Sprintf("h%d", i), Event: []byte("e")}
		if err := s.AuditAppend(row); err != nil {
			t.Fatalf("AuditAppend #%d: %v", i, err)
		}
	}
	rows, err := s.AuditRows()
	if err != nil || len(rows) != len(stamps) {
		t.Fatalf("AuditRows = (%d rows, %v), want %d", len(rows), err, len(stamps))
	}
	for i, at := range stamps {
		if rows[i].TS != at.UnixNano() {
			t.Errorf("row %d: ts = %d, want %d (the clock of the store)", i, rows[i].TS, at.UnixNano())
		}
	}
}

func TestAuditAppendRejects(t *testing.T) {
	s := openTemp(t)
	if err := s.AuditAppend(AuditRow{Seq: 0, PrevHash: "g", Hash: "h0", Event: []byte("e")}); err != nil {
		t.Fatalf("AuditAppend: %v", err)
	}
	tests := []struct {
		name string
		row  AuditRow
	}{
		{"duplicate seq", AuditRow{Seq: 0, PrevHash: "g", Hash: "h0b", Event: []byte("e")}},
		{"missing hash", AuditRow{Seq: 1, PrevHash: "h0", Event: []byte("e")}},
		{"missing prev hash", AuditRow{Seq: 1, Hash: "h1", Event: []byte("e")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.AuditAppend(tc.row); err == nil {
				t.Fatal("AuditAppend: want an error, got nil")
			}
		})
	}
	if n, err := s.AuditCount(); err != nil || n != 1 {
		t.Fatalf("AuditCount = (%d, %v), want (1, nil)", n, err)
	}
}

func TestAuditTamper(t *testing.T) {
	s := openTemp(t)
	if err := s.AuditAppend(AuditRow{Seq: 0, PrevHash: "g", Hash: "h0", Event: []byte("orig")}); err != nil {
		t.Fatalf("AuditAppend: %v", err)
	}
	if err := s.AuditTamper(0, []byte("EVIL"), "badhash"); err != nil {
		t.Fatalf("AuditTamper: %v", err)
	}
	rows, err := s.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	if string(rows[0].Event) != "EVIL" || rows[0].Hash != "badhash" {
		t.Fatalf("AuditTamper did not mutate row: %+v", rows[0])
	}
}

func TestAuditClosedStore(t *testing.T) {
	s := openTemp(t)
	_ = s.Close()
	for name, call := range auditCalls(s) {
		t.Run(name, func(t *testing.T) {
			if err := call(); !errors.Is(err, ErrClosed) {
				t.Fatalf("%s after Close: got %v, want ErrClosed", name, err)
			}
		})
	}
}
