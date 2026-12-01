package store

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

func topicRef(name string) wire.LogRef { return wire.LogRef{Kind: wire.KindTopic, Name: name} }

func inboxRef(peer string) wire.LogRef { return wire.LogRef{Kind: wire.KindDirect, Name: peer} }

func mustSession(t *testing.T, s *Store, login, name string) Session {
	t.Helper()
	sess, _, err := s.EnsureSession(SessionKey{login, name}, false)
	if err != nil {
		t.Fatalf("EnsureSession(%s/%s): %v", login, name, err)
	}
	return sess
}

// mustAppend appends a message with the given id from sender to ref, creating
// a missing topic.
func mustAppend(t *testing.T, s *Store, id, sender string, ref wire.LogRef) AppendResult {
	t.Helper()
	res, err := s.Append(MessageRow{ID: id, Log: ref, Sender: sender, Payload: []byte(`{"id":"` + id + `"}`)}, true)
	if err != nil {
		t.Fatalf("Append(%q to %s %q): %v", id, ref.Kind, ref.Name, err)
	}
	return res
}

func mustSubscribe(t *testing.T, s *Store, login, session, topic string, from From) Subscription {
	t.Helper()
	sub, _, err := s.Subscribe(SessionKey{login, session}, topicRef(topic), from, true)
	if err != nil {
		t.Fatalf("Subscribe(%s/%s to %q): %v", login, session, topic, err)
	}
	return sub
}

func mustLog(t *testing.T, s *Store, ref wire.LogRef) Log {
	t.Helper()
	l, err := s.GetLog(ref)
	if err != nil {
		t.Fatalf("GetLog(%s %q): %v", ref.Kind, ref.Name, err)
	}
	return l
}

func mustSubscriptions(t *testing.T, s *Store, login, session string) []Subscription {
	t.Helper()
	subs, err := s.Subscriptions(SessionKey{login, session})
	if err != nil {
		t.Fatalf("Subscriptions(%s/%s): %v", login, session, err)
	}
	return subs
}

// subscriptionTo returns the subscription the session has to ref and whether
// it has one.
func subscriptionTo(t *testing.T, s *Store, login, session string, ref wire.LogRef) (Subscription, bool) {
	t.Helper()
	for _, sub := range mustSubscriptions(t, s, login, session) {
		if sub.Log == ref {
			return sub, true
		}
	}
	return Subscription{}, false
}

// mustCursor returns the cursor the session has for ref.
func mustCursor(t *testing.T, s *Store, login, session string, ref wire.LogRef) int64 {
	t.Helper()
	sub, ok := subscriptionTo(t, s, login, session, ref)
	if !ok {
		t.Fatalf("%s/%s has no subscription to %s %q", login, session, ref.Kind, ref.Name)
	}
	return sub.Cursor
}

// anyBytes is a byte budget for Unread that no page of a test reaches, for
// the tests that bound a page by its number of messages.
const anyBytes = 1 << 40

// mustUnread returns the ids of the unread messages of the session, in
// order, and the more flag. The page is bounded by limit only.
func mustUnread(t *testing.T, s *Store, login, session string, limit int, after map[int64]int64) ([]string, bool) {
	t.Helper()
	rows, more, err := s.Unread(SessionKey{login, session}, limit, anyBytes, after)
	if err != nil {
		t.Fatalf("Unread(%s/%s): %v", login, session, err)
	}
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids, more
}

func TestEnsureSession(t *testing.T) {
	s, clock := openClocked(t)

	first, created, err := s.EnsureSession(SessionKey{"alice", "laptop"}, false)
	if err != nil || !created {
		t.Fatalf("EnsureSession = (%+v, %v, %v), want a created session", first, created, err)
	}
	want := Session{Login: "alice", Name: "laptop", Created: testEpoch, LastSeen: testEpoch}
	if first != want {
		t.Fatalf("created session = %+v, want %+v", first, want)
	}
	if key := first.Key(); key != (SessionKey{Login: "alice", Name: "laptop"}) || key.Peer() != "alice/laptop" {
		t.Fatalf("Key = %+v with peer %q", key, key.Peer())
	}

	clock.Advance(time.Hour)
	second, created, err := s.EnsureSession(SessionKey{"alice", "laptop"}, false)
	if err != nil || created {
		t.Fatalf("second EnsureSession = (%+v, %v, %v), want the existing session", second, created, err)
	}
	want.LastSeen = testEpoch.Add(time.Hour)
	if second != want {
		t.Fatalf("ensured session = %+v, want %+v (touched, created kept)", second, want)
	}

	clock.Advance(time.Hour)
	if _, _, err := s.EnsureSession(SessionKey{"alice", "laptop"}, true); !errors.Is(err, ErrSessionExists) {
		t.Fatalf("create-only on an existing session: got %v, want ErrSessionExists", err)
	}
	got, err := s.GetSession(SessionKey{"alice", "laptop"})
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got != want {
		t.Fatalf("session after a refused create-only = %+v, want %+v (not touched)", got, want)
	}

	fresh, created, err := s.EnsureSession(SessionKey{"alice", "desk"}, true)
	if err != nil || !created {
		t.Fatalf("create-only on a new name = (%+v, %v, %v), want a created session", fresh, created, err)
	}
	// The same name under another login is another session.
	other, created, err := s.EnsureSession(SessionKey{"bob", "laptop"}, true)
	if err != nil || !created || other.Login != "bob" {
		t.Fatalf("EnsureSession(bob/laptop) = (%+v, %v, %v), want a created session", other, created, err)
	}
	// Ensuring again adds no second inbox and no second subscription.
	if subs := mustSubscriptions(t, s, "alice", "laptop"); len(subs) != 2 {
		t.Fatalf("subscriptions after three ensures = %+v, want the inbox and broadcast only", subs)
	}
}

func TestEnsureSessionRejects(t *testing.T) {
	s := openTemp(t)
	tests := []struct {
		name, login, session string
	}{
		{"empty login", "", "laptop"},
		{"empty name", "alice", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := s.EnsureSession(SessionKey{tc.login, tc.session}, false); err == nil {
				t.Fatal("EnsureSession: want an error, got nil")
			}
		})
	}
	if all, err := s.ListSessions(time.Time{}); err != nil || len(all) != 0 {
		t.Fatalf("ListSessions = (%v, %v), want nothing stored", all, err)
	}
}

// TestEnsureSessionBuiltinSubscriptions: a new session reads its inbox from
// the start and the broadcast log from the head at its creation, so it gets
// no backfill of earlier broadcasts.
func TestEnsureSessionBuiltinSubscriptions(t *testing.T) {
	s, clock := openClocked(t)

	if _, err := s.GetLog(broadcastRef); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("broadcast log before the first session: got %v, want ErrUnknownLog", err)
	}
	mustSession(t, s, "alice", "laptop")

	inbox := mustLog(t, s, inboxRef("alice/laptop"))
	wantInbox := Log{
		ID: inbox.ID, Kind: wire.KindDirect, Name: "alice/laptop",
		Created: testEpoch, CreatedBy: "alice/laptop", LastActivity: testEpoch,
	}
	if inbox != wantInbox {
		t.Fatalf("inbox log = %+v, want %+v", inbox, wantInbox)
	}
	broadcast := mustLog(t, s, broadcastRef)
	if broadcast.Kind != wire.KindBroadcast || broadcast.Name != wire.BroadcastTo || broadcast.Head != 0 || broadcast.CreatedBy != "" {
		t.Fatalf("broadcast log = %+v", broadcast)
	}
	want := []Subscription{
		{LogID: inbox.ID, Log: inboxRef("alice/laptop")},
		{LogID: broadcast.ID, Log: broadcastRef},
	}
	if got := mustSubscriptions(t, s, "alice", "laptop"); !slices.Equal(got, want) {
		t.Fatalf("subscriptions of a first session = %+v, want %+v", got, want)
	}

	mustAppend(t, s, "bcast-0001", "alice/laptop", broadcastRef)
	mustAppend(t, s, "bcast-0002", "alice/laptop", broadcastRef)

	clock.Advance(time.Minute)
	mustSession(t, s, "bob", "desk")
	bobInbox := mustLog(t, s, inboxRef("bob/desk"))
	want = []Subscription{
		{LogID: broadcast.ID, Log: broadcastRef, Cursor: 2, Head: 2},
		{LogID: bobInbox.ID, Log: inboxRef("bob/desk")},
	}
	if got := mustSubscriptions(t, s, "bob", "desk"); !slices.Equal(got, want) {
		t.Fatalf("subscriptions of a later session = %+v, want %+v (broadcast cursor at the head)", got, want)
	}
	if ids, more := mustUnread(t, s, "bob", "desk", 10, nil); len(ids) != 0 || more {
		t.Fatalf("unread of a new session = (%v, %v), want no backfill", ids, more)
	}
	// The broadcast log is shared: a second session did not create another.
	if again := mustLog(t, s, broadcastRef); again.ID != broadcast.ID || !again.Created.Equal(testEpoch) {
		t.Fatalf("broadcast log after a second session = %+v, want the one from %v", again, testEpoch)
	}

	mustAppend(t, s, "bcast-0003", "alice/laptop", broadcastRef)
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(ids, []string{"bcast-0003"}) {
		t.Fatalf("unread after a later broadcast = %v, want only bcast-0003", ids)
	}
}

func TestGetSession(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	tests := []struct {
		name, login, session string
		wantErr              error
	}{
		{"known", "alice", "laptop", nil},
		{"unknown name", "alice", "desk", ErrUnknownSession},
		{"the name under another login", "bob", "laptop", ErrUnknownSession},
		{"empty", "", "", ErrUnknownSession},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.GetSession(SessionKey{tc.login, tc.session})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("GetSession: got %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && (got.Login != tc.login || got.Name != tc.session) {
				t.Fatalf("GetSession = %+v", got)
			}
		})
	}
}

func TestTouchSession(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")

	clock.Advance(3 * time.Hour)
	if err := s.TouchSession(SessionKey{"alice", "laptop"}); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	got, err := s.GetSession(SessionKey{"alice", "laptop"})
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	want := Session{Login: "alice", Name: "laptop", Created: testEpoch, LastSeen: testEpoch.Add(3 * time.Hour)}
	if got != want {
		t.Fatalf("touched session = %+v, want %+v", got, want)
	}
	if err := s.TouchSession(SessionKey{"alice", "desk"}); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("TouchSession of an unknown session: got %v, want ErrUnknownSession", err)
	}
	if err := s.TouchSession(SessionKey{"bob", "laptop"}); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("TouchSession under another login: got %v, want ErrUnknownSession", err)
	}
}

func TestListSessions(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")
	clock.Advance(time.Hour)
	mustSession(t, s, "alice", "laptop")
	clock.Advance(time.Hour)
	mustSession(t, s, "alice", "desk")

	tests := []struct {
		name        string
		activeSince time.Time
		want        []string
	}{
		{"the zero time lists everything, by login then name", time.Time{}, []string{"alice/desk", "alice/laptop", "bob/desk"}},
		{"before all of them", testEpoch.Add(-time.Hour), []string{"alice/desk", "alice/laptop", "bob/desk"}},
		{"the cut-off is inclusive", testEpoch.Add(time.Hour), []string{"alice/desk", "alice/laptop"}},
		{"just after one of them", testEpoch.Add(time.Hour + time.Nanosecond), []string{"alice/desk"}},
		{"after all of them", testEpoch.Add(3 * time.Hour), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sessions, err := s.ListSessions(tc.activeSince)
			if err != nil {
				t.Fatalf("ListSessions: %v", err)
			}
			var got []string
			for _, sess := range sessions {
				got = append(got, sess.Key().Peer())
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("ListSessions = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDeleteSession: a deleted session takes its cursors, its inbox and the
// messages in that inbox with it, and nothing else.
func TestDeleteSession(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "bob", "desk", "notes", From{})
	notes := mustLog(t, s, topicRef("notes"))

	mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "direct-0002", "bob/desk", inboxRef("alice/desk"))
	mustAppend(t, s, "topic-0001", "alice/laptop", topicRef("notes"))

	if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}

	if _, err := s.GetSession(SessionKey{"alice", "laptop"}); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("GetSession after delete: got %v, want ErrUnknownSession", err)
	}
	if _, err := s.GetLog(inboxRef("alice/laptop")); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("inbox after delete: got %v, want ErrUnknownLog", err)
	}
	if _, err := s.GetMessage("direct-0001"); !errors.Is(err, ErrUnknownMessage) {
		t.Fatalf("inbox message after delete: got %v, want ErrUnknownMessage", err)
	}
	if subs := mustSubscriptions(t, s, "alice", "laptop"); len(subs) != 0 {
		t.Fatalf("subscriptions after delete = %+v, want none", subs)
	}
	subscribers, err := s.Subscribers(notes.ID)
	if err != nil {
		t.Fatalf("Subscribers: %v", err)
	}
	if want := []SessionKey{{Login: "bob", Name: "desk"}}; !slices.Equal(subscribers, want) {
		t.Fatalf("topic subscribers after delete = %v, want %v", subscribers, want)
	}

	// What the session posted to a topic stays, and so do the other sessions.
	if _, err := s.GetMessage("topic-0001"); err != nil {
		t.Fatalf("topic message of the deleted session: %v", err)
	}
	if _, err := s.GetMessage("direct-0002"); err != nil {
		t.Fatalf("inbox message of the sibling session: %v", err)
	}
	if subs := mustSubscriptions(t, s, "alice", "desk"); len(subs) != 2 {
		t.Fatalf("subscriptions of the sibling session = %+v, want its inbox and broadcast", subs)
	}
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(ids, []string{"topic-0001"}) {
		t.Fatalf("unread of the other login = %v, want topic-0001", ids)
	}

	if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("second DeleteSession: got %v, want ErrUnknownSession", err)
	}
	if _, err := s.Append(MessageRow{
		ID: "direct-0003", Log: inboxRef("alice/laptop"), Sender: "bob/desk", Payload: []byte(`{}`),
	}, true); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("append to the inbox of a deleted session: got %v, want ErrUnknownLog", err)
	}

	// The name can be taken again. The session starts with nothing to read;
	// its inbox goes on numbering where the deleted one stopped: see
	// TestRecreatedLogContinuesItsNumbering.
	if _, created, err := s.EnsureSession(SessionKey{"alice", "laptop"}, true); err != nil || !created {
		t.Fatalf("EnsureSession after delete = (%v, %v), want a created session", created, err)
	}
	if ids, more := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 0 || more {
		t.Fatalf("unread of the re-created session = (%v, %v), want nothing", ids, more)
	}
	if _, ok := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); ok {
		t.Fatal("the re-created session inherited the topic subscription")
	}
}

// deleteSessionsOfLogin runs deleteSessionsOf in a transaction of its own,
// the way a hand-over runs it inside its transaction.
func deleteSessionsOfLogin(t *testing.T, s *Store, login string) []DeletedSession {
	t.Helper()
	var deleted []DeletedSession
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		deleted, err = deleteSessionsOf(tx, login)
		return err
	})
	if err != nil {
		t.Fatalf("deleteSessionsOf(%q): %v", login, err)
	}
	return deleted
}

// TestDeleteSessionsOf: what a hand-over does to the sessions of a login.
func TestDeleteSessionsOf(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "desk", "notes", From{})
	mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "direct-0002", "alice/desk", inboxRef("bob/desk"))

	deleted := deleteSessionsOfLogin(t, s, "alice")
	want := []DeletedSession{{SessionKey: SessionKey{Login: "alice", Name: "desk"}}, {SessionKey: SessionKey{Login: "alice", Name: "laptop"}}}
	if !slices.Equal(deleted, want) {
		t.Fatalf("deleteSessionsOf = %v, want %v", deleted, want)
	}

	left, err := s.ListSessions(time.Time{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(left) != 1 || left[0].Key() != (SessionKey{Login: "bob", Name: "desk"}) {
		t.Fatalf("sessions left = %+v, want bob/desk only", left)
	}
	for _, peer := range []string{"alice/laptop", "alice/desk"} {
		if _, err := s.GetLog(inboxRef(peer)); !errors.Is(err, ErrUnknownLog) {
			t.Fatalf("inbox of %s: got %v, want ErrUnknownLog", peer, err)
		}
	}
	if _, err := s.GetMessage("direct-0001"); !errors.Is(err, ErrUnknownMessage) {
		t.Fatalf("inbox message of a deleted session: got %v, want ErrUnknownMessage", err)
	}
	if _, err := s.GetMessage("direct-0002"); err != nil {
		t.Fatalf("message in the inbox of the other login: %v", err)
	}
	notes := mustLog(t, s, topicRef("notes"))
	if subscribers, err := s.Subscribers(notes.ID); err != nil || len(subscribers) != 0 {
		t.Fatalf("topic subscribers = (%v, %v), want none", subscribers, err)
	}

	if deleted := deleteSessionsOfLogin(t, s, "alice"); len(deleted) != 0 {
		t.Fatalf("deleteSessionsOf a login without sessions = %v, want nothing", deleted)
	}
}
