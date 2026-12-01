package store

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// postN appends n messages from sender to the topic, with the ids
// "<topic>-1" … "<topic>-n" continuing after the current head.
func postN(t *testing.T, s *Store, sender, topic string, n int) {
	t.Helper()
	head := int64(0)
	if l, err := s.GetLog(topicRef(topic)); err == nil {
		head = l.Head
	}
	for i := range n {
		mustAppend(t, s, fmt.Sprintf("%s-%d", topic, head+int64(i)+1), sender, topicRef(topic))
	}
}

// mustHand hands the session everything it has unread, the way a pull or a
// stream does before the session can ack any of it: for a log that is being
// replayed to the session, an ack counts only up to what was handed.
func mustHand(t *testing.T, s *Store, login, session string) {
	t.Helper()
	key := SessionKey{login, session}
	replaying, err := s.Replays(key)
	if err != nil {
		t.Fatalf("Replays(%s/%s): %v", login, session, err)
	}
	if len(replaying) == 0 {
		return
	}
	floors := make(map[int64]int64)
	for {
		rows, more, err := s.Unread(key, 500, 1<<20, floors)
		if err != nil {
			t.Fatalf("Unread(%s/%s): %v", login, session, err)
		}
		for _, row := range rows {
			floors[row.LogID] = row.Seq
			if !replaying[row.LogID] {
				continue
			}
			if err := s.Handed(key, row.LogID, row.Seq, row.Seq); err != nil {
				t.Fatalf("Handed(%s/%s, %s %q, %d): %v", login, session, row.Log.Kind, row.Log.Name, row.Seq, err)
			}
		}
		if !more {
			return
		}
	}
}

// mustAck acks as a consumer that was handed everything unread (mustHand).
func mustAck(t *testing.T, s *Store, login, session string, ref wire.LogRef, seq int64) {
	t.Helper()
	mustHand(t, s, login, session)
	applied, err := s.Ack(SessionKey{login, session}, ref, seq)
	if err != nil {
		t.Fatalf("Ack(%s/%s, %s %q, %d): %v", login, session, ref.Kind, ref.Name, seq, err)
	}
	if !applied {
		t.Fatalf("Ack(%s/%s, %s %q, %d) was not applied: the session does not read the log, or the ack is stale",
			login, session, ref.Kind, ref.Name, seq)
	}
}

// TestSubscribeFrom: where a new subscription starts, for every position.
func TestSubscribeFrom(t *testing.T) {
	tests := []struct {
		name       string
		from       From
		wantCursor int64
		wantErr    error
	}{
		{"no position starts a new subscription at the beginning", From{}, 0, nil},
		{"start", From{Mode: FromStart}, 0, nil},
		{"end", From{Mode: FromEnd}, 5, nil},
		{"seq", From{Mode: FromSeq, Seq: 3}, 3, nil},
		{"seq 0", From{Mode: FromSeq}, 0, nil},
		{"seq at the head", From{Mode: FromSeq, Seq: 5}, 5, nil},
		{"seq beyond the head is clamped", From{Mode: FromSeq, Seq: 99}, 5, nil},
		{"negative seq is clamped", From{Mode: FromSeq, Seq: -4}, 0, nil},
		{"session with a subscription copies its cursor", From{Mode: FromSession, Session: "old"}, 2, nil},
		{"session without a subscription starts at the beginning", From{Mode: FromSession, Session: "idle"}, 0, nil},
		{"session that does not exist", From{Mode: FromSession, Session: "gone"}, 0, ErrUnknownSession},
		{"session without a name", From{Mode: FromSession}, 0, ErrUnknownSession},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := openTemp(t)
			for _, name := range []string{"laptop", "old", "idle"} {
				mustSession(t, s, "alice", name)
			}
			postN(t, s, "bob/desk", "notes", 5)
			mustSubscribe(t, s, "alice", "old", "notes", From{})
			mustAck(t, s, "alice", "old", topicRef("notes"), 2)
			notes := mustLog(t, s, topicRef("notes"))

			sub, created, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), tc.from, true)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Subscribe: got %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if _, ok := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); ok {
					t.Fatal("a refused subscribe left a subscription behind")
				}
				return
			}
			want := Subscription{
				LogID: notes.ID, Log: topicRef("notes"),
				Cursor: tc.wantCursor, Head: 5, Unread: 5 - tc.wantCursor,
			}
			if sub != want || created {
				t.Fatalf("Subscribe = (%+v, %v), want (%+v, false)", sub, created, want)
			}
			if got, _ := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); got != want {
				t.Fatalf("stored subscription = %+v, want %+v", got, want)
			}
			// The session it copied from keeps its own cursor.
			if got := mustCursor(t, s, "alice", "old", topicRef("notes")); got != 2 {
				t.Fatalf("cursor of the other session = %d, want 2", got)
			}
		})
	}
}

// TestSubscribeFromSessionAcrossOwners: a session name is looked up under the
// caller's own login only, so another owner's cursor cannot be copied.
func TestSubscribeFromSessionAcrossOwners(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	postN(t, s, "carol/phone", "notes", 5)
	mustSubscribe(t, s, "bob", "desk", "notes", From{})
	mustAck(t, s, "bob", "desk", topicRef("notes"), 4)

	from := From{Mode: FromSession, Session: "desk"}
	if _, _, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), from, true); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("subscribe from another owner's session: got %v, want ErrUnknownSession", err)
	}
	if _, ok := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); ok {
		t.Fatal("a refused subscribe left a subscription behind")
	}

	// With a session of that name of her own, alice gets her own (absent)
	// cursor, not bob's.
	mustSession(t, s, "alice", "desk")
	sub := mustSubscribe(t, s, "alice", "laptop", "notes", from)
	if sub.Cursor != 0 || sub.Unread != 5 {
		t.Fatalf("subscribe from the own session of the same name = %+v, want cursor 0", sub)
	}
}

// TestResubscribe: subscribing again without a position leaves the cursor
// alone; with one it moves the cursor, backwards included.
func TestResubscribe(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	postN(t, s, "bob/desk", "notes", 5)
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustAck(t, s, "alice", "laptop", topicRef("notes"), 4)

	steps := []struct {
		name       string
		from       From
		wantCursor int64
	}{
		{"no position keeps the cursor", From{}, 4},
		{"seq moves it back", From{Mode: FromSeq, Seq: 2}, 2},
		{"no position keeps the moved cursor", From{}, 2},
		{"end moves it forward", From{Mode: FromEnd}, 5},
		{"start rewinds it", From{Mode: FromStart}, 0},
		{"seq beyond the head is clamped", From{Mode: FromSeq, Seq: 6}, 5},
	}
	for _, step := range steps {
		sub := mustSubscribe(t, s, "alice", "laptop", "notes", step.from)
		if sub.Cursor != step.wantCursor || sub.Head != 5 || sub.Unread != 5-step.wantCursor {
			t.Fatalf("%s: Subscribe = %+v, want cursor %d", step.name, sub, step.wantCursor)
		}
		if got := mustCursor(t, s, "alice", "laptop", topicRef("notes")); got != step.wantCursor {
			t.Fatalf("%s: stored cursor = %d, want %d", step.name, got, step.wantCursor)
		}
	}
	if subs := mustSubscriptions(t, s, "alice", "laptop"); len(subs) != 3 {
		t.Fatalf("subscriptions after re-subscribing = %+v, want one per log", subs)
	}

	// A rewound cursor makes the history unread again.
	ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil)
	if len(ids) != 0 {
		t.Fatalf("unread at the head = %v, want nothing", ids)
	}
	mustSubscribe(t, s, "alice", "laptop", "notes", From{Mode: FromStart})
	ids, _ = mustUnread(t, s, "alice", "laptop", 10, nil)
	if want := []string{"notes-1", "notes-2", "notes-3", "notes-4", "notes-5"}; !slices.Equal(ids, want) {
		t.Fatalf("unread after a rewind = %v, want %v", ids, want)
	}
}

func TestSubscribeCreatesTopic(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")

	if _, _, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), From{}, false); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("subscribe to a missing topic without create: got %v, want ErrUnknownLog", err)
	}
	if _, err := s.GetLog(topicRef("notes")); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("topic after a refused subscribe: got %v, want ErrUnknownLog", err)
	}

	sub, created, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), From{Mode: FromEnd}, true)
	if err != nil || !created {
		t.Fatalf("Subscribe = (%+v, %v, %v), want a created topic", sub, created, err)
	}
	notes := mustLog(t, s, topicRef("notes"))
	if notes.CreatedBy != "alice/laptop" || notes.Head != 0 {
		t.Fatalf("topic created by a subscribe = %+v, want the subscriber as its creator", notes)
	}
	if want := (Subscription{LogID: notes.ID, Log: topicRef("notes")}); sub != want {
		t.Fatalf("subscription to a new topic = %+v, want %+v", sub, want)
	}

	if _, created, err := s.Subscribe(SessionKey{"alice", "laptop"}, topicRef("notes"), From{}, false); err != nil || created {
		t.Fatalf("subscribe to the existing topic = (%v, %v), want no creation", created, err)
	}
}

func TestSubscribeRejects(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")

	tests := []struct {
		name    string
		login   string
		session string
		ref     wire.LogRef
		from    From
		wantErr error
	}{
		{"a session that does not exist", "alice", "desk", topicRef("notes"), From{}, ErrUnknownSession},
		{"the session name under another login", "carol", "laptop", topicRef("notes"), From{}, ErrUnknownSession},
		{"the inbox of another login", "alice", "laptop", inboxRef("bob/desk"), From{}, ErrForeignInbox},
		{"the inbox of a session that does not exist", "alice", "laptop", inboxRef("alice/desk"), From{}, ErrForeignInbox},
		{"an unknown position", "alice", "laptop", topicRef("notes"), From{Mode: FromMode(42)}, nil},
		{"an unknown log kind", "alice", "laptop", wire.LogRef{Kind: "queue", Name: "notes"}, From{}, nil},
		{"a topic without a name", "alice", "laptop", topicRef(""), From{}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := s.Subscribe(SessionKey{tc.login, tc.session}, tc.ref, tc.from, true)
			if err == nil {
				t.Fatal("Subscribe: want an error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Subscribe: got %v, want %v", err, tc.wantErr)
			}
		})
	}
	// Nothing came into being: no topic, and no reader of bob's inbox but bob.
	if topics, err := s.ListTopics(""); err != nil || len(topics) != 0 {
		t.Fatalf("ListTopics = (%v, %v), want no topic created by a refused subscribe", topics, err)
	}
	inbox := mustLog(t, s, inboxRef("bob/desk"))
	subscribers, err := s.Subscribers(inbox.ID)
	if err != nil {
		t.Fatalf("Subscribers: %v", err)
	}
	if want := []SessionKey{{Login: "bob", Name: "desk"}}; !slices.Equal(subscribers, want) {
		t.Fatalf("readers of bob's inbox = %v, want %v", subscribers, want)
	}
}

// TestSubscribeBuiltin: the inbox and the broadcast log are subscribed from
// the start, so a subscribe only moves their cursor.
func TestSubscribeBuiltin(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "bob", "desk")
	mustAppend(t, s, "bcast-0001", "alice/laptop", broadcastRef)
	mustAppend(t, s, "bcast-0002", "alice/laptop", broadcastRef)
	mustAppend(t, s, "direct-0001", "alice/laptop", inboxRef("bob/desk"))

	sub, created, err := s.Subscribe(SessionKey{"bob", "desk"}, inboxRef("bob/desk"), From{Mode: FromEnd}, false)
	if err != nil || created || sub.Cursor != 1 || sub.Unread != 0 {
		t.Fatalf("subscribe to the own inbox = (%+v, %v, %v), want the cursor at the head", sub, created, err)
	}
	sub, created, err = s.Subscribe(SessionKey{"bob", "desk"}, broadcastRef, From{Mode: FromSeq, Seq: 1}, false)
	if err != nil || created || sub.Cursor != 1 || sub.Unread != 1 {
		t.Fatalf("subscribe to the broadcast log = (%+v, %v, %v), want cursor 1", sub, created, err)
	}
	if subs := mustSubscriptions(t, s, "bob", "desk"); len(subs) != 2 {
		t.Fatalf("subscriptions = %+v, want still the two built-in ones", subs)
	}
}

// TestSubscribeBumpsLastActivity: every subscribe counts as activity on the
// log, a repeated one included.
func TestSubscribeBumpsLastActivity(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")
	postN(t, s, "bob/desk", "notes", 1)

	clock.Advance(time.Hour)
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	notes := mustLog(t, s, topicRef("notes"))
	if !notes.LastActivity.Equal(testEpoch.Add(time.Hour)) || !notes.Created.Equal(testEpoch) {
		t.Fatalf("topic after a subscribe = %+v, want last activity at the subscribe", notes)
	}

	clock.Advance(time.Hour)
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	if notes = mustLog(t, s, topicRef("notes")); !notes.LastActivity.Equal(testEpoch.Add(2 * time.Hour)) {
		t.Fatalf("topic after a repeated subscribe = %+v, want last activity moved again", notes)
	}

	// A refused subscribe is no activity.
	clock.Advance(time.Hour)
	if _, _, err := s.Subscribe(SessionKey{"alice", "desk"}, topicRef("notes"), From{}, true); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("Subscribe: got %v, want ErrUnknownSession", err)
	}
	if notes = mustLog(t, s, topicRef("notes")); !notes.LastActivity.Equal(testEpoch.Add(2 * time.Hour)) {
		t.Fatalf("topic after a refused subscribe = %+v, want last activity unchanged", notes)
	}
}

func TestUnsubscribe(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	postN(t, s, "carol/phone", "notes", 3)
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "bob", "desk", "notes", From{})
	mustAck(t, s, "alice", "laptop", topicRef("notes"), 3)

	if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, topicRef("notes")); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if _, ok := subscriptionTo(t, s, "alice", "laptop", topicRef("notes")); ok {
		t.Fatal("the subscription is still there after Unsubscribe")
	}
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); len(ids) != 3 {
		t.Fatalf("unread of the other subscriber = %v, want its three messages", ids)
	}
	// The topic and its messages stay.
	if notes := mustLog(t, s, topicRef("notes")); notes.Head != 3 {
		t.Fatalf("topic after Unsubscribe = %+v", notes)
	}

	// Subscribing again starts over: the old cursor went with the
	// subscription.
	if sub := mustSubscribe(t, s, "alice", "laptop", "notes", From{}); sub.Cursor != 0 || sub.Unread != 3 {
		t.Fatalf("subscribe after Unsubscribe = %+v, want a new subscription at 0", sub)
	}

	tests := []struct {
		name    string
		session string
		ref     wire.LogRef
		wantErr error
	}{
		{"a topic the session does not read", "laptop", topicRef("minutes"), nil},
		{"a session that does not exist", "desk", topicRef("notes"), nil},
		{"the own inbox", "laptop", inboxRef("alice/laptop"), ErrBuiltinSubscription},
		{"another inbox", "laptop", inboxRef("bob/desk"), ErrBuiltinSubscription},
		{"the broadcast log", "laptop", broadcastRef, ErrBuiltinSubscription},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.Unsubscribe(SessionKey{"alice", tc.session}, tc.ref); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Unsubscribe: got %v, want %v", err, tc.wantErr)
			}
			if subs := mustSubscriptions(t, s, "alice", "laptop"); len(subs) != 3 {
				t.Fatalf("subscriptions = %+v, want the inbox, broadcast and the topic", subs)
			}
		})
	}
}

// TestSubscriptionsUnread: unread counts the messages above the cursor that
// the session did not send itself.
func TestSubscriptionsUnread(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "alice", "desk", "notes", From{})

	// notes: 1 bob, 2 alice/laptop, 3 bob, 4 alice/desk, 5 bob
	for i, sender := range []string{"bob/desk", "alice/laptop", "bob/desk", "alice/desk", "bob/desk"} {
		mustAppend(t, s, fmt.Sprintf("notes-%d", i+1), sender, topicRef("notes"))
	}
	mustAppend(t, s, "bcast-0001", "alice/laptop", broadcastRef)
	mustAppend(t, s, "bcast-0002", "bob/desk", broadcastRef)
	mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
	// A session may write to its own inbox; that message is not unread to it.
	mustAppend(t, s, "direct-0002", "alice/laptop", inboxRef("alice/laptop"))

	inbox := mustLog(t, s, inboxRef("alice/laptop"))
	broadcast := mustLog(t, s, broadcastRef)
	notes := mustLog(t, s, topicRef("notes"))

	steps := []struct {
		name string
		ack  int64
		want []Subscription
	}{
		{"nothing acked", 0, []Subscription{
			{LogID: inbox.ID, Log: inboxRef("alice/laptop"), Head: 2, Unread: 1},
			{LogID: broadcast.ID, Log: broadcastRef, Head: 2, Unread: 1},
			{LogID: notes.ID, Log: topicRef("notes"), Head: 5, Unread: 4},
		}},
		{"acked up to an own message", 2, []Subscription{
			{LogID: inbox.ID, Log: inboxRef("alice/laptop"), Head: 2, Unread: 1},
			{LogID: broadcast.ID, Log: broadcastRef, Head: 2, Unread: 1},
			{LogID: notes.ID, Log: topicRef("notes"), Cursor: 2, Head: 5, Unread: 3},
		}},
		{"acked to the head", 5, []Subscription{
			{LogID: inbox.ID, Log: inboxRef("alice/laptop"), Head: 2, Unread: 1},
			{LogID: broadcast.ID, Log: broadcastRef, Head: 2, Unread: 1},
			{LogID: notes.ID, Log: topicRef("notes"), Cursor: 5, Head: 5},
		}},
	}
	for _, step := range steps {
		mustAck(t, s, "alice", "laptop", topicRef("notes"), step.ack)
		if got := mustSubscriptions(t, s, "alice", "laptop"); !slices.Equal(got, step.want) {
			t.Fatalf("%s: Subscriptions = %+v, want %+v", step.name, got, step.want)
		}
	}

	// The sibling session has its own cursor and its own "own messages".
	sibling, ok := subscriptionTo(t, s, "alice", "desk", topicRef("notes"))
	if !ok || sibling.Cursor != 0 || sibling.Unread != 4 {
		t.Fatalf("subscription of the sibling session = %+v, want cursor 0 and 4 unread", sibling)
	}
	if subs := mustSubscriptions(t, s, "alice", "phone"); len(subs) != 0 {
		t.Fatalf("subscriptions of a session that does not exist = %+v, want none", subs)
	}
}

func TestSubscribers(t *testing.T) {
	s := openTemp(t)
	for _, key := range []SessionKey{{"bob", "desk"}, {"alice", "laptop"}, {"alice", "desk"}, {"carol", "phone"}} {
		mustSession(t, s, key.Login, key.Name)
	}
	mustSubscribe(t, s, "bob", "desk", "notes", From{})
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "alice", "desk", "notes", From{})
	mustSubscribe(t, s, "carol", "phone", "minutes", From{})

	all := []SessionKey{{"alice", "desk"}, {"alice", "laptop"}, {"bob", "desk"}, {"carol", "phone"}}
	tests := []struct {
		name  string
		logID int64
		want  []SessionKey
	}{
		{"a topic, by login then name", mustLog(t, s, topicRef("notes")).ID, []SessionKey{{"alice", "desk"}, {"alice", "laptop"}, {"bob", "desk"}}},
		{"another topic", mustLog(t, s, topicRef("minutes")).ID, []SessionKey{{"carol", "phone"}}},
		{"an inbox has its one session", mustLog(t, s, inboxRef("bob/desk")).ID, []SessionKey{{"bob", "desk"}}},
		{"the broadcast log has every session", mustLog(t, s, broadcastRef).ID, all},
		{"an unknown log", 9999, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.Subscribers(tc.logID)
			if err != nil {
				t.Fatalf("Subscribers: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("Subscribers = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestUnread: unread spans every log the session reads, ordered by log and
// then seq, without the session's own messages, and never moves a cursor.
func TestUnread(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "alice", "laptop", "minutes", From{})

	// Posted in an order that differs from the log order on purpose.
	mustAppend(t, s, "minutes-1", "bob/desk", topicRef("minutes"))
	mustAppend(t, s, "notes-1", "bob/desk", topicRef("notes"))
	mustAppend(t, s, "bcast-1", "bob/desk", broadcastRef)
	mustAppend(t, s, "notes-2", "alice/laptop", topicRef("notes"))
	mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "notes-3", "bob/desk", topicRef("notes"))
	mustAppend(t, s, "minutes-2", "bob/desk", topicRef("minutes"))
	mustAppend(t, s, "bcast-2", "alice/laptop", broadcastRef)
	mustAppend(t, s, "elsewhere-1", "bob/desk", topicRef("elsewhere"))
	mustAppend(t, s, "notes-4", "carol/phone", topicRef("notes"))

	inbox := mustLog(t, s, inboxRef("alice/laptop")).ID
	notes := mustLog(t, s, topicRef("notes")).ID
	minutes := mustLog(t, s, topicRef("minutes")).ID

	// Log ids follow creation: inbox, broadcast, notes, minutes.
	all := []string{"direct-1", "bcast-1", "notes-1", "notes-3", "notes-4", "minutes-1", "minutes-2"}
	tests := []struct {
		name     string
		limit    int
		after    map[int64]int64
		want     []string
		wantMore bool
	}{
		{"everything", 100, nil, all, false},
		{"a limit that fits exactly", 7, nil, all, false},
		{"a limit one short", 6, nil, all[:6], true},
		{"a limit of one", 1, nil, all[:1], true},
		{"an empty floor map", 100, map[int64]int64{}, all, false},
		{"a floor in one log", 100, map[int64]int64{notes: 1}, []string{"direct-1", "bcast-1", "notes-3", "notes-4", "minutes-1", "minutes-2"}, false},
		{"a floor on an own message", 100, map[int64]int64{notes: 2}, []string{"direct-1", "bcast-1", "notes-3", "notes-4", "minutes-1", "minutes-2"}, false},
		{"floors in several logs", 100, map[int64]int64{inbox: 1, notes: 3, minutes: 1}, []string{"bcast-1", "notes-4", "minutes-2"}, false},
		{"a floor at the head hides the log", 100, map[int64]int64{notes: 4}, []string{"direct-1", "bcast-1", "minutes-1", "minutes-2"}, false},
		{"a floor beyond the head", 100, map[int64]int64{notes: 99}, []string{"direct-1", "bcast-1", "minutes-1", "minutes-2"}, false},
		{"a floor of 0 changes nothing", 100, map[int64]int64{notes: 0}, all, false},
		{"a floor for a log the session does not read", 100, map[int64]int64{9999: 5}, all, false},
		{"floors with a limit", 2, map[int64]int64{inbox: 1, notes: 3}, []string{"bcast-1", "notes-4"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, more := mustUnread(t, s, "alice", "laptop", tc.limit, tc.after)
			if !slices.Equal(got, tc.want) || more != tc.wantMore {
				t.Fatalf("Unread = (%v, %v), want (%v, %v)", got, more, tc.want, tc.wantMore)
			}
		})
	}

	// Reading moved no cursor.
	for _, sub := range mustSubscriptions(t, s, "alice", "laptop") {
		if sub.Cursor != 0 {
			t.Fatalf("cursor after reads = %+v, want 0: Unread never acks", sub)
		}
	}

	// A floor below the cursor loses to the cursor.
	mustAck(t, s, "alice", "laptop", topicRef("notes"), 3)
	got, _ := mustUnread(t, s, "alice", "laptop", 100, map[int64]int64{notes: 1})
	if want := []string{"direct-1", "bcast-1", "notes-4", "minutes-1", "minutes-2"}; !slices.Equal(got, want) {
		t.Fatalf("Unread with a floor below the cursor = %v, want %v", got, want)
	}

	// A returned row is the whole message.
	rows, _, err := s.Unread(SessionKey{"alice", "laptop"}, 1, anyBytes, map[int64]int64{inbox: 1, mustLog(t, s, broadcastRef).ID: 1})
	if err != nil || len(rows) != 1 {
		t.Fatalf("Unread = (%v, %v), want one row", rows, err)
	}
	if row := rows[0]; row.ID != "notes-4" || row.Log != topicRef("notes") || row.LogID != notes || row.Seq != 4 ||
		row.Sender != "carol/phone" || string(row.Payload) != `{"id":"notes-4"}` || row.SigCheck != wire.SigCheckNone || row.Received.IsZero() {
		t.Fatalf("unread row = %+v", row)
	}

	for _, limit := range []int{0, -1} {
		if _, _, err := s.Unread(SessionKey{"alice", "laptop"}, limit, anyBytes, nil); err == nil {
			t.Fatalf("Unread with limit %d: want an error, got nil", limit)
		}
		if _, _, err := s.Unread(SessionKey{"alice", "laptop"}, 10, limit, nil); err == nil {
			t.Fatalf("Unread with a byte budget of %d: want an error, got nil", limit)
		}
	}
	if got, more := mustUnread(t, s, "alice", "phone", 100, nil); len(got) != 0 || more {
		t.Fatalf("Unread of a session that does not exist = (%v, %v), want nothing", got, more)
	}
}

// TestUnreadByteBudget: a page ends before the message that would take it
// past its byte budget and says that more is left, so a backlog of large
// messages is never read as a whole. The first unread message comes whatever
// its size, so a reader that follows "more" always moves on.
func TestUnreadByteBudget(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "alice", "laptop", "minutes", From{})

	// add appends a message whose payload and signature have these sizes.
	add := func(id string, ref wire.LogRef, payload, sig int) {
		t.Helper()
		row := MessageRow{ID: id, Log: ref, Sender: "bob/desk", Payload: bytes.Repeat([]byte("p"), payload)}
		if sig > 0 {
			row.SigAlg, row.SigValue, row.SigCheck = wire.AlgHMAC, strings.Repeat("a", sig), wire.SigCheckUnverified
		}
		if _, err := s.Append(row, true); err != nil {
			t.Fatalf("Append(%s): %v", id, err)
		}
	}
	// By log id: the inbox, the broadcast log, notes, minutes.
	add("direct-1", inboxRef("alice/laptop"), 100, 0)
	add("bcast-1", broadcastRef, 100, 0)
	add("notes-1", topicRef("notes"), 100, 0)
	add("notes-2", topicRef("notes"), 1000, 0)
	add("notes-3", topicRef("notes"), 60, 40)
	add("minutes-1", topicRef("minutes"), 100, 0)
	add("minutes-2", topicRef("minutes"), 100, 0)
	all := []string{"direct-1", "bcast-1", "notes-1", "notes-2", "notes-3", "minutes-1", "minutes-2"}

	tests := []struct {
		name     string
		limit    int
		maxBytes int
		want     []string
		wantMore bool
	}{
		{"a budget nothing reaches", 100, anyBytes, all, false},
		{"a budget of exactly everything", 100, 1600, all, false},
		{"one byte short of everything", 100, 1599, all[:6], true},
		{"the page ends before the message that does not fit", 100, 300, all[:3], true},
		{"a message that fits exactly is in", 100, 200, all[:2], true},
		{"one byte short of the second message", 100, 199, all[:1], true},
		{"the first message comes whatever its size", 100, 1, all[:1], true},
		{"the budget ends the page in the middle of a log", 100, 1300, all[:4], true},
		{"a signature counts", 100, 1399, all[:4], true},
		{"a signature that fits", 100, 1400, all[:5], true},
		{"the limit ends the page first", 2, 1300, all[:2], true},
		{"the budget ends the page first", 5, 300, all[:3], true},
		{"both bounds met by the last message", 7, 1600, all, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rows, more, err := s.Unread(SessionKey{"alice", "laptop"}, tc.limit, tc.maxBytes, nil)
			if err != nil {
				t.Fatalf("Unread: %v", err)
			}
			if got := rowIDs(rows); !slices.Equal(got, tc.want) || more != tc.wantMore {
				t.Fatalf("Unread = (%v, %v), want (%v, %v)", got, more, tc.want, tc.wantMore)
			}
		})
	}

	// A message larger than the whole budget is a page of its own, wherever
	// it stands, and paging with floors still returns everything once.
	for _, maxBytes := range []int{1, 150, 250, 1100, 1600} {
		t.Run(fmt.Sprintf("paging with a budget of %d", maxBytes), func(t *testing.T) {
			var got []string
			floors := map[int64]int64{}
			for page := 0; ; page++ {
				if page > len(all) {
					t.Fatalf("paging does not end: %d pages for %d messages", page, len(all))
				}
				rows, more, err := s.Unread(SessionKey{"alice", "laptop"}, 100, maxBytes, floors)
				if err != nil {
					t.Fatalf("Unread: %v", err)
				}
				size := 0
				for _, row := range rows {
					got = append(got, row.ID)
					floors[row.LogID] = row.Seq
					size += row.Size()
				}
				if len(rows) > 1 && size > maxBytes {
					t.Fatalf("a page of %d messages holds %d bytes, over the budget of %d", len(rows), size, maxBytes)
				}
				if !more {
					break
				}
				if len(rows) == 0 {
					t.Fatal("a page without messages says that more are left")
				}
			}
			if !slices.Equal(got, all) {
				t.Fatalf("paged = %v, want every message once, in order: %v", got, all)
			}
		})
	}

	// The session's own messages take no room and are not "more".
	mustAppend(t, s, "own-1", "alice/laptop", topicRef("minutes"))
	if got, more := mustUnread(t, s, "alice", "laptop", 7, nil); !slices.Equal(got, all) || more {
		t.Fatalf("Unread with an own message behind the page = (%v, %v), want (%v, false)", got, more, all)
	}
}

// rowIDs returns the ids of rows, in order.
func rowIDs(rows []MessageRow) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	return ids
}

// TestUnreadManyFloors: the number of after floors is not limited. A query
// with one condition per floor stopped compiling at 994 of them (SQLite's
// expression depth limit), so a session that reads many logs could no longer
// page without acking.
func TestUnreadManyFloors(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	const topics = 40
	for i := range topics {
		topic := fmt.Sprintf("topic-%02d", i)
		mustSubscribe(t, s, "alice", "laptop", topic, From{})
		postN(t, s, "bob/desk", topic, 2)
	}
	subs := mustSubscriptions(t, s, "alice", "laptop")

	for _, floors := range []int{993, 994, 5000, 40000} {
		t.Run(fmt.Sprintf("%d floors", floors), func(t *testing.T) {
			// A floor of 1 in every topic the session reads, and the rest of
			// the floors for logs it does not read.
			after := make(map[int64]int64, floors)
			var want []string
			for _, sub := range subs {
				if sub.Log.Kind != wire.KindTopic {
					continue
				}
				after[sub.LogID] = 1
				want = append(want, sub.Log.Name+"-2")
			}
			for id := int64(1_000_000); len(after) < floors; id++ {
				after[id] = 7
			}

			got, more := mustUnread(t, s, "alice", "laptop", 500, after)
			if !slices.Equal(got, want) || more {
				t.Fatalf("Unread = (%v, %v), want (%v, false)", got, more, want)
			}
			// The same floors with a page that ends inside the result.
			got, more = mustUnread(t, s, "alice", "laptop", topics-1, after)
			if !slices.Equal(got, want[:topics-1]) || !more {
				t.Fatalf("Unread with a short page = (%v, %v), want (%v, true)", got, more, want[:topics-1])
			}
		})
	}
}

// TestUnreadIndependentCursors: two sessions of one login read the same logs
// with cursors of their own.
func TestUnreadIndependentCursors(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	mustSubscribe(t, s, "alice", "desk", "notes", From{})
	postN(t, s, "bob/desk", "notes", 3)

	mustAck(t, s, "alice", "laptop", topicRef("notes"), 2)
	if got, _ := mustUnread(t, s, "alice", "laptop", 10, nil); !slices.Equal(got, []string{"notes-3"}) {
		t.Fatalf("unread of the session that acked = %v, want notes-3", got)
	}
	if got, _ := mustUnread(t, s, "alice", "desk", 10, nil); !slices.Equal(got, []string{"notes-1", "notes-2", "notes-3"}) {
		t.Fatalf("unread of the sibling session = %v, want all three", got)
	}
}

// TestAck: acks are cumulative per log and a cursor never moves backwards.
func TestAck(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	postN(t, s, "bob/desk", "notes", 5)
	postN(t, s, "bob/desk", "minutes", 2)
	mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "direct-2", "alice/laptop", inboxRef("bob/desk"))

	steps := []struct {
		name        string
		ref         wire.LogRef
		seq         int64
		wantErr     error
		wantApplied bool
		wantCursor  int64
	}{
		{"a first ack", topicRef("notes"), 3, nil, true, 3},
		{"a lower ack does not move the cursor back", topicRef("notes"), 1, nil, true, 3},
		{"the same ack again", topicRef("notes"), 3, nil, true, 3},
		{"seq 0", topicRef("notes"), 0, nil, true, 3},
		{"beyond the head", topicRef("notes"), 6, ErrBadSeq, false, 3},
		{"far beyond the head", topicRef("notes"), 1 << 40, ErrBadSeq, false, 3},
		{"negative", topicRef("notes"), -1, ErrBadSeq, false, 3},
		{"a higher ack covers everything below it", topicRef("notes"), 5, nil, true, 5},
		{"a topic the session does not read", topicRef("minutes"), 1, nil, false, 5},
		{"beyond the head of a topic the session does not read", topicRef("minutes"), 99, nil, false, 5},
		{"a topic that does not exist", topicRef("agenda"), 1, nil, false, 5},
		{"another session's inbox", inboxRef("bob/desk"), 1, nil, false, 5},
	}
	for _, step := range steps {
		applied, err := s.Ack(SessionKey{"alice", "laptop"}, step.ref, step.seq)
		if !errors.Is(err, step.wantErr) {
			t.Fatalf("%s: Ack: got %v, want %v", step.name, err, step.wantErr)
		}
		if applied != step.wantApplied {
			t.Fatalf("%s: Ack applied = %v, want %v", step.name, applied, step.wantApplied)
		}
		if got := mustCursor(t, s, "alice", "laptop", topicRef("notes")); got != step.wantCursor {
			t.Fatalf("%s: cursor = %d, want %d", step.name, got, step.wantCursor)
		}
	}
	if subs := mustSubscriptions(t, s, "alice", "laptop"); len(subs) != 3 {
		t.Fatalf("subscriptions = %+v, want no subscription created by an ack", subs)
	}
	if got := mustCursor(t, s, "bob", "desk", inboxRef("bob/desk")); got != 0 {
		t.Fatalf("cursor of bob's inbox = %d, want 0: alice cannot ack it", got)
	}

	// The inbox and the broadcast log are acked the same way.
	mustAck(t, s, "alice", "laptop", inboxRef("alice/laptop"), 1)
	if got, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(got) != 0 {
		t.Fatalf("unread after acking everything = %v, want nothing", got)
	}
	if _, err := s.Ack(SessionKey{"alice", "laptop"}, broadcastRef, 1); !errors.Is(err, ErrBadSeq) {
		t.Fatalf("ack of an empty broadcast log: got %v, want ErrBadSeq", err)
	}
	if applied, err := s.Ack(SessionKey{"alice", "phone"}, topicRef("notes"), 1); err != nil || applied {
		t.Fatalf("ack by a session that does not exist: got %v, %v, want a no-op", applied, err)
	}
}

// TestReplayLateSubscriber: a session created after the messages were posted
// reads the whole topic from the start.
func TestReplayLateSubscriber(t *testing.T) {
	s, clock := openClocked(t)
	postN(t, s, "bob/desk", "notes", 4)

	clock.Advance(24 * time.Hour)
	mustSession(t, s, "alice", "laptop")
	sub := mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	if sub.Cursor != 0 || sub.Head != 4 || sub.Unread != 4 {
		t.Fatalf("late subscription = %+v, want the whole topic unread", sub)
	}
	got, more := mustUnread(t, s, "alice", "laptop", 3, nil)
	if want := []string{"notes-1", "notes-2", "notes-3"}; !slices.Equal(got, want) || !more {
		t.Fatalf("first page = (%v, %v), want (%v, true)", got, more, want)
	}
	mustAck(t, s, "alice", "laptop", topicRef("notes"), 3)
	got, more = mustUnread(t, s, "alice", "laptop", 3, nil)
	if want := []string{"notes-4"}; !slices.Equal(got, want) || more {
		t.Fatalf("second page = (%v, %v), want (%v, false)", got, more, want)
	}
}

// TestPersistence: sessions, logs, messages and cursors survive a close and a
// re-open of a file-backed database.
func TestPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peerbus.db")
	clock := newFakeClock()
	s, err := Open(path, WithClock(clock.Now))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	postN(t, s, "bob/desk", "notes", 3)
	mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "bcast-1", "bob/desk", broadcastRef)
	mustAck(t, s, "alice", "laptop", topicRef("notes"), 2)
	before := mustSubscriptions(t, s, "alice", "laptop")
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	clock.Advance(time.Hour)
	s, err = Open(path, WithClock(clock.Now))
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	sess, err := s.GetSession(SessionKey{"alice", "laptop"})
	if err != nil {
		t.Fatalf("GetSession after re-open: %v", err)
	}
	if want := (Session{Login: "alice", Name: "laptop", Created: testEpoch, LastSeen: testEpoch}); sess != want {
		t.Fatalf("session after re-open = %+v, want %+v", sess, want)
	}
	if after := mustSubscriptions(t, s, "alice", "laptop"); !slices.Equal(after, before) {
		t.Fatalf("subscriptions after re-open = %+v, want %+v", after, before)
	}
	got, _ := mustUnread(t, s, "alice", "laptop", 10, nil)
	if want := []string{"direct-1", "bcast-1", "notes-3"}; !slices.Equal(got, want) {
		t.Fatalf("unread after re-open = %v, want %v", got, want)
	}
	msg, err := s.GetMessage("notes-2")
	if err != nil {
		t.Fatalf("GetMessage after re-open: %v", err)
	}
	if string(msg.Payload) != `{"id":"notes-2"}` || msg.Seq != 2 || !msg.Received.Equal(testEpoch) {
		t.Fatalf("message after re-open = %+v", msg)
	}

	// The log goes on where it stopped, and a duplicate is still recognised.
	if res := mustAppend(t, s, "notes-4", "bob/desk", topicRef("notes")); res.Seq != 4 || res.TopicCreated {
		t.Fatalf("append after re-open = %+v, want seq 4", res)
	}
	if res := mustAppend(t, s, "notes-1", "bob/desk", topicRef("notes")); !res.Duplicate || res.Seq != 1 {
		t.Fatalf("re-sent message after re-open = %+v, want the duplicate of seq 1", res)
	}
	// A session ensured again is the same one, with its cursors.
	if _, created, err := s.EnsureSession(SessionKey{"alice", "laptop"}, false); err != nil || created {
		t.Fatalf("EnsureSession after re-open = (%v, %v), want the existing session", created, err)
	}
	if got := mustCursor(t, s, "alice", "laptop", topicRef("notes")); got != 2 {
		t.Fatalf("cursor after re-open = %d, want 2", got)
	}
}

func rewindsOf(t *testing.T, s *Store, login, session string, ref wire.LogRef) int64 {
	t.Helper()
	got, err := s.Rewinds(SessionKey{login, session})
	if err != nil {
		t.Fatalf("Rewinds(%s/%s): %v", login, session, err)
	}
	return got[mustLog(t, s, ref).ID]
}

func TestRewinds(t *testing.T) {
	notes := topicRef("notes")
	subscribe := func(t *testing.T, s *Store, from From) {
		t.Helper()
		mustSubscribe(t, s, "alice", "laptop", "notes", from)
	}

	t.Run("first subscription is no rewind", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
		if n := countRows(t, s, "placements"); n != 1 {
			t.Errorf("placements holds %d rows, want 1", n)
		}
	})
	t.Run("from start again", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 1 {
			t.Errorf("rewinds = %d, want 1", n)
		}
		subscribe(t, s, From{Mode: FromSeq, Seq: 1})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 2 {
			t.Errorf("rewinds after a second rewind = %d, want 2", n)
		}
	})
	t.Run("unsubscribe then subscribe with a backlog", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 2 {
			t.Errorf("rewinds = %d, want 2", n)
		}
	})
	t.Run("a placement at the head changes nothing", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromEnd})
		subscribe(t, s, From{Mode: FromSeq, Seq: 99})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a subscription at the head of an empty topic", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		subscribe(t, s, From{})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a cursor without a row placed below the head", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		// A database older than the table has the cursor and no row.
		if _, err := s.db.Exec(`DELETE FROM placements`); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{Mode: FromStart})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 1 {
			t.Errorf("rewinds = %d, want 1", n)
		}
	})
	t.Run("a cursor without a row placed at the head", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		if _, err := s.db.Exec(`DELETE FROM placements`); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{Mode: FromEnd})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a kept cursor writes nothing", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("inbox and broadcast", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
		mustAppend(t, s, "broadcast-1", "bob/desk", broadcastRef)
		for _, ref := range []wire.LogRef{inboxRef("alice/laptop"), broadcastRef} {
			if n := rewindsOf(t, s, "alice", "laptop", ref); n != 0 {
				t.Errorf("rewinds of %s = %d, want 0", ref.Kind, n)
			}
		}
	})
	t.Run("another session is counted on its own", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "alice", "desk")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		mustSubscribe(t, s, "alice", "desk", "notes", From{})
		if n := rewindsOf(t, s, "alice", "desk", notes); n != 0 {
			t.Errorf("rewinds of the other session = %d, want 0", n)
		}
	})
	t.Run("rows go with the session", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		postN(t, s, "carol/phone", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		mustSubscribe(t, s, "bob", "desk", "notes", From{})
		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Rewinds(SessionKey{"alice", "laptop"})
		if err != nil || len(got) != 0 {
			t.Errorf("Rewinds after the session went = %v, %v", got, err)
		}
		if n := countRows(t, s, "placements"); n != 1 {
			t.Errorf("placements holds %d rows, want only bob's", n)
		}
	})
	t.Run("rows go with the log", func(t *testing.T) {
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 2)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Hour)
		mustPruneMessages(t, s, clock.Now())
		if names := mustPruneTopics(t, s, clock.Now()); !slices.Equal(names, []string{"notes"}) {
			t.Fatalf("PruneTopics = %v", names)
		}
		if n := countRows(t, s, "placements"); n != 0 {
			t.Errorf("placements holds %d rows after the log went, want none", n)
		}
	})
	t.Run("rows go with a removed inbox", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
		// A rewind of the own inbox.
		if _, _, err := s.Subscribe(SessionKey{"alice", "laptop"}, inboxRef("alice/laptop"), From{Mode: FromStart}, false); err != nil {
			t.Fatal(err)
		}
		if n := rewindsOf(t, s, "alice", "laptop", inboxRef("alice/laptop")); n != 1 {
			t.Fatalf("rewinds of the inbox = %d, want 1", n)
		}
		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "placements"); n != 0 {
			t.Errorf("placements holds %d rows, want none", n)
		}
	})
}
