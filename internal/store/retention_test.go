package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// mustPruneMessages, mustPruneTopics and mustPruneSessions run one sweep and
// fail the test on an error.
func mustPruneMessages(t *testing.T, s *Store, olderThan time.Time) int {
	t.Helper()
	n, err := s.PruneMessages(olderThan)
	if err != nil {
		t.Fatalf("PruneMessages: %v", err)
	}
	return n
}

func mustPruneTopics(t *testing.T, s *Store, inactiveSince time.Time) []string {
	t.Helper()
	names, err := s.PruneTopics(inactiveSince)
	if err != nil {
		t.Fatalf("PruneTopics: %v", err)
	}
	return names
}

func mustPruneSessions(t *testing.T, s *Store, inactiveSince time.Time) []string {
	t.Helper()
	keys, err := s.PruneSessions(inactiveSince)
	if err != nil {
		t.Fatalf("PruneSessions: %v", err)
	}
	peers := make([]string, 0, len(keys))
	for _, key := range keys {
		peers = append(peers, key.Peer())
	}
	return peers
}

// TestPruneMessages: messages go by the time the store received them, in
// every kind of log, and a message received exactly at the cut-off stays.
func TestPruneMessages(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")
	bobInbox := inboxRef("bob/desk")

	mustAppend(t, s, "notes-old-1", "alice/laptop", topicRef("notes"))
	mustAppend(t, s, "notes-old-2", "alice/laptop", topicRef("notes"))
	mustAppend(t, s, "direct-old", "alice/laptop", bobInbox)
	mustAppend(t, s, "broadcast-old", "alice/laptop", broadcastRef)

	clock.Advance(time.Hour)
	cutoff := clock.Now()
	mustAppend(t, s, "notes-at-cutoff", "alice/laptop", topicRef("notes"))

	clock.Advance(time.Hour)
	mustAppend(t, s, "notes-new", "alice/laptop", topicRef("notes"))
	mustAppend(t, s, "direct-new", "alice/laptop", bobInbox)
	mustAppend(t, s, "broadcast-new", "alice/laptop", broadcastRef)

	if n := mustPruneMessages(t, s, cutoff); n != 4 {
		t.Fatalf("PruneMessages deleted %d messages, want 4", n)
	}

	tests := []struct {
		id   string
		kept bool
	}{
		{"notes-old-1", false},
		{"notes-old-2", false},
		{"direct-old", false},
		{"broadcast-old", false},
		{"notes-at-cutoff", true},
		{"notes-new", true},
		{"direct-new", true},
		{"broadcast-new", true},
	}
	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			_, err := s.GetMessage(tc.id)
			switch {
			case tc.kept && err != nil:
				t.Fatalf("GetMessage: %v, want the message kept", err)
			case !tc.kept && !errors.Is(err, ErrUnknownMessage):
				t.Fatalf("GetMessage: got %v, want ErrUnknownMessage", err)
			}
		})
	}

	// The head of a log does not move and a seq is never handed out twice.
	notes := mustLog(t, s, topicRef("notes"))
	if notes.Head != 4 {
		t.Fatalf("head of the topic after the prune = %d, want 4", notes.Head)
	}
	if seqs := logSeqs(t, s, notes.ID); !slices.Equal(seqs, []int64{3, 4}) {
		t.Fatalf("seqs left in the topic = %v, want [3 4]", seqs)
	}
	if res := mustAppend(t, s, "notes-next", "alice/laptop", topicRef("notes")); res.Seq != 5 {
		t.Fatalf("seq of the first message after the prune = %d, want 5", res.Seq)
	}

	// The id of a pruned message is free again.
	if res := mustAppend(t, s, "notes-old-1", "alice/laptop", topicRef("notes")); res.Duplicate || res.Seq != 6 {
		t.Fatalf("re-posting a pruned id = %+v, want a new message at seq 6", res)
	}

	if n := mustPruneMessages(t, s, cutoff); n != 0 {
		t.Fatalf("second PruneMessages deleted %d messages, want 0", n)
	}
	if n := mustPruneMessages(t, s, time.Time{}); n != 0 {
		t.Fatalf("PruneMessages with the zero time deleted %d messages, want 0", n)
	}
}

// TestPruneMessagesCursorBelowRange: a cursor that points below the oldest
// retained message keeps working. The session reads what is left, and so does
// a late subscriber that asks for the start.
func TestPruneMessagesCursorBelowRange(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")
	mustSession(t, s, "carol", "desk")
	notes := topicRef("notes")
	mustSubscribe(t, s, "bob", "desk", "notes", From{})

	postN(t, s, "alice/laptop", "notes", 3)
	mustAck(t, s, "bob", "desk", notes, 1)
	clock.Advance(2 * time.Hour)
	postN(t, s, "alice/laptop", "notes", 2)

	if n := mustPruneMessages(t, s, testEpoch.Add(time.Hour)); n != 3 {
		t.Fatalf("PruneMessages deleted %d messages, want 3", n)
	}

	left := []string{"notes-4", "notes-5"}
	if ids, more := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(ids, left) || more {
		t.Fatalf("unread below the pruned range = (%v, more=%v), want %v", ids, more, left)
	}
	sub, ok := subscriptionTo(t, s, "bob", "desk", notes)
	if !ok {
		t.Fatal("the subscription is gone after the prune")
	}
	if sub.Cursor != 1 || sub.Head != 5 || sub.Unread != 2 {
		t.Fatalf("subscription after the prune = %+v, want cursor 1, head 5, unread 2", sub)
	}

	// Paging with a floor inside the pruned range is the same as no floor.
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, map[int64]int64{sub.LogID: 2}); !slices.Equal(ids, left) {
		t.Fatalf("unread with a floor in the pruned range = %v, want %v", ids, left)
	}

	// An ack of a pruned seq is still a valid position in the log.
	mustAck(t, s, "bob", "desk", notes, 3)
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(ids, left) {
		t.Fatalf("unread after acking a pruned seq = %v, want %v", ids, left)
	}
	mustAck(t, s, "bob", "desk", notes, 5)
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); len(ids) != 0 {
		t.Fatalf("unread after acking the head = %v, want nothing", ids)
	}

	late := mustSubscribe(t, s, "carol", "desk", "notes", From{Mode: FromStart})
	if late.Cursor != 0 || late.Unread != 2 {
		t.Fatalf("late subscription = %+v, want cursor 0 and 2 unread", late)
	}
	if ids, _ := mustUnread(t, s, "carol", "desk", 10, nil); !slices.Equal(ids, left) {
		t.Fatalf("replay for a late subscriber = %v, want %v", ids, left)
	}
}

// TestPruneTopics: a topic is deleted only when it is empty, has no
// subscriber and was inactive since before the cut-off.
func TestPruneTopics(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")

	// At the epoch: everything that is going to be inactive.
	for _, name := range []string{"empty-idle", "empty-idle/nested"} {
		if _, _, err := s.EnsureTopic(name, "alice/laptop"); err != nil {
			t.Fatalf("EnsureTopic(%q): %v", name, err)
		}
	}
	mustSubscribe(t, s, "bob", "desk", "subscribed", From{})
	postN(t, s, "alice/laptop", "drained", 2)
	postN(t, s, "alice/laptop", "half-drained", 1)

	clock.Advance(time.Hour)
	messageCutoff := clock.Now()
	if _, _, err := s.EnsureTopic("empty-at-cutoff", "alice/laptop"); err != nil {
		t.Fatalf("EnsureTopic: %v", err)
	}

	clock.Advance(time.Hour)
	postN(t, s, "alice/laptop", "half-drained", 1)
	postN(t, s, "alice/laptop", "with-messages", 1)

	clock.Advance(100 * time.Hour)
	if _, _, err := s.EnsureTopic("empty-fresh", "alice/laptop"); err != nil {
		t.Fatalf("EnsureTopic: %v", err)
	}

	drained := mustLog(t, s, topicRef("drained"))
	if n := mustPruneMessages(t, s, messageCutoff); n != 3 {
		t.Fatalf("PruneMessages deleted %d messages, want 3", n)
	}

	// With the cut-off of the message sweep, the topic created exactly at it
	// stays.
	deleted := mustPruneTopics(t, s, messageCutoff)
	if want := []string{"drained", "empty-idle", "empty-idle/nested"}; !slices.Equal(deleted, want) {
		t.Fatalf("PruneTopics = %v, want %v", deleted, want)
	}
	if _, err := s.GetLog(topicRef("empty-at-cutoff")); err != nil {
		t.Fatalf("topic active exactly at the cut-off: %v", err)
	}

	// A later cut-off takes the remaining empty unsubscribed topic. The
	// topics that still hold messages survive although their last activity
	// is before it, and so does the empty one that bob subscribes to.
	deleted = mustPruneTopics(t, s, clock.Now())
	if want := []string{"empty-at-cutoff"}; !slices.Equal(deleted, want) {
		t.Fatalf("PruneTopics with a later cut-off = %v, want %v", deleted, want)
	}

	tests := []struct {
		topic string
		kept  bool
	}{
		{"empty-idle", false},
		{"empty-idle/nested", false},
		{"drained", false},
		{"empty-at-cutoff", false},
		{"subscribed", true},
		{"half-drained", true},
		{"with-messages", true},
		{"empty-fresh", true},
	}
	for _, tc := range tests {
		t.Run(tc.topic, func(t *testing.T) {
			_, err := s.GetLog(topicRef(tc.topic))
			switch {
			case tc.kept && err != nil:
				t.Fatalf("GetLog: %v, want the topic kept", err)
			case !tc.kept && !errors.Is(err, ErrUnknownLog):
				t.Fatalf("GetLog: got %v, want ErrUnknownLog", err)
			}
		})
	}

	// Inboxes and the broadcast log are not topics.
	for _, ref := range []struct {
		name string
		log  Log
	}{
		{"inbox", mustLog(t, s, inboxRef("bob/desk"))},
		{"broadcast", mustLog(t, s, broadcastRef)},
	} {
		if ref.log.Head != 0 {
			t.Fatalf("%s log = %+v, want an empty one that survived", ref.name, ref.log)
		}
	}

	if deleted := mustPruneTopics(t, s, clock.Now()); len(deleted) != 0 {
		t.Fatalf("second PruneTopics = %v, want nothing", deleted)
	}
	if deleted := mustPruneTopics(t, s, time.Time{}); len(deleted) != 0 {
		t.Fatalf("PruneTopics with the zero time = %v, want nothing", deleted)
	}

	// A deleted topic can come back. It is a new log that holds nothing, and
	// it goes on numbering where the deleted one stopped: see
	// TestRecreatedLogContinuesItsNumbering.
	again, created, err := s.EnsureTopic("drained", "bob/desk")
	if err != nil || !created {
		t.Fatalf("EnsureTopic after the prune = (created=%v, %v), want a new topic", created, err)
	}
	if again.ID == drained.ID || again.Head != drained.Head || again.CreatedBy != "bob/desk" {
		t.Fatalf("re-created topic = %+v, want a new log at head %d created by bob/desk", again, drained.Head)
	}
}

// TestPruneTopicsSubscribed: an empty inactive topic that an existing session
// still subscribes to survives, a later post reaches that subscriber, and the
// topic goes once the session of its last subscriber is pruned.
func TestPruneTopicsSubscribed(t *testing.T) {
	const ttl = 50 * time.Hour
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")
	mustSession(t, s, "carol", "desk")
	mustSubscribe(t, s, "bob", "desk", "notes", From{})
	mustSubscribe(t, s, "carol", "desk", "notes", From{})
	notes := mustLog(t, s, topicRef("notes"))

	// Long after the last activity the topic is still there.
	clock.Advance(2 * ttl)
	if deleted := mustPruneTopics(t, s, clock.Now().Add(-ttl)); len(deleted) != 0 {
		t.Fatalf("PruneTopics deleted %v, want the subscribed topic kept", deleted)
	}
	if got := mustLog(t, s, topicRef("notes")); got.ID != notes.ID {
		t.Fatalf("the topic was replaced: log id %d, want %d", got.ID, notes.ID)
	}

	// A post made after the sweep reaches the subscriber.
	mustAppend(t, s, "notes-0001", "alice/laptop", topicRef("notes"))
	if ids, _ := mustUnread(t, s, "bob", "desk", 10, nil); !slices.Equal(ids, []string{"notes-0001"}) {
		t.Fatalf("unread of the subscriber = %v, want notes-0001", ids)
	}

	// The message ages out and bob's session expires. carol's does not, so
	// the topic still has a subscriber.
	clock.Advance(2 * ttl)
	if err := s.TouchSession(SessionKey{"carol", "desk"}); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	cutoff := clock.Now().Add(-ttl)
	if n := mustPruneMessages(t, s, cutoff); n != 1 {
		t.Fatalf("PruneMessages deleted %d messages, want 1", n)
	}
	if deleted := mustPruneTopics(t, s, cutoff); len(deleted) != 0 {
		t.Fatalf("PruneTopics before the session sweep deleted %v, want nothing", deleted)
	}
	if pruned := mustPruneSessions(t, s, cutoff); !slices.Equal(pruned, []string{"bob/desk"}) {
		t.Fatalf("PruneSessions = %v, want bob/desk", pruned)
	}
	if deleted := mustPruneTopics(t, s, cutoff); len(deleted) != 0 {
		t.Fatalf("PruneTopics with one subscriber left deleted %v, want nothing", deleted)
	}

	// Once the last subscriber's session is pruned the topic goes.
	clock.Advance(2 * ttl)
	cutoff = clock.Now().Add(-ttl)
	if pruned := mustPruneSessions(t, s, cutoff); !slices.Equal(pruned, []string{"carol/desk"}) {
		t.Fatalf("PruneSessions = %v, want carol/desk", pruned)
	}
	if deleted := mustPruneTopics(t, s, cutoff); !slices.Equal(deleted, []string{"notes"}) {
		t.Fatalf("PruneTopics after the last subscriber left = %v, want notes", deleted)
	}
	if _, err := s.GetLog(topicRef("notes")); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("GetLog after the prune: got %v, want ErrUnknownLog", err)
	}
}

// TestPruneSessions: a session that was not seen since the cut-off goes with
// its inbox, the messages in it and its cursors, exactly as DeleteSession
// removes it. Everything else stays.
func TestPruneSessions(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "alice", "desk")
	mustSession(t, s, "bob", "desk")
	for _, key := range []SessionKey{{Login: "alice", Name: "laptop"}, {Login: "alice", Name: "desk"}, {Login: "bob", Name: "desk"}} {
		mustSubscribe(t, s, key.Login, key.Name, "notes", From{})
	}
	notes := mustLog(t, s, topicRef("notes"))

	clock.Advance(time.Hour)
	cutoff := clock.Now()
	mustSession(t, s, "carol", "desk")

	// Messages are all recent: this test is about sessions, not message age.
	clock.Advance(time.Hour)
	if err := s.TouchSession(SessionKey{"alice", "desk"}); err != nil {
		t.Fatalf("TouchSession: %v", err)
	}
	mustAppend(t, s, "direct-0001", "bob/desk", inboxRef("alice/laptop"))
	mustAppend(t, s, "direct-0002", "bob/desk", inboxRef("alice/desk"))
	mustAppend(t, s, "topic-0001", "alice/laptop", topicRef("notes"))
	mustAppend(t, s, "topic-0002", "bob/desk", topicRef("notes"))
	mustAck(t, s, "alice", "desk", topicRef("notes"), 1)

	if pruned := mustPruneSessions(t, s, cutoff); !slices.Equal(pruned, []string{"alice/laptop", "bob/desk"}) {
		t.Fatalf("PruneSessions = %v, want alice/laptop and bob/desk", pruned)
	}

	for _, key := range []SessionKey{{Login: "alice", Name: "laptop"}, {Login: "bob", Name: "desk"}} {
		t.Run("pruned "+key.Peer(), func(t *testing.T) {
			if _, err := s.GetSession(key); !errors.Is(err, ErrUnknownSession) {
				t.Fatalf("GetSession: got %v, want ErrUnknownSession", err)
			}
			if _, err := s.GetLog(inboxRef(key.Peer())); !errors.Is(err, ErrUnknownLog) {
				t.Fatalf("inbox: got %v, want ErrUnknownLog", err)
			}
			if subs := mustSubscriptions(t, s, key.Login, key.Name); len(subs) != 0 {
				t.Fatalf("subscriptions = %+v, want none", subs)
			}
			var cursors int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM subscriptions WHERE login = ? AND session = ?`,
				key.Login, key.Name).Scan(&cursors); err != nil {
				t.Fatalf("count cursors: %v", err)
			}
			if cursors != 0 {
				t.Fatalf("%d cursor rows left, want 0", cursors)
			}
		})
	}
	if _, err := s.GetMessage("direct-0001"); !errors.Is(err, ErrUnknownMessage) {
		t.Fatalf("inbox message of a pruned session: got %v, want ErrUnknownMessage", err)
	}

	// The sessions seen at or after the cut-off are untouched.
	left, err := s.ListSessions(time.Time{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	var peers []string
	for _, sess := range left {
		peers = append(peers, sess.Key().Peer())
	}
	if want := []string{"alice/desk", "carol/desk"}; !slices.Equal(peers, want) {
		t.Fatalf("sessions left = %v, want %v", peers, want)
	}
	subscribers, err := s.Subscribers(notes.ID)
	if err != nil {
		t.Fatalf("Subscribers: %v", err)
	}
	if want := []SessionKey{{Login: "alice", Name: "desk"}}; !slices.Equal(subscribers, want) {
		t.Fatalf("topic subscribers = %v, want %v", subscribers, want)
	}
	if cursor := mustCursor(t, s, "alice", "desk", topicRef("notes")); cursor != 1 {
		t.Fatalf("cursor of the surviving session = %d, want 1", cursor)
	}
	if ids, _ := mustUnread(t, s, "alice", "desk", 10, nil); !slices.Equal(ids, []string{"direct-0002", "topic-0002"}) {
		t.Fatalf("unread of the surviving session = %v, want direct-0002 and topic-0002", ids)
	}

	// What a pruned session posted to a topic stays, and so does the
	// broadcast log.
	if _, err := s.GetMessage("topic-0001"); err != nil {
		t.Fatalf("topic message of a pruned session: %v", err)
	}
	if _, err := s.GetLog(broadcastRef); err != nil {
		t.Fatalf("broadcast log: %v", err)
	}

	// A direct message to a pruned session has no log to go to.
	if _, err := s.Append(MessageRow{
		ID: "direct-0003", Log: inboxRef("bob/desk"), Sender: "alice/desk", Payload: []byte(`{}`),
	}, true); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("append to the inbox of a pruned session: got %v, want ErrUnknownLog", err)
	}

	if pruned := mustPruneSessions(t, s, cutoff); len(pruned) != 0 {
		t.Fatalf("second PruneSessions = %v, want nothing", pruned)
	}
	if pruned := mustPruneSessions(t, s, time.Time{}); len(pruned) != 0 {
		t.Fatalf("PruneSessions with the zero time = %v, want nothing", pruned)
	}

	// The name is free and a new session under it starts from nothing.
	if _, created, err := s.EnsureSession(SessionKey{"bob", "desk"}, true); err != nil || !created {
		t.Fatalf("EnsureSession after the prune = (created=%v, %v), want a new session", created, err)
	}
	if _, ok := subscriptionTo(t, s, "bob", "desk", topicRef("notes")); ok {
		t.Fatal("the re-created session inherited the topic subscription")
	}
}

// TestPruneKeepsBroadcastLog: no sweep deletes the broadcast log, not even
// when it is empty, unread by anyone and long inactive. Its head carries on.
func TestPruneKeepsBroadcastLog(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")
	mustAppend(t, s, "broadcast-0001", "alice/laptop", broadcastRef)

	clock.Advance(1000 * time.Hour)
	now := clock.Now()
	if n := mustPruneMessages(t, s, now); n != 1 {
		t.Fatalf("PruneMessages deleted %d messages, want 1", n)
	}
	if pruned := mustPruneSessions(t, s, now); !slices.Equal(pruned, []string{"bob/desk"}) {
		t.Fatalf("PruneSessions = %v, want bob/desk", pruned)
	}
	if deleted := mustPruneTopics(t, s, now); len(deleted) != 0 {
		t.Fatalf("PruneTopics deleted %v, want nothing", deleted)
	}

	broadcast := mustLog(t, s, broadcastRef)
	if broadcast.Head != 1 {
		t.Fatalf("broadcast log after the sweeps = %+v, want head 1", broadcast)
	}
	if subscribers, err := s.Subscribers(broadcast.ID); err != nil || len(subscribers) != 0 {
		t.Fatalf("broadcast subscribers = (%v, %v), want none", subscribers, err)
	}

	// A session created now starts at that head, and the next broadcast is
	// the next seq of the same log.
	mustSession(t, s, "carol", "desk")
	if cursor := mustCursor(t, s, "carol", "desk", broadcastRef); cursor != 1 {
		t.Fatalf("broadcast cursor of a new session = %d, want 1", cursor)
	}
	if res := mustAppend(t, s, "broadcast-0002", "alice/laptop", broadcastRef); res.LogID != broadcast.ID || res.Seq != 2 {
		t.Fatalf("broadcast after the sweeps = %+v, want seq 2 in log %d", res, broadcast.ID)
	}
}

// TestPruneSessionsRollsBack: a session sweep that fails halfway leaves every
// session as it was.
func TestPruneSessionsRollsBack(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	notes := mustLog(t, s, topicRef("notes"))
	clock.Advance(time.Hour)

	// Without the messages table the sweep fails after it has deleted the
	// first session's subscriptions.
	if _, err := s.db.Exec(`DROP TABLE messages`); err != nil {
		t.Fatalf("drop messages: %v", err)
	}
	pruned, err := s.PruneSessions(clock.Now())
	if err == nil {
		t.Fatalf("PruneSessions on a broken database = %v, want an error", pruned)
	}
	if pruned != nil {
		t.Fatalf("PruneSessions returned %v next to an error", pruned)
	}

	for _, key := range []SessionKey{{Login: "alice", Name: "laptop"}, {Login: "bob", Name: "desk"}} {
		if _, err := s.GetSession(key); err != nil {
			t.Fatalf("GetSession(%s) after the failed sweep: %v", key.Peer(), err)
		}
	}
	subscribers, err := s.Subscribers(notes.ID)
	if err != nil {
		t.Fatalf("Subscribers: %v", err)
	}
	if want := []SessionKey{{Login: "alice", Name: "laptop"}}; !slices.Equal(subscribers, want) {
		t.Fatalf("topic subscribers after the failed sweep = %v, want %v", subscribers, want)
	}
}
