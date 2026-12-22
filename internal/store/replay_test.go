package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// countRows counts the rows of a table of the store.
func countRows(t *testing.T, s *Store, table string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// ackApplied acks without handing anything first and reports whether the ack
// counted: what the ack of an earlier delivery does when it arrives late.
func ackApplied(t *testing.T, s *Store, login, session string, ref wire.LogRef, seq int64) bool {
	t.Helper()
	applied, err := s.Ack(SessionKey{login, session}, ref, seq)
	if err != nil {
		t.Fatalf("Ack(%s/%s, %s %q, %d): %v", login, session, ref.Kind, ref.Name, seq, err)
	}
	return applied
}

// mustHanded marks the messages seqs of the log as handed to the session, in
// that order.
func mustHanded(t *testing.T, s *Store, login, session string, ref wire.LogRef, seqs ...int64) {
	t.Helper()
	l := mustLog(t, s, ref)
	for _, seq := range seqs {
		if err := s.Handed(SessionKey{login, session}, l.ID, seq, seq); err != nil {
			t.Fatalf("Handed(%s/%s, %s %q, %d): %v", login, session, ref.Kind, ref.Name, seq, err)
		}
	}
}

// replaying reports whether the log is being replayed to the session.
func replaying(t *testing.T, s *Store, login, session string, ref wire.LogRef) bool {
	t.Helper()
	set, err := s.Replays(SessionKey{login, session})
	if err != nil {
		t.Fatalf("Replays(%s/%s): %v", login, session, err)
	}
	return set[mustLog(t, s, ref).ID]
}

// TestRecreatedLogContinuesItsNumbering: an ack is a pair (log name, seq),
// and a client can hold one while its log is removed and made again: the ack
// of a batch from the old inbox is sent after the session was deleted and
// ensured again. Were the new log numbered from 1, that ack would name a
// message of the new log that nobody has read, and move the cursor past it.
// So a log goes on numbering where the log of its name stopped.
func TestRecreatedLogContinuesItsNumbering(t *testing.T) {
	t.Run("an inbox", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		inbox := inboxRef("alice/laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inbox)
		mustAppend(t, s, "direct-2", "bob/desk", inbox)
		// alice was handed both and has not acked them.
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 2 {
			t.Fatalf("unread = %v, want both messages", ids)
		}

		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		mustSession(t, s, "alice", "laptop")
		if got := mustLog(t, s, inbox); got.Head != 2 {
			t.Fatalf("the new inbox = %+v, want it to go on from head 2", got)
		}
		if got := mustCursor(t, s, "alice", "laptop", inbox); got != 2 {
			t.Fatalf("cursor on the new inbox = %d, want 2: nothing is unread", got)
		}
		if n := countRows(t, s, "retired_logs"); n != 0 {
			t.Fatalf("retired_logs holds %d row(s) after the name was taken again, want none", n)
		}

		res := mustAppend(t, s, "direct-3", "bob/desk", inbox)
		if res.Seq != 3 {
			t.Fatalf("the first message of the new inbox has seq %d, want 3", res.Seq)
		}
		// The ack of the batch from the old inbox arrives now.
		mustAck(t, s, "alice", "laptop", inbox, 2)
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); !slices.Equal(ids, []string{"direct-3"}) {
			t.Fatalf("unread after the old ack = %v, want the new message", ids)
		}

		// And once more: the head a name has reached is kept every time.
		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatalf("second DeleteSession: %v", err)
		}
		mustSession(t, s, "alice", "laptop")
		if res := mustAppend(t, s, "direct-4", "bob/desk", inbox); res.Seq != 4 {
			t.Fatalf("after the second removal the next seq is %d, want 4", res.Seq)
		}
	})

	t.Run("an inbox removed by a hand-over and by expiry", func(t *testing.T) {
		s, clock := openClocked(t)
		mustIdentity(t, s, "alice", "github")
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		inbox := inboxRef("alice/laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inbox)
		if _, handover, err := s.UpsertIdentity(Identity{Login: "alice", Provider: "github", Subject: "other", Via: "user"}); err != nil || handover == nil {
			t.Fatalf("UpsertIdentity = (_, %+v, %v), want a hand-over", handover, err)
		}
		mustSession(t, s, "alice", "laptop")
		if res := mustAppend(t, s, "direct-2", "bob/desk", inbox); res.Seq != 2 {
			t.Fatalf("after the hand-over the next seq is %d, want 2", res.Seq)
		}

		clock.Advance(time.Hour)
		mustSession(t, s, "bob", "desk")
		if got := mustPruneSessions(t, s, clock.Now()); !slices.Equal(got, []string{"alice/laptop"}) {
			t.Fatalf("PruneSessions = %v, want alice/laptop", got)
		}
		mustSession(t, s, "alice", "laptop")
		if res := mustAppend(t, s, "direct-3", "bob/desk", inbox); res.Seq != 3 {
			t.Fatalf("after the expiry the next seq is %d, want 3", res.Seq)
		}
	})

	t.Run("a topic", func(t *testing.T) {
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		postN(t, s, "bob/desk", "notes", 2)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 2 {
			t.Fatalf("unread = %v, want both messages", ids)
		}
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, topicRef("notes")); err != nil {
			t.Fatalf("Unsubscribe: %v", err)
		}
		clock.Advance(time.Hour)
		if n := mustPruneMessages(t, s, clock.Now()); n != 2 {
			t.Fatalf("PruneMessages = %d, want 2", n)
		}
		if got := mustPruneTopics(t, s, clock.Now()); !slices.Equal(got, []string{"notes"}) {
			t.Fatalf("PruneTopics = %v, want notes", got)
		}

		// The topic comes back with a post, and alice reads it again.
		res := mustAppend(t, s, "notes-again", "bob/desk", topicRef("notes"))
		if res.Seq != 3 || !res.TopicCreated {
			t.Fatalf("the first message of the new topic = %+v, want seq 3 in a new topic", res)
		}
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		// The ack of what alice was handed from the old topic.
		if ackApplied(t, s, "alice", "laptop", topicRef("notes"), 2) {
			t.Fatal("the ack of a message of the removed topic was applied to the new one")
		}
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); !slices.Equal(ids, []string{"notes-again"}) {
			t.Fatalf("unread after the old ack = %v, want the new message", ids)
		}
	})

	t.Run("a log without a message leaves nothing behind", func(t *testing.T) {
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		if _, _, err := s.EnsureTopic("empty", "alice/laptop"); err != nil {
			t.Fatalf("EnsureTopic: %v", err)
		}
		clock.Advance(time.Hour)
		if got := mustPruneTopics(t, s, clock.Now()); !slices.Equal(got, []string{"empty"}) {
			t.Fatalf("PruneTopics = %v, want empty", got)
		}
		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		if n := countRows(t, s, "retired_logs"); n != 0 {
			t.Fatalf("retired_logs holds %d row(s), want none for logs that never held a message", n)
		}
	})
}

// TestStaleAck: after a cursor was placed below the head, the ack of a
// delivery from before the placement must not move it forward again. It does
// not count until the replay has handed the session the message it names.
func TestStaleAck(t *testing.T) {
	notes := topicRef("notes")
	// seed makes alice/laptop read notes, which holds five messages of bob:
	// she acked three, was handed the other two and has not acked them.
	seed := func(t *testing.T) *Store {
		t.Helper()
		s := openTemp(t)
		for _, name := range []string{"laptop", "old"} {
			mustSession(t, s, "alice", name)
		}
		mustSession(t, s, "bob", "desk")
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		postN(t, s, "bob/desk", "notes", 5)
		mustAck(t, s, "alice", "laptop", notes, 3)
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 2 {
			t.Fatalf("unread = %v, want the last two messages", ids)
		}
		return s
	}

	t.Run("a rewind to the start", func(t *testing.T) {
		s := seed(t)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{Mode: FromStart})
		if !replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("no replay is under way after the rewind")
		}
		// The ack of the two messages handed before the rewind arrives.
		for _, seq := range []int64{5, 4, 1} {
			if ackApplied(t, s, "alice", "laptop", notes, seq) {
				t.Fatalf("the ack of seq %d from before the rewind was applied", seq)
			}
		}
		if got := mustCursor(t, s, "alice", "laptop", notes); got != 0 {
			t.Fatalf("cursor = %d, want 0: the whole topic is to be read again", got)
		}
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 5 {
			t.Fatalf("unread = %v, want all five messages", ids)
		}

		// The replay hands out two messages: their acks count, later ones
		// still do not.
		mustHanded(t, s, "alice", "laptop", notes, 1, 2)
		if !ackApplied(t, s, "alice", "laptop", notes, 2) {
			t.Fatal("the ack of a replayed message was not applied")
		}
		if ackApplied(t, s, "alice", "laptop", notes, 5) {
			t.Fatal("an ack beyond what the replay handed out was applied")
		}
		if got := mustCursor(t, s, "alice", "laptop", notes); got != 2 {
			t.Fatalf("cursor = %d, want 2", got)
		}

		// With the last message handed out the replay is over.
		mustHanded(t, s, "alice", "laptop", notes, 3, 4, 5)
		if replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("the replay is still under way after it was handed out in full")
		}
		if n := countRows(t, s, "replays"); n != 0 {
			t.Fatalf("replays holds %d row(s), want none", n)
		}
		if !ackApplied(t, s, "alice", "laptop", notes, 5) {
			t.Fatal("the ack of the last replayed message was not applied")
		}
	})

	positions := []struct {
		name string
		from From
		// cursor is where the placement puts the cursor; a cursor at the
		// head replays nothing.
		cursor int64
	}{
		{"seq", From{Mode: FromSeq, Seq: 2}, 2},
		{"seq 0", From{Mode: FromSeq}, 0},
		{"another session's cursor", From{Mode: FromSession, Session: "old"}, 0},
		{"end", From{Mode: FromEnd}, 5},
		{"seq at the head", From{Mode: FromSeq, Seq: 5}, 5},
	}
	for _, tc := range positions {
		t.Run("placed at "+tc.name, func(t *testing.T) {
			s := seed(t)
			sub := mustSubscribe(t, s, "alice", "laptop", "notes", tc.from)
			if sub.Cursor != tc.cursor {
				t.Fatalf("cursor after the placement = %d, want %d", sub.Cursor, tc.cursor)
			}
			if got, want := replaying(t, s, "alice", "laptop", notes), tc.cursor < 5; got != want {
				t.Fatalf("replay under way = %v, want %v", got, want)
			}
			ackApplied(t, s, "alice", "laptop", notes, 5)
			if got := mustCursor(t, s, "alice", "laptop", notes); got != tc.cursor {
				t.Fatalf("cursor after the ack from before the placement = %d, want %d", got, tc.cursor)
			}
		})
	}

	t.Run("a subscription that is made again", func(t *testing.T) {
		s := seed(t)
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatalf("Unsubscribe: %v", err)
		}
		if ackApplied(t, s, "alice", "laptop", notes, 5) {
			t.Fatal("an ack was applied to a log the session does not read")
		}
		// A new subscription reads the topic from the start.
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		if ackApplied(t, s, "alice", "laptop", notes, 5) {
			t.Fatal("the ack from the earlier subscription was applied to the new one")
		}
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); len(ids) != 5 {
			t.Fatalf("unread = %v, want all five messages", ids)
		}
	})

	t.Run("a subscribe without a position starts no replay", func(t *testing.T) {
		s := seed(t)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		if replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("a subscribe that moved no cursor started a replay")
		}
		if !ackApplied(t, s, "alice", "laptop", notes, 5) {
			t.Fatal("the ack was not applied although the cursor was never placed again")
		}
	})

	t.Run("a message handed out ahead of the replay", func(t *testing.T) {
		s := seed(t)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{Mode: FromStart})
		postN(t, s, "bob/desk", "notes", 1)
		// A pull that pages with a floor from before the rewind returns seq
		// 6 alone. Its ack would cover the five messages of the replay, so
		// it does not count, although seq 6 did not exist at the rewind.
		log := mustLog(t, s, notes)
		ids, _ := mustUnread(t, s, "alice", "laptop", 10, map[int64]int64{log.ID: 5})
		if !slices.Equal(ids, []string{"notes-6"}) {
			t.Fatalf("unread above the floor = %v, want notes-6", ids)
		}
		mustHanded(t, s, "alice", "laptop", notes, 6)
		if ackApplied(t, s, "alice", "laptop", notes, 6) {
			t.Fatal("the ack of a message handed out ahead of the replay was applied")
		}
		if got := mustCursor(t, s, "alice", "laptop", notes); got != 0 {
			t.Fatalf("cursor = %d, want 0", got)
		}
		// The replay itself comes to it.
		mustHanded(t, s, "alice", "laptop", notes, 1, 2, 3, 4, 5, 6)
		if !ackApplied(t, s, "alice", "laptop", notes, 6) {
			t.Fatal("the ack was not applied after the replay was handed out")
		}
		if replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("the replay is still under way after it was handed out in full")
		}
	})

	t.Run("the replay ends with the subscription and with the session", func(t *testing.T) {
		s := seed(t)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{Mode: FromStart})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatalf("Unsubscribe: %v", err)
		}
		if n := countRows(t, s, "replays"); n != 0 {
			t.Fatalf("replays holds %d row(s) after the unsubscribe, want none", n)
		}
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		if n := countRows(t, s, "replays"); n != 0 {
			t.Fatalf("replays holds %d row(s) after the session was deleted, want none", n)
		}
	})
}

// TestHanded: the mark of a replay moves in the order of the log and only
// over a gap that holds nothing the session would be handed.
func TestHanded(t *testing.T) {
	notes := topicRef("notes")
	open := func(t *testing.T) (*Store, *fakeClock) {
		t.Helper()
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		return s, clock
	}

	t.Run("a message beyond the start of the replay does not move the mark", func(t *testing.T) {
		s, _ := open(t)
		postN(t, s, "bob/desk", "notes", 5)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		// Seq 4 was read before the cursor was placed and goes out now.
		mustHanded(t, s, "alice", "laptop", notes, 4)
		if ackApplied(t, s, "alice", "laptop", notes, 4) {
			t.Fatal("the ack of a message beyond the start of the replay was applied")
		}
		mustHanded(t, s, "alice", "laptop", notes, 1, 2, 3, 4)
		if !ackApplied(t, s, "alice", "laptop", notes, 4) {
			t.Fatal("the ack was not applied after the replay came that far")
		}
	})

	t.Run("the session's own messages are no gap", func(t *testing.T) {
		s, _ := open(t)
		mustAppend(t, s, "notes-1", "bob/desk", notes)
		mustAppend(t, s, "notes-2", "alice/laptop", notes)
		mustAppend(t, s, "notes-3", "bob/desk", notes)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		mustHanded(t, s, "alice", "laptop", notes, 1, 3)
		if replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("the replay is still under way: the session's own message counted as a gap")
		}
	})

	t.Run("pruned messages are no gap", func(t *testing.T) {
		s, clock := open(t)
		postN(t, s, "bob/desk", "notes", 3)
		clock.Advance(time.Hour)
		if n := mustPruneMessages(t, s, clock.Now()); n != 3 {
			t.Fatalf("PruneMessages = %d, want 3", n)
		}
		postN(t, s, "bob/desk", "notes", 1)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); !slices.Equal(ids, []string{"notes-4"}) {
			t.Fatalf("unread = %v, want notes-4", ids)
		}
		mustHanded(t, s, "alice", "laptop", notes, 4)
		if !ackApplied(t, s, "alice", "laptop", notes, 4) {
			t.Fatal("the ack of the one message left was not applied")
		}
	})

	t.Run("a run is handed at once", func(t *testing.T) {
		s, _ := open(t)
		postN(t, s, "bob/desk", "notes", 5)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		key, log := SessionKey{"alice", "laptop"}, mustLog(t, s, notes)
		// A page that starts beyond the start of the replay moves nothing.
		if err := s.Handed(key, log.ID, 3, 4); err != nil {
			t.Fatalf("Handed(3 to 4): %v", err)
		}
		if ackApplied(t, s, "alice", "laptop", notes, 3) {
			t.Fatal("the ack of a run beyond the start of the replay was applied")
		}
		if err := s.Handed(key, log.ID, 1, 3); err != nil {
			t.Fatalf("Handed(1 to 3): %v", err)
		}
		if !ackApplied(t, s, "alice", "laptop", notes, 3) || ackApplied(t, s, "alice", "laptop", notes, 4) {
			t.Fatal("after the run 1 to 3 the acks up to 3 count and no other, want exactly that")
		}
		if err := s.Handed(key, log.ID, 4, 5); err != nil {
			t.Fatalf("Handed(4 to 5): %v", err)
		}
		if replaying(t, s, "alice", "laptop", notes) {
			t.Fatal("the replay is still under way after its last run")
		}
		if err := s.Handed(key, log.ID, 5, 4); err == nil {
			t.Fatal("Handed with an empty range: want an error, got nil")
		}
	})

	t.Run("nothing happens without a replay", func(t *testing.T) {
		s, _ := open(t)
		mustSubscribe(t, s, "alice", "laptop", "notes", From{})
		postN(t, s, "bob/desk", "notes", 2)
		if set, err := s.Replays(SessionKey{"alice", "laptop"}); err != nil || set != nil {
			t.Fatalf("Replays = (%v, %v), want none", set, err)
		}
		mustHanded(t, s, "alice", "laptop", notes, 2, 1)
		if n := countRows(t, s, "replays"); n != 0 {
			t.Fatalf("Handed created %d replay row(s)", n)
		}
		if !ackApplied(t, s, "alice", "laptop", notes, 2) {
			t.Fatal("an ack was not applied although no replay is under way")
		}
	})
}

// TestOpenAddsTables: a database at version 2 that was created before the
// replay and retired-log tables existed gets them when it is opened, and
// nothing in it changes.
func TestOpenAddsTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "older.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	postN(t, s, "bob/desk", "notes", 2)
	for _, table := range []string{"replays", "retired_logs", "webhooks", "placements", "oauth_clients", "oauth_codes", "oauth_grants", "oauth_tokens", "oidc_groups_seen", "oidc_refresh", "oidc_released"} {
		if _, err := s.db.Exec(`DROP TABLE ` + table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatalf("Open of the older database: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for _, table := range []string{"replays", "retired_logs", "webhooks", "placements", "oauth_clients", "oauth_codes", "oauth_grants", "oauth_tokens", "oidc_groups_seen", "oidc_refresh", "oidc_released"} {
		if n := countRows(t, s, table); n != 0 {
			t.Fatalf("%s holds %d row(s) in a database that just got it", table, n)
		}
	}
	// What needs the tables works, and the data is where it was.
	mustSubscribe(t, s, "alice", "laptop", "notes", From{})
	if ids, _ := mustUnread(t, s, "alice", "laptop", 10, nil); !slices.Equal(ids, []string{"notes-1", "notes-2"}) {
		t.Fatalf("unread = %v, want the two messages", ids)
	}
	if _, err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
}
