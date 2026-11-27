package broker

import (
	"slices"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// TestAck_InboxMadeAgain: a client holds the ack of a direct message it was
// handed, the session is deleted and ensured again, and a new direct message
// arrives before the ack is sent. The ack names the inbox and a seq; it must
// not reach the message of the new inbox, which nobody has read.
func TestAck_InboxMadeAgain(t *testing.T) {
	tb := twoPeers(t)
	inbox := inboxLog("alice/laptop")
	first := tb.sendDirect(t, "bob", "desk", "alice/laptop", "to the first session")
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{first.ID}) {
		t.Fatalf("unread = %v, want the first message", got)
	}

	decodeReply[wire.Empty](t, tb.post(t, wire.PathSessionDelete, tb.token(t, "alice"), wire.SessionRequest{Session: "laptop"}))
	tb.ensureSession(t, "alice", "laptop")
	second := tb.sendDirect(t, "bob", "desk", "alice/laptop", "to the second session")
	if second.Seq <= first.Seq {
		t.Errorf("the new inbox gave seq %d to its first message, want one above %d: a seq of this inbox would name two messages",
			second.Seq, first.Seq)
	}

	// The ack of what the first session was handed.
	tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: inbox, Seq: first.Seq})
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{second.ID}) {
		t.Fatalf("unread after the old ack = %v, want the message of the new inbox %s", got, second.ID)
	}
	// Its own ack works as ever.
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: inbox, Seq: second.Seq}); n != 1 {
		t.Errorf("acked = %d, want 1", n)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Errorf("unread after the ack of the new message = %v, want nothing", got)
	}
}

// staleAckFixture is a broker where alice/laptop reads the topic, has acked
// three messages of five and was handed the other two by a pull, without
// acking them: that ack is still to come.
func staleAckFixture(t *testing.T) (tb *testBroker, ids []string) {
	t.Helper()
	tb = twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	ids = tb.appendMessages(t, topicLog(topicName), "bob/desk", 5)
	pulled := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})
	if !slices.Equal(idsOf(pulled.Messages), ids) {
		t.Fatalf("pull = %v, want %v", idsOf(pulled.Messages), ids)
	}
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topicLog(topicName), Seq: 3}); n != 1 {
		t.Fatalf("acked = %d, want 1", n)
	}
	return tb, ids
}

// TestAck_AfterARewind: an ack that was on its way when the cursor was moved
// back arrives after the rewind. Applied, it would put the cursor forward
// again and the replay the rewind asked for would never be delivered.
func TestAck_AfterARewind(t *testing.T) {
	tb, ids := staleAckFixture(t)
	topic := topicLog(topicName)

	if sub := tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart); sub.Cursor != 0 || sub.Unread != 5 {
		t.Fatalf("subscription after the rewind = %+v, want cursor 0 and five unread", sub)
	}
	acksBefore := len(eventsOf(tb.auditEvents(t), auditAck))
	// The ack of the two records handed before the rewind.
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 0 {
		t.Errorf("acked = %d, want 0: the ack is one for a delivery from before the rewind", n)
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topic); cursor != 0 {
		t.Fatalf("cursor after the late ack = %d, want 0", cursor)
	}
	if got := len(eventsOf(tb.auditEvents(t), auditAck)); got != acksBefore {
		t.Errorf("an ack that was not applied wrote %d audit row(s)", got-acksBefore)
	}

	// The replay is delivered, and the ack of a replayed record counts.
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, ids) {
		t.Fatalf("unread after the late ack = %v, want the whole topic %v", got, ids)
	}
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 1 {
		t.Errorf("acked after the replay was pulled = %d, want 1", n)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Errorf("unread after the ack of the replay = %v, want nothing", got)
	}
}

// TestAck_AfterARewind_PartOfTheReplay: a pull hands out the start of the
// replay only. The ack counts as far as the replay has come and no further.
func TestAck_AfterARewind_PartOfTheReplay(t *testing.T) {
	tb, ids := staleAckFixture(t)
	topic := topicLog(topicName)
	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)

	page := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: 2})
	if !slices.Equal(idsOf(page.Messages), ids[:2]) || !page.More {
		t.Fatalf("first page of the replay = %v (more %v), want %v and more", idsOf(page.Messages), page.More, ids[:2])
	}
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 0 {
		t.Errorf("the ack from before the rewind: acked = %d, want 0", n)
	}
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 2}); n != 1 {
		t.Errorf("the ack of the page: acked = %d, want 1", n)
	}
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, ids[2:]) {
		t.Fatalf("unread = %v, want the rest of the replay %v", got, ids[2:])
	}
}

// TestStream_ReplayAfterALateAck: the same on an event stream. The session
// attaches after the rewind and after the late ack, and its stream has to
// deliver the whole topic; the ack of a replayed record counts as soon as the
// record was written.
func TestStream_ReplayAfterALateAck(t *testing.T) {
	tb, ids := staleAckFixture(t)
	topic := topicLog(topicName)
	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 0 {
		t.Errorf("the ack from before the rewind: acked = %d, want 0", n)
	}

	st := tb.attachAs(t, "alice", "laptop")
	st.expect(t, wire.EventHello)
	first := st.message(t)
	if first.ID != ids[0] {
		t.Fatalf("the stream starts with %s, want the first message of the topic %s", first.ID, ids[0])
	}
	// The record is out, so its ack is one of the replay.
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: first.Seq}); n != 1 {
		t.Errorf("the ack of the first replayed record: acked = %d, want 1", n)
	}
	rest := st.messages(t, 4)
	if !slices.Equal(idsOf(rest), ids[1:]) {
		t.Fatalf("the stream went on with %v, want %v", idsOf(rest), ids[1:])
	}
	st.expect(t, wire.EventCaughtUp)
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 1 {
		t.Errorf("the ack of the last replayed record: acked = %d, want 1", n)
	}
	if replays, err := tb.store.Replays(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil || replays != nil {
		t.Errorf("Replays after the replay was delivered = %v, %v, want none", replays, err)
	}
}

// TestStream_RewindWhileAttached: a rewind on an attached session is replayed
// on its stream, and an ack from before the rewind that arrives when the
// replay is out counts like any other: by then the session was handed the
// record again.
func TestStream_RewindWhileAttached(t *testing.T) {
	tb, ids := staleAckFixture(t)
	topic := topicLog(topicName)
	st := tb.attachAs(t, "alice", "laptop")
	if got := st.backlog(t); !slices.Equal(idsOf(got), ids[3:]) {
		t.Fatalf("backlog = %v, want the two records that are not acked %v", idsOf(got), ids[3:])
	}

	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	if got := st.messages(t, 5); !slices.Equal(idsOf(got), ids) {
		t.Fatalf("the replay on the stream = %v, want %v", idsOf(got), ids)
	}
	if n := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topic, Seq: 5}); n != 1 {
		t.Errorf("acked = %d, want 1", n)
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topic); cursor != 5 {
		t.Errorf("cursor = %d, want 5", cursor)
	}
}
