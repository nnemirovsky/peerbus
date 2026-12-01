package adapter

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// cursorMoves are the ways a host moves the cursor of the topic t1: the tools
// it calls, in order, each with its arguments. again is how many of the two
// messages of t1 the session reads again afterwards.
var cursorMoves = []struct {
	name  string
	tools []string
	calls []map[string]any
	again int
}{
	{
		name:  "subscribe from start",
		tools: []string{"bus_subscribe"},
		calls: []map[string]any{{"topic": "t1", "from": "start"}},
		again: 2,
	},
	{
		name:  "subscribe from a seq",
		tools: []string{"bus_subscribe"},
		calls: []map[string]any{{"topic": "t1", "from": "seq:1"}},
		again: 1,
	},
	{
		name:  "subscribe from end",
		tools: []string{"bus_subscribe"},
		calls: []map[string]any{{"topic": "t1", "from": "end"}},
		again: 0,
	},
	{
		name:  "unsubscribe",
		tools: []string{"bus_unsubscribe"},
		calls: []map[string]any{{"topic": "t1"}},
		again: 0,
	},
	{
		name:  "unsubscribe and subscribe again",
		tools: []string{"bus_unsubscribe", "bus_subscribe"},
		calls: []map[string]any{{"topic": "t1"}, {"topic": "t1"}},
		again: 2,
	},
}

// batchOfThreeLogs gives bob/work a batch that spans three logs: two
// messages in each of the topics t1 and t2 and one direct message.
func batchOfThreeLogs(t testing.TB, b *brokertest.Broker, bob *host) {
	t.Helper()
	for _, topic := range []string{"t1", "t2"} {
		bob.MustCall("bus_subscribe", map[string]any{"topic": topic})
		postN(t, b, topic, 2)
	}
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "a note", nil)
}

// count returns how many of msgs are of the topic, or direct for "".
func count(msgs []drained, topic string) int {
	n := 0
	for _, m := range msgs {
		if m.Topic == topic && (topic != "" || m.Kind == string(wire.KindDirect)) {
			n++
		}
	}
	return n
}

// TestGeneric_CursorMoveAcksNothing: a host that moves a cursor while it works
// through a batch has not come back for more, so the call acks nothing of the
// batch, in no log. When the host dies after the call, the next start returns
// what the batch held in the other logs, and of the moved topic what the new
// cursor asks for.
func TestGeneric_CursorMoveAcksNothing(t *testing.T) {
	for _, tc := range cursorMoves {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			bob := startGeneric(t, b, "bob", "work")
			batchOfThreeLogs(t, b, bob)
			if got := bob.drain(); len(got) != 5 {
				t.Fatalf("drain = %d messages, want 5", len(got))
			}

			for i, tool := range tc.tools {
				bob.MustCall(tool, tc.calls[i])
			}
			if c := b.Cursor("bob", "work", topicLog("t2")); c != 0 {
				t.Errorf("cursor of t2 = %d after the cursor of t1 was moved, want 0: the batch was acked before the host came back for more", c)
			}
			if c := b.Cursor("bob", "work", inboxLog("bob/work")); c != 0 {
				t.Errorf("cursor of the inbox = %d after the cursor of t1 was moved, want 0", c)
			}

			bob.stop() // the host dies in the middle of the batch
			revived := startGeneric(t, b, "bob", "work")
			again := revived.drain()
			if n := count(again, "t2"); n != 2 {
				t.Errorf("the next start returned %d messages of t2, want the 2 of the batch again", n)
			}
			if n := count(again, ""); n != 1 {
				t.Errorf("the next start returned %d direct messages, want the one of the batch again", n)
			}
			if n := count(again, "t1"); n != tc.again {
				t.Errorf("the next start returned %d messages of t1, want %d", n, tc.again)
			}
		})
	}
}

// TestGeneric_CursorMoveIsHonouredWithTheBatchPending: the ack of the batch
// the adapter holds goes out with the drain after the cursor was moved. It
// must not move the cursor of the topic past what the move asked for, and the
// seen-id cache must not swallow the replay; the rest of the batch is acked as
// ever.
func TestGeneric_CursorMoveIsHonouredWithTheBatchPending(t *testing.T) {
	for _, tc := range cursorMoves {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			bob := startGeneric(t, b, "bob", "work")
			batchOfThreeLogs(t, b, bob)
			if got := bob.drain(); len(got) != 5 {
				t.Fatalf("drain = %d messages, want 5", len(got))
			}
			for i, tool := range tc.tools {
				bob.MustCall(tool, tc.calls[i])
			}

			got := bob.drain()
			if len(got) != tc.again || count(got, "t1") != tc.again {
				t.Fatalf("drain after the move = %+v, want %d message(s) of t1 and nothing else", got, tc.again)
			}
			if tc.again == 1 && !strings.Contains(got[0].Text, "| message 002") {
				t.Fatalf("drain after the move to seq 1 = %q, want message 002", got[0].Text)
			}
			if c := b.Cursor("bob", "work", topicLog("t2")); c != 2 {
				t.Fatalf("cursor of t2 = %d after the next drain, want 2", c)
			}
			if got := bob.drain(); len(got) != 0 {
				t.Fatalf("the drain after the replay = %+v, want nothing", got)
			}
			if n := b.Unread("bob", "work"); n != 0 {
				t.Fatalf("%d record(s) unread at the end, want none", n)
			}
		})
	}
}

// TestGeneric_CursorMoveIsHonouredWhenTheOldAckFails: the ack of the batch
// from before the move fails with the next drain and the pull behind it
// works. The broker hands the replay out, and the adapter must return it: the
// ids of the old batch are still in the seen-id cache, and a replay that is
// dropped there as a redelivery is acked by the drain after.
func TestGeneric_CursorMoveIsHonouredWhenTheOldAckFails(t *testing.T) {
	for _, tc := range cursorMoves {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			proxy := newBrokenAcks(t, b)
			cfg := cfgFor(t, b, "bob", "work")
			cfg.Client.BaseURL = proxy.srv.URL
			bob := startHost(t, newGeneric, cfg)
			bob.Handshake()
			batchOfThreeLogs(t, b, bob)
			if got := bob.drain(); len(got) != 5 {
				t.Fatalf("drain = %d messages, want 5", len(got))
			}
			// The move itself sends no ack, so it works while acks fail.
			proxy.fail.Store(true)
			for i, tool := range tc.tools {
				bob.MustCall(tool, tc.calls[i])
			}
			got := bob.drain()
			if len(got) != tc.again || count(got, "t1") != tc.again {
				t.Fatalf("drain with a failing ack after the move = %+v, want %d message(s) of t1 and nothing else", got, tc.again)
			}
			proxy.fail.Store(false)
			if got := bob.drain(); len(got) != 0 {
				t.Fatalf("the drain after the replay = %+v, want nothing", got)
			}
			if n := b.Unread("bob", "work"); n != 0 {
				t.Fatalf("%d record(s) unread at the end, want none", n)
			}
		})
	}
}

// TestGeneric_CursorMoveWhoseAnswerIsLost: the broker moved the cursor and
// its answer did not arrive, so the host got a tool error. The adapter cannot
// know which it was and takes the cursor as moved: the replay is returned
// also when the ack of the old batch then fails.
func TestGeneric_CursorMoveWhoseAnswerIsLost(t *testing.T) {
	b := brokertest.New(t)
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	var loseSubscribe, failAcks atomic.Bool
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case failAcks.Load() && r.URL.Path == wire.PathAck:
			http.Error(w, "refused by the test", http.StatusBadGateway)
		case loseSubscribe.Load() && r.URL.Path == wire.PathSubscribe:
			// the broker does what it is asked and the answer is thrown away
			proxy.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(w, "the answer was lost", http.StatusBadGateway)
		default:
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = srv.URL
	bob := startHost(t, newGeneric, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d messages, want 2", len(got))
	}

	loseSubscribe.Store(true)
	if r := bob.Call("bus_subscribe", map[string]any{"topic": "t1", "from": "start"}); !r.IsError {
		t.Fatalf("the subscribe whose answer was lost succeeded: %s", r.Text)
	}
	loseSubscribe.Store(false)

	failAcks.Store(true)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain after the rewind = %+v, want the 2 messages again", got)
	}
	failAcks.Store(false)
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("the drain after the replay = %+v, want nothing", got)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d at the end, want 2", c)
	}
}

// TestGeneric_DrainWithdrawnAfterACursorMoveComesAgain: the host withdraws a
// bus_drain after its answer went out and after it has moved a cursor. A
// cursor move is not the host coming back for more: the batch is still the
// one that can be taken back, and it comes again.
func TestGeneric_DrainWithdrawnAfterACursorMoveComesAgain(t *testing.T) {
	for _, tc := range cursorMoves {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			var mode *genericMode
			bob := startHost(t, captureGeneric(&mode), cfgFor(t, b, "bob", "work"))
			bob.Handshake()
			batchOfThreeLogs(t, b, bob)

			bob.Send(drainRequest("late"))
			// The calls keep their order, so the answer to the drain is out
			// when the moves are answered.
			for i, tool := range tc.tools {
				bob.MustCall(tool, tc.calls[i])
			}
			bob.Send(cancelRequest("late"))
			// A notification is read before the request behind it is.
			bob.MustCall("bus_peers", map[string]any{})
			if acks, ids, seen := pendingOf(mode); acks+ids+seen != 0 {
				t.Fatalf("after the drain was withdrawn: %d acks and %d ids pending, %d ids seen; want none", acks, ids, seen)
			}

			got := bob.drain()
			if count(got, "t2") != 2 || count(got, "") != 1 || count(got, "t1") != tc.again {
				t.Fatalf("the drain after the withdrawn one = %+v, want the 2 of t2, the direct message and %d of t1", got, tc.again)
			}
			if got := bob.drain(); len(got) != 0 {
				t.Fatalf("the next drain returned %d messages, want 0", len(got))
			}
			if n := b.Unread("bob", "work"); n != 0 {
				t.Fatalf("%d record(s) unread at the end, want none", n)
			}
		})
	}
}

// TestGeneric_RefusedCursorMoveChangesNothing: a cursor move the broker
// refused moved nothing, so the batch from before is neither returned again
// nor left unacked.
func TestGeneric_RefusedCursorMoveChangesNothing(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d messages, want 2", len(got))
	}

	if r := bob.Call("bus_subscribe", map[string]any{"topic": "t1", "from": "session:nowhere"}); !r.IsError {
		t.Fatalf("subscribe from a session that does not exist succeeded: %s", r.Text)
	}
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("drain after the refused move = %+v, want nothing: the cursor did not move", got)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d, want 2: the ack of the batch goes out as ever", c)
	}
}
