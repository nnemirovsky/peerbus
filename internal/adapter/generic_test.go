package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// topicLog is the log ref of a topic.
func topicLog(name string) wire.LogRef { return wire.LogRef{Kind: wire.KindTopic, Name: name} }

// captureGeneric is a constructor that remembers the mode it built, so a
// test can look at the seen-id cache.
func captureGeneric(into **genericMode) Constructor {
	return func(cfg Config) (Mode, error) {
		m, err := newGeneric(cfg)
		if err != nil {
			return nil, err
		}
		*into = m.(*genericMode)
		return m, nil
	}
}

// postN posts n numbered messages to a topic as alice.
func postN(t testing.TB, b *brokertest.Broker, topic string, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		post(t, b, "alice", "src", topic, map[string]any{"text": fmt.Sprintf("message %03d", i)})
	}
}

// TestGeneric_DrainReturnsEachMessageOnce: repeated drains return a message
// once, in order, and a message that arrives later comes with the next drain.
func TestGeneric_DrainReturnsEachMessageOnce(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 3)

	first := bob.drain()
	if len(first) != 3 {
		t.Fatalf("first drain = %d messages, want 3", len(first))
	}
	for i := 0; i < 2; i++ {
		if got := bob.drain(); len(got) != 0 {
			t.Fatalf("drain %d after the first returned %d message(s) that were already returned", i+2, len(got))
		}
	}
	postN(t, b, "t1", 1)
	if got := bob.drain(); len(got) != 1 || got[0].ID == first[0].ID {
		t.Fatalf("drain after a new message = %+v, want just the new one", got)
	}
}

// TestGeneric_ManyPagesInOneDrain: more unread messages than one page holds
// come back in a single drain, whether the page ends on the record limit or
// on the broker's byte budget.
func TestGeneric_ManyPagesInOneDrain(t *testing.T) {
	tests := []struct {
		name string
		n    int
		opts []brokertest.Option
	}{
		{"record limit", 250, nil},
		{"byte budget", 12, []brokertest.Option{brokertest.WithPageBytes(700)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := append([]brokertest.Option{brokertest.WithConfig(func(c *broker.Config) { c.RateLimit = -1 })}, tc.opts...)
			b := brokertest.New(t, opts...)
			bob := startGeneric(t, b, "bob", "work")
			bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", tc.n)

			got := bob.drain()
			if len(got) != tc.n {
				t.Fatalf("drain returned %d messages, want %d", len(got), tc.n)
			}
			seen := map[string]bool{}
			for i, m := range got {
				if seen[m.ID] {
					t.Fatalf("message %s returned twice", m.ID)
				}
				seen[m.ID] = true
				if want := fmt.Sprintf("| message %03d", i+1); !strings.Contains(m.Text, want) {
					t.Fatalf("message %d is %q, want %q (order)", i, m.Text, want)
				}
			}
			if again := bob.drain(); len(again) != 0 {
				t.Fatalf("second drain returned %d messages, want 0", len(again))
			}
			if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != int64(tc.n) {
				t.Fatalf("cursor = %d after the second drain, want %d", c, tc.n)
			}
		})
	}
}

// TestGeneric_FailedAckLosesNothingAndRepeatsNothing: a drain whose ack of
// the previous batch fails still returns its messages, and the batch is
// neither lost nor returned a second time.
func TestGeneric_FailedAckLosesNothingAndRepeatsNothing(t *testing.T) {
	b := brokertest.New(t)
	proxy := newBrokenAcks(t, b)
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	var mode *genericMode
	bob := startHost(t, captureGeneric(&mode), cfg)
	bob.handshake()
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)

	first := bob.drain()
	if len(first) != 2 {
		t.Fatalf("first drain = %d messages, want 2", len(first))
	}

	proxy.fail.Store(true)
	postN(t, b, "t1", 1) // message 001 again, with new ids
	second := bob.drain()
	if len(second) != 1 {
		t.Fatalf("drain with a failing ack = %d messages, want only the new one: %+v", len(second), second)
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d while acks fail, want 0", c)
	}
	if third := bob.drain(); len(third) != 0 {
		t.Fatalf("drain with a failing ack returned %d messages again", len(third))
	}

	proxy.fail.Store(false)
	if last := bob.drain(); len(last) != 0 {
		t.Fatalf("drain after the ack recovered returned %d messages again", len(last))
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d after the ack recovered, want 3", c)
	}
	if n := mode.bus.rcv.Dedupe.Len(); n != 0 {
		t.Fatalf("seen-id cache holds %d ids after a confirmed ack, want 0", n)
	}
}

// TestGeneric_AckComesWithTheNextDrainOrShutdown: a batch is acked by the next
// drain or by a clean shutdown, not before.
func TestGeneric_AckComesWithTheNextDrainOrShutdown(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)

	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d messages, want 2", len(got))
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d right after a drain, want 0 (the ack is deferred)", c)
	}
	bob.drain()
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d after the next drain, want 2", c)
	}

	postN(t, b, "t1", 1)
	if got := bob.drain(); len(got) != 1 {
		t.Fatalf("drain = %d messages, want 1", len(got))
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d before shutdown, want 2", c)
	}
	if err := bob.closeStdin(); err != nil {
		t.Fatalf("Run after a clean end of input: %v", err)
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d after a clean shutdown, want 3 (flushed)", c)
	}
}

// TestGeneric_CrashRedelivers: an adapter that died without a shutdown never
// acked its last batch, so a new adapter on the session gets it again.
func TestGeneric_CrashRedelivers(t *testing.T) {
	b := brokertest.New(t)
	cfg := cfgFor(t, b, "bob", "work")
	m, err := newGeneric(cfg)
	if err != nil {
		t.Fatal(err)
	}
	crashed := m.(*genericMode)
	ctx := context.Background()
	if _, err := cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "work"}); err != nil {
		t.Fatal(err)
	}
	if err := crashed.bus.Subscribe(ctx, "t1", ""); err != nil {
		t.Fatal(err)
	}
	postN(t, b, "t1", 2)
	first, err := crashed.bus.Drain(ctx)
	if err != nil || len(first) != 2 {
		t.Fatalf("drain = %d messages, %v; want 2", len(first), err)
	}
	// the process is gone: no flush

	revived := startGeneric(t, b, "bob", "work")
	if got := revived.drain(); len(got) != 2 {
		t.Fatalf("the new adapter drained %d messages, want the 2 that were never acked", len(got))
	}
}

// TestGeneric_DrainDropsTamperedMessage: a message whose signature does not
// verify is not returned, and the ones behind it still are.
func TestGeneric_DrainDropsTamperedMessage(t *testing.T) {
	b := brokertest.New(t)
	bob := startHost(t, newGeneric, withSecret(t, cfgFor(t, b, "bob", "work"), testSecret))
	bob.handshake()
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})

	forger, err := newSigner(otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "forged", forger)
	good, err := newSigner(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "genuine", good)

	got := bob.drain()
	if len(got) != 1 || got[0].Tier != "signed" || !strings.Contains(got[0].Text, "| genuine") {
		t.Fatalf("drain = %+v, want only the genuine signed message", got)
	}
	bob.drain() // acks the batch, the dropped record included
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d, want 2: the dropped record is acked like a consumed one", c)
	}
	if again := bob.drain(); len(again) != 0 {
		t.Fatalf("the dropped message came back: %+v", again)
	}
}

// TestGeneric_SubscribeFromStartReturnsHistoryAgain: a subscribe with an
// explicit from rewinds, and the next drain returns the history again. The
// cases differ in what is still pending when the host subscribes.
func TestGeneric_SubscribeFromStartReturnsHistoryAgain(t *testing.T) {
	tests := []struct {
		name string
		// second drain before the subscribe: nothing is pending
		settle bool
	}{
		{"batch already acked", true},
		{"last batch still unacked", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			var mode *genericMode
			bob := startHost(t, captureGeneric(&mode), cfgFor(t, b, "bob", "work"))
			bob.handshake()
			bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", 3)
			if got := bob.drain(); len(got) != 3 {
				t.Fatalf("first drain = %d, want 3", len(got))
			}
			if tc.settle {
				bob.drain()
			}

			bob.mustCall("bus_subscribe", map[string]any{"topic": "t1", "from": "start"})
			if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
				t.Fatalf("cursor = %d after the rewind, want 0", c)
			}
			if n := mode.bus.rcv.Dedupe.Len(); n != 0 {
				t.Fatalf("seen-id cache holds %d ids after the flush, want 0", n)
			}
			got := bob.drain()
			if len(got) != 3 {
				t.Fatalf("drain after the rewind = %d messages, want the whole history (3)", len(got))
			}
			bob.drain()
			if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 3 {
				t.Fatalf("cursor = %d at the end, want the head (3)", c)
			}
		})
	}
}

// TestGeneric_UnsubscribeThenSubscribeStartsOver: after an unsubscribe a new
// subscription replays the topic, with the pending batch flushed first.
func TestGeneric_UnsubscribeThenSubscribeStartsOver(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d, want 2", len(got))
	}

	bob.mustCall("bus_unsubscribe", map[string]any{"topic": "t1"})
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain after resubscribing = %d messages, want the history (2)", len(got))
	}
}

// TestGeneric_FailedFlushBlocksTheCursorMove: when the pending batch cannot be
// acked, a subscribe with from fails and the cursor stays where it is.
func TestGeneric_FailedFlushBlocksTheCursorMove(t *testing.T) {
	b := brokertest.New(t)
	proxy := newBrokenAcks(t, b)
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	bob := startHost(t, newGeneric, cfg)
	bob.handshake()
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d, want 2", len(got))
	}

	proxy.fail.Store(true)
	if r := bob.call("bus_subscribe", map[string]any{"topic": "t1", "from": "end"}); !r.IsError {
		t.Fatalf("subscribe with from succeeded although the flush failed: %s", r.Text)
	}
	if r := bob.call("bus_unsubscribe", map[string]any{"topic": "t1"}); !r.IsError {
		t.Fatalf("unsubscribe succeeded although the flush failed: %s", r.Text)
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d, want 0: the broker must not have been called", c)
	}

	proxy.fail.Store(false)
	bob.mustCall("bus_subscribe", map[string]any{"topic": "t1", "from": "end"})
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d once the flush works, want 2", c)
	}
}

// blockedReader is a stdin that never delivers a byte and is not a Closer, as
// the pipe of a host that keeps it open.
type blockedReader struct {
	release chan struct{}
	once    sync.Once
}

func (r *blockedReader) Read([]byte) (int, error) {
	<-r.release
	return 0, errors.New("released")
}

func (r *blockedReader) unblock() { r.once.Do(func() { close(r.release) }) }

// TestGeneric_StdinOpenEndsWhenContextIsCancelled: Run returns as soon as its
// context ends, while the read of stdin is still blocked, and the pending acks
// were flushed on the way out.
func TestGeneric_StdinOpenEndsWhenContextIsCancelled(t *testing.T) {
	b := brokertest.New(t)
	post(t, b, "alice", "src", "t1", "one")
	cfg := cfgFor(t, b, "bob", "work")
	in := &blockedReader{release: make(chan struct{})}
	t.Cleanup(in.unblock)
	pr, pw := io.Pipe()
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	t.Cleanup(func() { _ = pw.Close() })
	cfg.Stdin, cfg.Stdout = in, pw
	var mode *genericMode
	m, err := captureGeneric(&mode)(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// the batch a previous drain returned and did not ack yet
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "work"}); err != nil {
		t.Fatal(err)
	}
	if err := mode.bus.Subscribe(ctx, "t1", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := mode.bus.Drain(ctx); err != nil || len(got) != 1 {
		t.Fatalf("drain = %d messages, %v; want 1", len(got), err)
	}

	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	cancel() // Run flushes on every way out, however far it had got
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("Run did not return after its context was cancelled with stdin open")
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 1 {
		t.Fatalf("cursor = %d after the cancelled Run, want 1 (flushed)", c)
	}
}
