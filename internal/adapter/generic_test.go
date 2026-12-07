package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/mcptest"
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
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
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
			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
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
			if c := b.Cursor("bob", "work", topicLog("t1")); c != int64(tc.n) {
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
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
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
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d while acks fail, want 0", c)
	}
	if third := bob.drain(); len(third) != 0 {
		t.Fatalf("drain with a failing ack returned %d messages again", len(third))
	}

	proxy.fail.Store(false)
	if last := bob.drain(); len(last) != 0 {
		t.Fatalf("drain after the ack recovered returned %d messages again", len(last))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d after the ack recovered, want 3", c)
	}
	if n := mode.bus.rcv.Dedupe.Len(); n != 0 {
		t.Fatalf("seen-id cache holds %d ids after a confirmed ack, want 0", n)
	}
	if n := len(mode.bus.pendingIDs); n != 0 {
		t.Fatalf("%d ids are still pending after a confirmed ack, want 0", n)
	}
}

// TestGeneric_AckComesWithTheNextDrainOnly: a batch is acked by the next
// drain, not before.
func TestGeneric_AckComesWithTheNextDrainOnly(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)

	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d messages, want 2", len(got))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d right after a drain, want 0 (the ack is deferred)", c)
	}
	bob.drain()
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("cursor = %d after the next drain, want 2", c)
	}
}

// TestGeneric_ShutdownAcksNothing: the adapter cannot tell a host that exits
// in good order from one that crashed in the middle of a batch: both close
// the pipe. So the end of the adapter acks nothing, whichever way it ends,
// and the next start returns the batch again. The host here drains once and
// goes away without coming back for more.
func TestGeneric_ShutdownAcksNothing(t *testing.T) {
	ends := map[string]func(t *testing.T, h *host){
		"the host closes stdin": func(t *testing.T, h *host) {
			if err := h.closeStdin(); err != nil {
				t.Fatalf("Run after the end of input: %v", err)
			}
		},
		"the adapter is told to stop": func(t *testing.T, h *host) {
			h.cancel()
			select {
			case err := <-h.done:
				h.done <- err
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Run = %v, want context.Canceled", err)
				}
			case <-time.After(testTimeout):
				t.Fatal("Run did not return")
			}
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			b := brokertest.New(t)
			bob := startGeneric(t, b, "bob", "work")
			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", 2)
			first := bob.drain()
			if len(first) != 2 {
				t.Fatalf("drain = %d messages, want 2", len(first))
			}

			end(t, bob)
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
				t.Fatalf("cursor = %d after the adapter ended, want 0: the batch was acked although the host never came back for more", c)
			}

			revived := startGeneric(t, b, "bob", "work")
			again := revived.drain()
			if len(again) != 2 || again[0].ID != first[0].ID || again[1].ID != first[1].ID {
				t.Fatalf("the next adapter drained %+v, want the same two messages again", again)
			}
		})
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
	if err := crashed.connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := crashed.bus.Subscribe(ctx, "t1", ""); err != nil {
		t.Fatal(err)
	}
	postN(t, b, "t1", 2)
	first, err := crashed.bus.Drain(ctx, 0)
	if err != nil || len(first.Messages) != 2 {
		t.Fatalf("drain = %d messages, %v; want 2", len(first.Messages), err)
	}
	// the process is gone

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
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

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
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 2 {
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
			bob.Handshake()
			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", 3)
			if got := bob.drain(); len(got) != 3 {
				t.Fatalf("first drain = %d, want 3", len(got))
			}
			if tc.settle {
				bob.drain()
			}

			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1", "from": "start"})
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
				t.Fatalf("cursor = %d after the rewind, want 0", c)
			}
			got := bob.drain()
			if len(got) != 3 {
				t.Fatalf("drain after the rewind = %d messages, want the whole history (3)", len(got))
			}
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
				t.Fatalf("cursor = %d after the drain of the replay, want 0: the ack from before the rewind must not count", c)
			}
			bob.drain()
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
				t.Fatalf("cursor = %d at the end, want the head (3)", c)
			}
			if acks, ids, seen := pendingOf(mode); acks+ids+seen != 0 {
				t.Fatalf("at the end: %d acks and %d ids pending, %d ids in the seen-id cache; want none", acks, ids, seen)
			}
		})
	}
}

// TestGeneric_UnsubscribeThenSubscribeStartsOver: after an unsubscribe a new
// subscription replays the topic, also when the batch from before is still
// unacked.
func TestGeneric_UnsubscribeThenSubscribeStartsOver(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain = %d, want 2", len(got))
	}

	bob.MustCall("bus_unsubscribe", map[string]any{"topic": "t1"})
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	if got := bob.drain(); len(got) != 2 {
		t.Fatalf("drain after resubscribing = %d messages, want the history (2)", len(got))
	}
}

// heldStdin is the stdin of a host that keeps the pipe open: it delivers what
// the test writes and then blocks in Read for good. It is not a Closer, so
// nothing but the context can end a server that reads it.
type heldStdin struct {
	lines chan []byte
	// idle gets the number of lines delivered so far each time a Read finds
	// nothing and blocks.
	idle chan int
	n    int
	once sync.Once
	done chan struct{}
}

func newHeldStdin(t testing.TB) *heldStdin {
	r := &heldStdin{lines: make(chan []byte, 16), idle: make(chan int, 64), done: make(chan struct{})}
	t.Cleanup(func() { r.once.Do(func() { close(r.done) }) })
	return r
}

// Read is called by one goroutine, the server's reader.
func (r *heldStdin) Read(p []byte) (int, error) {
	select {
	case l := <-r.lines:
		r.n++
		return copy(p, l), nil
	default:
	}
	r.idle <- r.n
	select {
	case l := <-r.lines:
		r.n++
		return copy(p, l), nil
	case <-r.done:
		return 0, errors.New("the test ended")
	}
}

// Write hands one line to the adapter.
func (r *heldStdin) Write(p []byte) (int, error) {
	r.lines <- append([]byte(nil), p...)
	return len(p), nil
}

// waitBlocked waits until the server has taken n lines and sits in a Read
// that will not return.
func (r *heldStdin) waitBlocked(t testing.TB, n int) {
	t.Helper()
	deadline := time.After(testTimeout)
	for {
		select {
		case got := <-r.idle:
			if got == n {
				return
			}
		case <-deadline:
			t.Fatalf("the adapter never went back to read stdin after %d lines", n)
		}
	}
}

// TestGeneric_StdinOpenEndsWhenContextIsCancelled: Run returns as soon as its
// context ends although the read of stdin is blocked and will stay so, as
// with a host that keeps the pipe open: a signal must end the adapter without
// waiting for that read. The context is cancelled only after a round trip has
// shown that the server is up, and after it went back into the read.
func TestGeneric_StdinOpenEndsWhenContextIsCancelled(t *testing.T) {
	b := brokertest.New(t)
	post(t, b, "alice", "src", "t1", "one")
	cfg := cfgFor(t, b, "bob", "work")
	in := newHeldStdin(t)
	outR, outW := io.Pipe()
	t.Cleanup(func() { _ = outW.Close() })
	cfg.Stdin, cfg.Stdout = in, outW
	m, err := newGeneric(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	h := mcptest.New(t, in, mcptest.Options{Timeout: testTimeout})
	go h.Follow(outR)
	h.Handshake()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	r := h.MustCall("bus_drain", map[string]any{})
	if !strings.Contains(r.Text, "| one") {
		t.Fatalf("drain = %s, want the one message", r.Text)
	}
	// initialize, initialized and two calls were read; the next read is the
	// one that never returns
	in.waitBlocked(t, 4)
	select {
	case err := <-done:
		t.Fatalf("Run returned %v before its context ended", err)
	default:
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("Run did not return after its context was cancelled with stdin open")
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d after the cancelled Run, want 0: a shutdown acks nothing", c)
	}
}

// TestGeneric_DrainIsBounded: a drain stops at its limit of records or of
// payload bytes, or at the limit the host passed when that is smaller, and
// says that more is waiting, so a first drain after subscribing to a busy
// topic does not return a whole retention window at once. Draining on
// returns the rest, each message once, in order.
func TestGeneric_DrainIsBounded(t *testing.T) {
	const total = 12
	tests := []struct {
		name string
		edit func(*Config)
		opts []brokertest.Option
		// limit is the limit argument of each bus_drain; 0 passes none
		limit int
		// perDrain is how many messages a drain that is cut short holds; 0
		// leaves it to the page size of the broker
		perDrain int
	}{
		{name: "records", edit: func(c *Config) { c.drainRecords = 5 }, perDrain: 5},
		{name: "the host's limit", edit: func(*Config) {}, limit: 5, perDrain: 5},
		{name: "a host limit above the adapter's", edit: func(c *Config) { c.drainRecords = 3 }, limit: 5, perDrain: 3},
		{
			// a page of the broker holds a few of these messages, and one
			// page is past the byte limit of the drain
			name: "bytes",
			edit: func(c *Config) { c.drainBytes = 300 },
			opts: []brokertest.Option{brokertest.WithPageBytes(700)},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t, tc.opts...)
			cfg := cfgFor(t, b, "bob", "work")
			tc.edit(&cfg)
			bob := startHost(t, newGeneric, cfg)
			bob.Handshake()
			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", total)

			seen, drains := 0, 0
			for more := true; more; drains++ {
				if drains > total {
					t.Fatal("the drains never came to an end")
				}
				var got []drained
				got, more = bob.drainLimit(tc.limit)
				if len(got) == 0 || (more && tc.perDrain > 0 && len(got) != tc.perDrain) {
					t.Fatalf("drain %d returned %d messages (more %v), want %d", drains+1, len(got), more, tc.perDrain)
				}
				for _, m := range got {
					seen++
					if want := fmt.Sprintf("| message %03d", seen); !strings.Contains(m.Text, want) {
						t.Fatalf("drain %d returned %q, want %q next (order, nothing twice)", drains+1, m.Text, want)
					}
				}
				if more == (seen == total) {
					t.Fatalf("drain %d: more = %v with %d of %d messages returned", drains+1, more, seen, total)
				}
			}
			if drains < 3 {
				t.Fatalf("%d messages came in %d drain(s), want the limit to cut them into at least 3", total, drains)
			}
			if got, more := bob.drainLimit(tc.limit); len(got) != 0 || more {
				t.Fatalf("a drain after the last = %d messages, more %v; want nothing", len(got), more)
			}
			if c := b.Cursor("bob", "work", topicLog("t1")); c != total {
				t.Fatalf("cursor = %d, want the head (%d)", c, total)
			}
		})
	}
}

// TestGeneric_PullFailure: a pull that fails on the first page is a tool
// error and loses nothing. One that fails after a page was read hands that
// page over: its records are pending already, so returning the error instead
// would let the next drain ack them without the host ever having seen them.
func TestGeneric_PullFailure(t *testing.T) {
	b := brokertest.New(t, brokertest.WithPageBytes(700)) // 2 messages per page
	var failPull atomic.Int32                             // fail the pull with this number, counted from 1
	var pulls atomic.Int32
	proxy := newFaultProxy(t, b, func(r *http.Request) bool {
		return r.URL.Path == wire.PathPull && pulls.Add(1) == failPull.Load()
	})
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	bob := startHost(t, newGeneric, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 6)

	// the first page fails: an error, nothing handed over, nothing pending
	failPull.Store(1)
	if r := bob.Call("bus_drain", map[string]any{}); !r.IsError || !strings.Contains(r.Text, "pull") {
		t.Fatalf("a drain whose first pull failed = %+v, want a tool error", r)
	}

	// the second page fails: page one is handed over, and more is waiting
	pulls.Store(0)
	failPull.Store(2)
	first, more := bob.drainMore()
	if len(first) == 0 || len(first) >= 6 || !more {
		t.Fatalf("a drain whose second pull failed = %d messages, more %v; want page one and more", len(first), more)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d after the partial drain, want 0", c)
	}

	// the next drain acks page one and returns the rest, nothing twice
	failPull.Store(0)
	rest, more := bob.drainMore()
	if len(first)+len(rest) != 6 || more {
		t.Fatalf("the next drain = %d messages after %d, more %v; want the rest of the 6", len(rest), len(first), more)
	}
	for i, m := range append(first, rest...) {
		if want := fmt.Sprintf("| message %03d", i+1); !strings.Contains(m.Text, want) {
			t.Fatalf("message %d is %q, want %q (each once, in order)", i, m.Text, want)
		}
	}
	bob.drain()
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 6 {
		t.Fatalf("cursor = %d at the end, want the head (6)", c)
	}
}

// TestGeneric_DropsDirectMessageForAnotherPeer: a direct record that names
// another peer as its recipient is invalid for this session. It is not
// returned, it is acked like a consumed one, and the adapter's other messages
// still arrive.
func TestGeneric_DropsDirectMessageForAnotherPeer(t *testing.T) {
	b := brokertest.New(t)
	proxy := newReplayProxy(t, b, "bob/work", "carol/desk")
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	bob := startHost(t, newGeneric, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "for carol only", nil)
	post(t, b, "alice", "src", "t1", "for everybody")

	got := bob.drain()
	if len(got) != 1 || !strings.Contains(got[0].Text, "| for everybody") {
		t.Fatalf("drain = %+v, want only the topic message: the direct one names another peer", got)
	}
	bob.drain() // acks the batch, the dropped record included
	if !proxy.acked(inboxLog("carol/desk")) {
		t.Fatalf("the dropped record was not acked; acks seen: %v", proxy.acks())
	}
}

// TestGeneric_AckRefusedForGoodIsDropped: an ack the broker will never take
// must not stay pending, or every later drain would send it again, and the
// ids of its batch would stay in the seen-id cache, until the adapter
// restarts.
func TestGeneric_AckRefusedForGoodIsDropped(t *testing.T) {
	t.Run("the session was removed", func(t *testing.T) {
		b := brokertest.New(t)
		var mode *genericMode
		bob := startHost(t, captureGeneric(&mode), cfgFor(t, b, "bob", "work"))
		bob.Handshake()
		bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
		postN(t, b, "t1", 2)
		if got := bob.drain(); len(got) != 2 {
			t.Fatalf("drain = %d messages, want 2", len(got))
		}

		c := client.New(b.URL(), b.Token("bob"))
		if err := c.SessionDelete(context.Background(), wire.SessionRequest{Session: "work"}); err != nil {
			t.Fatal(err)
		}

		// the drain that sends the ack of the old batch, which nobody can
		// take any more, drops it and makes the session again
		if got := bob.drain(); len(got) != 0 {
			t.Fatalf("drain on the new session = %+v, want nothing: it reads no topic yet", got)
		}
		if acks, ids, seen := pendingOf(mode); acks+ids+seen != 0 {
			t.Fatalf("%d acks and %d ids are still pending for a session that was removed, %d ids in the seen-id cache", acks, ids, seen)
		}
		bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
		if got := bob.drain(); len(got) != 2 {
			t.Fatalf("drain on the new session = %d messages, want the topic from its start (2)", len(got))
		}
	})

	t.Run("one log is shorter than its ack", func(t *testing.T) {
		b := brokertest.New(t)
		// the ack for the topic bad/t1 is refused as if its log had been
		// made again; the one for t2 is good and must still be applied
		proxy := newFaultProxy(t, b, func(*http.Request) bool { return false })
		cfg := cfgFor(t, b, "bob", "work")
		cfg.Client.BaseURL = proxy.srv.URL
		var mode *genericMode
		bob := startHost(t, captureGeneric(&mode), cfg)
		bob.Handshake()
		for _, topic := range []string{"t1", "t2"} {
			bob.MustCall("bus_subscribe", map[string]any{"topic": topic})
			postN(t, b, topic, 2)
		}
		if got := bob.drain(); len(got) != 4 {
			t.Fatalf("drain = %d messages, want 4", len(got))
		}
		// move the pending ack of t1 beyond the head of its log
		mode.bus.mu.Lock()
		for i := range mode.bus.pendingAcks {
			if mode.bus.pendingAcks[i].Log == topicLog("t1") {
				mode.bus.pendingAcks[i].Seq = 99
			}
		}
		mode.bus.mu.Unlock()

		if got := bob.drain(); len(got) != 2 {
			t.Fatalf("drain = %d messages, want the 2 of t1 again: their ack was refused and dropped", len(got))
		}
		if c := b.Cursor("bob", "work", topicLog("t2")); c != 2 {
			t.Fatalf("cursor of t2 = %d, want 2: the good ack next to the refused one must be applied", c)
		}
	})
}

// TestGeneric_RemovedSessionIsMadeAgain: a session that was removed on the
// broker does not leave the adapter failing every call until somebody
// restarts it. The next call makes the session again and goes through.
func TestGeneric_RemovedSessionIsMadeAgain(t *testing.T) {
	calls := map[string]func(h *host) mcptest.ToolResult{
		"bus_drain": func(h *host) mcptest.ToolResult { return h.Call("bus_drain", map[string]any{}) },
		"bus_publish": func(h *host) mcptest.ToolResult {
			return h.Call("bus_publish", map[string]any{"topic": "t1", "body": "x"})
		},
		"bus_broadcast": func(h *host) mcptest.ToolResult { return h.Call("bus_broadcast", map[string]any{"body": "x"}) },
		"bus_subscribe": func(h *host) mcptest.ToolResult { return h.Call("bus_subscribe", map[string]any{"topic": "t1"}) },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			b := brokertest.New(t)
			bob := startGeneric(t, b, "bob", "work")
			bob.drain()
			c := client.New(b.URL(), b.Token("bob"))
			if err := c.SessionDelete(context.Background(), wire.SessionRequest{Session: "work"}); err != nil {
				t.Fatal(err)
			}
			if r := call(bob); r.IsError {
				t.Fatalf("%s after the session was removed: %s", name, r.Text)
			}
			if _, err := c.Subscriptions(context.Background(), wire.SessionRequest{Session: "work"}); err != nil {
				t.Fatalf("the session was not made again: %v", err)
			}
		})
	}

	t.Run("an unknown session named in from is not papered over", func(t *testing.T) {
		b := brokertest.New(t)
		bob := startGeneric(t, b, "bob", "work")
		r := bob.Call("bus_subscribe", map[string]any{"topic": "t1", "from": "session:nowhere"})
		if !r.IsError || !strings.Contains(r.Text, "nowhere") {
			t.Fatalf("subscribe from a session that does not exist = %+v, want the broker's error", r)
		}
	})
}

// TestGeneric_AckOfARemovedInboxSparesTheNewOne: the adapter holds the ack of
// a direct message, its session is removed and another tool call makes it
// again, and a new direct message arrives. The ack of the old batch goes out
// with the next drain and names the inbox and a seq. It must not reach the
// message of the new inbox, which the host has not seen.
func TestGeneric_AckOfARemovedInboxSparesTheNewOne(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	// A call waits for the connection, so the session exists from here on.
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("first drain = %+v, want nothing", got)
	}
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "to the first session", nil)
	if got := bob.drain(); len(got) != 1 || !strings.Contains(got[0].Text, "| to the first session") {
		t.Fatalf("drain = %+v, want the first direct message", got)
	}

	c := client.New(b.URL(), b.Token("bob"))
	if err := c.SessionDelete(context.Background(), wire.SessionRequest{Session: "work"}); err != nil {
		t.Fatal(err)
	}
	// Any call that names the session makes it again.
	bob.MustCall("bus_publish", map[string]any{"topic": "t1", "body": "x"})
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "to the second session", nil)

	got := bob.drain()
	if len(got) != 1 || !strings.Contains(got[0].Text, "| to the second session") {
		t.Fatalf("drain on the new session = %+v, want the direct message that arrived there", got)
	}
	bob.drain()
	if n := b.Unread("bob", "work"); n != 0 {
		t.Fatalf("%d record(s) unread after the ack of the new message, want none", n)
	}
}

// TestGeneric_RewindByAnotherProcessIsReplayed: another process of the same
// session moves a cursor back (peerbus subscribe TOPIC --from start) while
// the adapter holds the ack of its last batch. That ack goes out with the
// next drain; the broker does not apply it, because it is one for a delivery
// from before the rewind, and the drain returns the topic again.
func TestGeneric_RewindByAnotherProcessIsReplayed(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 3)
	if got := bob.drain(); len(got) != 3 {
		t.Fatalf("drain = %d messages, want 3", len(got))
	}

	c := client.New(b.URL(), b.Token("bob"))
	if _, err := c.Subscribe(context.Background(), wire.SubscribeRequest{Session: "work", Topic: "t1", From: wire.FromStart}); err != nil {
		t.Fatal(err)
	}

	again := bob.drain()
	if len(again) != 3 || !strings.Contains(again[0].Text, "| message 001") {
		t.Fatalf("drain after the rewind = %+v, want the three messages again", again)
	}
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("the drain after the replay = %+v, want nothing", got)
	}
	if cur := b.Cursor("bob", "work", topicLog("t1")); cur != 3 {
		t.Fatalf("cursor = %d, want 3: the ack of the replay counts", cur)
	}
}

// drainRequest is the JSON-RPC request of a bus_drain with an id the test
// chooses, so that the test can withdraw exactly that request.
func drainRequest(id string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": "bus_drain", "arguments": map[string]any{}},
	}
}

// cancelRequest is the notification that withdraws the request id.
func cancelRequest(id string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0", "method": "notifications/cancelled",
		"params": map[string]any{"requestId": id, "reason": "the host gave up"},
	}
}

// pendingOf returns how many acks and ids the bus of mode holds as pending,
// and how many ids its seen-id cache holds.
func pendingOf(mode *genericMode) (acks, ids, seen int) {
	mode.bus.mu.Lock()
	defer mode.bus.mu.Unlock()
	return len(mode.bus.pendingAcks), len(mode.bus.pendingIDs), mode.bus.rcv.Dedupe.Len()
}

// TestGeneric_CancelledDrainComesAgain: the host withdraws a bus_drain while
// the drain is reading its second page. The call is not answered, so the host
// never saw the records of the first page. They were pending by then, and the
// next drain would have acked them: a message nobody read, gone.
func TestGeneric_CancelledDrainComesAgain(t *testing.T) {
	const n = 12
	b := brokertest.New(t, brokertest.WithPageBytes(700))
	// The second pull of the adapter waits until its request is given up.
	var pulls atomic.Int32
	held := make(chan struct{})
	proxy := newFaultProxy(t, b, func(r *http.Request) bool {
		if r.URL.Path != wire.PathPull || pulls.Add(1) != 2 {
			return false
		}
		close(held)
		// The server notices that the client went away once the body of
		// the request was read.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(testTimeout):
		}
		return true
	})
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	var mode *genericMode
	bob := startHost(t, captureGeneric(&mode), cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", n)

	bob.Send(drainRequest("withdrawn"))
	select {
	case <-held:
	case <-time.After(testTimeout):
		t.Fatal("the drain never asked for its second page")
	}
	bob.Send(cancelRequest("withdrawn"))

	// The calls keep their order, so this one runs when the withdrawn drain
	// has ended.
	bob.MustCall("bus_peers", map[string]any{})
	if acks, ids, seen := pendingOf(mode); acks+ids+seen != 0 {
		t.Fatalf("after a drain that was not answered: %d acks and %d ids pending, %d ids in the seen-id cache; want none",
			acks, ids, seen)
	}

	got := bob.drain()
	if len(got) != n {
		t.Fatalf("the drain after the withdrawn one returned %d messages, want all %d", len(got), n)
	}
	for i, m := range got {
		if want := fmt.Sprintf("| message %03d", i+1); !strings.Contains(m.Text, want) {
			t.Fatalf("message %d is %q, want %q", i, m.Text, want)
		}
	}
	if again := bob.drain(); len(again) != 0 {
		t.Fatalf("the next drain returned %d messages, want 0", len(again))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != n {
		t.Fatalf("cursor = %d, want %d", c, n)
	}
}

// TestGeneric_DrainWithdrawnAfterItsAnswerComesAgain: the host gives a
// bus_drain up at the moment the answer goes out. A host that has cancelled a
// request ignores its answer, so the batch counts as not received, also when
// the host has made other calls in between.
func TestGeneric_DrainWithdrawnAfterItsAnswerComesAgain(t *testing.T) {
	b := brokertest.New(t)
	var mode *genericMode
	bob := startHost(t, captureGeneric(&mode), cfgFor(t, b, "bob", "work"))
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 3)

	bob.Send(drainRequest("late"))
	// The answer to the drain is out when this later call is answered.
	bob.MustCall("bus_peers", map[string]any{})
	if acks, _, seen := pendingOf(mode); acks != 1 || seen != 3 {
		t.Fatalf("after the drain: %d acks pending and %d ids seen, want 1 and 3", acks, seen)
	}
	bob.Send(cancelRequest("late"))
	// A notification is read before the request behind it is.
	bob.MustCall("bus_peers", map[string]any{})
	if acks, ids, seen := pendingOf(mode); acks+ids+seen != 0 {
		t.Fatalf("after the drain was withdrawn: %d acks and %d ids pending, %d ids seen; want none", acks, ids, seen)
	}

	if got := bob.drain(); len(got) != 3 {
		t.Fatalf("the drain after the withdrawn one returned %d messages, want the 3 again", len(got))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d, want 0: nothing was acked yet", c)
	}
	// This batch arrived, so a cancellation of the request before it, or a
	// second one for the same request, changes nothing now.
	bob.Send(cancelRequest("late"))
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("the next drain returned %d messages, want 0", len(got))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d, want 3", c)
	}
}

// TestGeneric_TwoDrainsInOneBatch: a host puts two bus_drain calls into one
// JSON-RPC batch. The replies of a batch go out together, after the second
// call ran, so when that one begins the host has not seen the messages of the
// first. It must not ack them: a batch reply that then does not reach the
// host would leave them acked and read by nobody.
func TestGeneric_TwoDrainsInOneBatch(t *testing.T) {
	tests := []struct {
		name string
		// lost says the reply of the batch cannot be written.
		lost bool
	}{
		{"the reply of the batch arrives", false},
		{"the reply of the batch is lost", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			fw := &failingWriter{}
			var mode *genericMode
			bob := startHostWith(t, captureGeneric(&mode), cfgFor(t, b, "bob", "work"), func(w io.Writer) io.Writer {
				fw.w = w
				return fw
			})
			bob.Handshake()
			bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
			postN(t, b, "t1", 3)

			fw.fail.Store(tc.lost)
			bob.SendBatch(drainRequest("first"), drainRequest("second"))
			if !tc.lost {
				// The calls keep their order: the batch is done when this
				// one is answered.
				bob.MustCall("bus_peers", map[string]any{})
				if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
					t.Fatalf("cursor = %d after the batch, want 0: the second drain acked what the first returned", c)
				}
				if got := bob.drain(); len(got) != 0 {
					t.Fatalf("the drain after the batch returned %d messages, want 0", len(got))
				}
				if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
					t.Fatalf("cursor = %d, want 3", c)
				}
				return
			}

			brokertest.Eventually(t, testTimeout, "the adapter to take the batch back", func() bool {
				acks, ids, seen := pendingOf(mode)
				return fw.failed.Load() != 0 && acks+ids+seen == 0
			})
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 0 {
				t.Fatalf("cursor = %d after the batch, want 0: the second drain acked what the first returned", c)
			}
			// A pipe that failed stays failed: the host starts the adapter
			// again and finds the messages it never saw.
			bob.stop()
			next := startGeneric(t, b, "bob", "work")
			if got := next.drain(); len(got) != 3 {
				t.Fatalf("the drain of the next adapter returned %d messages, want the 3 again", len(got))
			}
			if got := next.drain(); len(got) != 0 {
				t.Fatalf("the drain after that returned %d messages, want 0", len(got))
			}
			if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
				t.Fatalf("cursor = %d, want 3", c)
			}
		})
	}
}

// TestGeneric_WithdrawalAfterTheHostCameBack: a cancellation that arrives
// when the host has drained again is too late to take the earlier batch
// back, and must not disturb the one that is pending now.
func TestGeneric_WithdrawalAfterTheHostCameBack(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	postN(t, b, "t1", 2)

	bob.Send(drainRequest("first"))
	bob.MustCall("bus_peers", map[string]any{})
	postN(t, b, "t1", 1)
	if got := bob.drain(); len(got) != 1 || !strings.Contains(got[0].Text, "| message 001") {
		t.Fatalf("second drain = %+v, want the one new message", got)
	}
	bob.Send(cancelRequest("first"))
	bob.MustCall("bus_peers", map[string]any{})
	if got := bob.drain(); len(got) != 0 {
		t.Fatalf("the drain after the late cancellation returned %d messages, want 0", len(got))
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d, want 3", c)
	}
}
