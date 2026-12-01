package brokertest_test

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// failed is what recordingTB panics with when a helper fails the test.
type failed struct{ msg string }

// recordingTB is a testing.TB whose Fatalf ends the call it was made in and
// keeps the message, so a test can see a helper fail.
type recordingTB struct {
	testing.TB
}

func (recordingTB) Helper() {}

func (recordingTB) Fatalf(format string, args ...any) {
	panic(failed{fmt.Sprintf(format, args...)})
}

// failureOf runs fn and returns the message it failed the test with, or ""
// when it did not fail.
func failureOf(fn func(t testing.TB)) (msg string) {
	defer func() {
		if f, ok := recover().(failed); ok {
			msg = f.msg
		}
	}()
	fn(recordingTB{})
	return ""
}

func TestEventually(t *testing.T) {
	var polls atomic.Int32
	brokertest.Eventually(t, timeout, "the third poll", func() bool { return polls.Add(1) >= 3 })
	if n := polls.Load(); n != 3 {
		t.Errorf("the condition was polled %d times, want 3: no poll after it held", n)
	}

	// A condition that holds at once costs no wait at all.
	start := time.Now()
	brokertest.Eventually(t, time.Hour, "nothing", func() bool { return true })
	if waited := time.Since(start); waited > timeout {
		t.Errorf("a condition that held at once took %v", waited)
	}

	msg := failureOf(func(tb testing.TB) {
		brokertest.Eventually(tb, 20*time.Millisecond, "the impossible", func() bool { return false })
	})
	if want := "timed out waiting for the impossible"; msg != want {
		t.Errorf("a condition that never holds failed the test with %q, want %q", msg, want)
	}
}

func TestClock(t *testing.T) {
	c := brokertest.NewClock()
	start := c.Now()
	if got := brokertest.New(t).Now(); !got.Equal(start) {
		t.Errorf("a new clock stands at %v, the clock of a new broker at %v", start, got)
	}
	c.Advance(90 * time.Minute)
	if got := c.Now(); !got.Equal(start.Add(90 * time.Minute)) {
		t.Errorf("after Advance the clock stands at %v, want %v", got, start.Add(90*time.Minute))
	}
	if got := c.Now(); !got.Equal(start.Add(90 * time.Minute)) {
		t.Errorf("the clock moved by itself to %v", got)
	}
}

// TestProbes: Cursor, Unread and Attached report what the API reports, and
// the waits end when the broker gets there.
func TestProbes(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := b.Token("alice"), b.Token("bob")
	notes := wire.LogRef{Kind: wire.KindTopic, Name: "notes"}
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"})
	call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, bob, wire.SessionEnsureRequest{Session: "desk"})
	call[wire.SubscribeReply](t, b, wire.PathSubscribe, alice, wire.SubscribeRequest{Session: "laptop", Topic: notes.Name})

	if got := b.Unread("alice", "laptop"); got != 0 {
		t.Fatalf("Unread before a post = %d, want 0", got)
	}
	for _, text := range []string{`"one"`, `"two"`} {
		call[wire.SendReply](t, b, wire.PathSend, bob, wire.SendRequest{
			Session: "desk",
			Message: &wire.SendMessage{Kind: wire.KindTopic, To: notes.Name, Body: []byte(text)},
		})
	}
	// The login is taken in any case, like everywhere a login enters.
	if got := b.Unread("Alice", "laptop"); got != 2 {
		t.Fatalf("Unread = %d, want 2", got)
	}
	if got := b.Cursor("alice", "laptop", notes); got != 0 {
		t.Fatalf("Cursor before an ack = %d, want 0", got)
	}

	call[wire.AckReply](t, b, wire.PathAck, alice, wire.AckRequest{
		Session: "laptop", Acks: []wire.AckEntry{{Log: notes, Seq: 1}},
	})
	b.WaitCursor("alice", "laptop", notes, 1)
	if cursor, unread := b.Cursor("alice", "laptop", notes), b.Unread("alice", "laptop"); cursor != 1 || unread != 1 {
		t.Fatalf("after an ack of seq 1: cursor %d, unread %d, want 1 and 1", cursor, unread)
	}
	call[wire.AckReply](t, b, wire.PathAck, alice, wire.AckRequest{
		Session: "laptop", Acks: []wire.AckEntry{{Log: notes, Seq: 2}},
	})
	b.WaitDrained("alice", "laptop")

	if b.Attached("alice/laptop") || b.Attached("alice/nosuch") {
		t.Fatal("Attached without a stream, or for a session that does not exist")
	}
	stream := attach(t, b, alice, "laptop")
	stream.mustReach(t, "event: caught-up")
	b.WaitAttached("alice/laptop", true)
	if b.Attached("bob/desk") {
		t.Error("Attached for a session nobody follows")
	}
	stream.detach()
	b.WaitAttached("alice/laptop", false)
}

// TestProbesFail: a probe of something that is not there fails the test and
// says what is missing.
func TestProbesFail(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe func(b *brokertest.Broker)
		want  string
	}{
		{
			"the cursor on a log the session does not read",
			func(b *brokertest.Broker) {
				b.Cursor("alice", "laptop", wire.LogRef{Kind: wire.KindTopic, Name: "notes"})
			},
			"has no subscription to",
		},
		{"a session that does not exist", func(b *brokertest.Broker) { b.Unread("alice", "nosuch") }, "unknown_session"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The broker under probe reports to a recording TB; its cleanup
			// belongs to this test.
			var msg string
			func() {
				defer func() {
					if f, ok := recover().(failed); ok {
						msg = f.msg
					}
				}()
				b := brokertest.New(cleanupTB{recordingTB{t}})
				call[wire.SessionEnsureReply](t, b, wire.PathSessionEnsure, b.Token("alice"),
					wire.SessionEnsureRequest{Session: "laptop"})
				tc.probe(b)
			}()
			if !strings.Contains(msg, tc.want) {
				t.Errorf("the probe failed the test with %q, want a message with %q", msg, tc.want)
			}
		})
	}
}

// cleanupTB is a recordingTB that keeps the cleanups, the temp directory and
// the logging of the real test.
type cleanupTB struct {
	recordingTB
}
