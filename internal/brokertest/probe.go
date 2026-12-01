package brokertest

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Timeout bounds every wait of a Broker (WaitCursor, WaitDrained,
// WaitAttached).
const Timeout = 10 * time.Second

// pollInterval is how often Eventually looks at its condition again.
const pollInterval = 5 * time.Millisecond

// Eventually polls cond until it holds, and fails the test with what it was
// waiting for when cond does not hold within timeout. It is for a condition
// that only something outside the test makes true (a process, a goroutine
// behind an API) and that the test has no channel to wait on.
func Eventually(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// Clock is a clock that stands still until a test moves it. It is safe for
// concurrent use.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a Clock that stands at 2026-11-27 10:00 UTC, where the
// clock of every Broker starts too.
func NewClock() *Clock {
	return &Clock{now: time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)}
}

// Now returns the time on the clock.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// subscriptions returns what the session of login reads, as the API reports
// it to that login. Like every call of a session, it counts as a use of it.
func (b *Broker) subscriptions(login, session string) []wire.Subscription {
	b.t.Helper()
	reply, err := b.Service().Subscriptions(
		broker.Caller{Login: wire.NormalizeLogin(login)}, wire.SessionRequest{Session: session})
	if err != nil {
		b.t.Fatalf("brokertest: subscriptions of %s/%s: %v", login, session, err)
	}
	return reply.Subscriptions
}

// Cursor returns the cursor of the session's subscription to log. It fails
// the test when the session does not exist or does not read the log.
func (b *Broker) Cursor(login, session string, log wire.LogRef) int64 {
	b.t.Helper()
	for _, s := range b.subscriptions(login, session) {
		if s.Log == log {
			return s.Cursor
		}
	}
	b.t.Fatalf("brokertest: %s/%s has no subscription to %v", login, session, log)
	return 0
}

// Unread returns how many records the session has not acked, over every log
// it reads. It fails the test when the session does not exist.
func (b *Broker) Unread(login, session string) int64 {
	b.t.Helper()
	var n int64
	for _, s := range b.subscriptions(login, session) {
		n += s.Unread
	}
	return n
}

// Attached reports whether an event stream follows the session with this
// peer name, as the session list says. A session that does not exist has
// none.
func (b *Broker) Attached(peer string) bool {
	b.t.Helper()
	list, err := b.Service().SessionList(broker.Caller{}, wire.SessionListRequest{})
	if err != nil {
		b.t.Fatalf("brokertest: session list: %v", err)
	}
	for _, p := range list.Sessions {
		if p.Name == peer {
			return p.Attached
		}
	}
	return false
}

// WaitCursor waits until the cursor of the session on log is at least want.
func (b *Broker) WaitCursor(login, session string, log wire.LogRef, want int64) {
	b.t.Helper()
	what := fmt.Sprintf("the cursor of %s/%s on %v to reach %d", login, session, log, want)
	Eventually(b.t, Timeout, what, func() bool { return b.Cursor(login, session, log) >= want })
}

// WaitDrained waits until the session has acked everything it was sent.
func (b *Broker) WaitDrained(login, session string) {
	b.t.Helper()
	what := fmt.Sprintf("%s/%s to ack everything", login, session)
	Eventually(b.t, Timeout, what, func() bool { return b.Unread(login, session) == 0 })
}

// WaitAttached waits until the session with this peer name shows the given
// attached state.
func (b *Broker) WaitAttached(peer string, want bool) {
	b.t.Helper()
	Eventually(b.t, Timeout, fmt.Sprintf("%s to be attached=%v", peer, want), func() bool { return b.Attached(peer) == want })
}
