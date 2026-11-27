package broker

import (
	"net/http"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// tokensSpent returns how many tokens are missing from the buckets of the
// send limit, over all of them. It counts what the buckets held after their
// last take, so it is exact for as long as the clock stands still.
func (tb *testBroker) tokensSpent() float64 {
	l := tb.svc.sends
	l.mu.Lock()
	defer l.mu.Unlock()
	var spent float64
	for _, b := range l.buckets {
		b.mu.Lock()
		spent += b.capacity - b.tokens
		b.mu.Unlock()
	}
	return spent
}

// size returns the number of buckets the limiter holds.
func (l *rateLimiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func TestRateLimiter(t *testing.T) {
	clock := newTestClock()
	l := newRateLimiter(2, 10*time.Second, clock.Now)
	topic := limitKey{peer: "alice/laptop", log: topicLog(topicName)}
	others := map[string]limitKey{
		"another topic":   {peer: "alice/laptop", log: topicLog("notes")},
		"an inbox":        {peer: "alice/laptop", log: inboxLog("bob/desk")},
		"the broadcast":   {peer: "alice/laptop", log: broadcastLog},
		"another session": {peer: "alice/other", log: topicLog(topicName)},
		"another login":   {peer: "bob/desk", log: topicLog(topicName)},
	}

	for i := range 2 {
		if ok, wait := l.allow(topic); !ok || wait != 0 {
			t.Fatalf("Allow %d = %v, %v, want a token", i+1, ok, wait)
		}
	}
	if ok, wait := l.allow(topic); ok || wait != 5*time.Second {
		t.Fatalf("Allow on an empty bucket = %v, %v, want a wait of 5s", ok, wait)
	}
	// Every other peer and every other log has a bucket of its own.
	for name, key := range others {
		if ok, _ := l.allow(key); !ok {
			t.Errorf("%s: no token although only %+v is used up", name, topic)
		}
	}

	// The bucket gains a token every five seconds.
	clock.Advance(4 * time.Second)
	if ok, wait := l.allow(topic); ok || wait <= 0 || wait > time.Second {
		t.Fatalf("Allow after 4s = %v, %v, want a wait of about 1s", ok, wait)
	}
	clock.Advance(time.Second)
	if ok, _ := l.allow(topic); !ok {
		t.Fatal("Allow after 5s found no token")
	}
	if ok, _ := l.allow(topic); ok {
		t.Fatal("Allow found a second token after 5s")
	}

	// A refund gives back what an Allow took, and nothing more.
	l.refund(topic)
	if ok, _ := l.allow(topic); !ok {
		t.Fatal("Allow after a refund found no token")
	}
	if ok, _ := l.allow(topic); ok {
		t.Fatal("one refund gave two tokens")
	}
	for range 5 {
		l.refund(topic)
	}
	for i := range 2 {
		if ok, _ := l.allow(topic); !ok {
			t.Fatalf("Allow %d after five refunds found no token", i+1)
		}
	}
	if ok, _ := l.allow(topic); ok {
		t.Fatal("refunds filled the bucket beyond its capacity")
	}

	// A refund for a key without a bucket creates none.
	before := l.size()
	l.refund(limitKey{peer: "carol/desk", log: broadcastLog})
	if got := l.size(); got != before {
		t.Errorf("a refund for an unknown key changed the number of buckets from %d to %d", before, got)
	}
}

func TestRateLimiter_Disabled(t *testing.T) {
	for _, limit := range []int{0, -1} {
		l := newRateLimiter(limit, time.Minute, newTestClock().Now)
		key := limitKey{peer: "alice/laptop", log: broadcastLog}
		for i := range 1000 {
			if ok, wait := l.allow(key); !ok || wait != 0 {
				t.Fatalf("limit %d: Allow %d = %v, %v, want no limit", limit, i+1, ok, wait)
			}
		}
		l.refund(key)
		if got := l.size(); got != 0 {
			t.Errorf("limit %d: %d buckets, want none", limit, got)
		}
	}
}

// TestRateLimiter_EvictsIdleBuckets: a bucket that has filled up again is
// dropped, and a bucket that is still short of tokens is kept with what it
// holds.
func TestRateLimiter_EvictsIdleBuckets(t *testing.T) {
	clock := newTestClock()
	l := newRateLimiter(2, 10*time.Second, clock.Now)
	key := func(peer string) limitKey { return limitKey{peer: peer, log: broadcastLog} }

	l.allow(key("alice/laptop"))
	l.allow(key("bob/desk"))
	clock.Advance(9 * time.Second)
	l.allow(key("carol/desk"))
	l.allow(key("carol/desk"))
	if got := l.size(); got != 3 {
		t.Fatalf("%d buckets, want 3", got)
	}

	// A window after the limiter started, the two buckets that are full
	// again go. The bucket of the peer that asks is made anew.
	clock.Advance(time.Second)
	if ok, _ := l.allow(key("alice/laptop")); !ok {
		t.Fatal("no token for a peer that was idle for a window")
	}
	if got := l.size(); got != 2 {
		t.Errorf("%d buckets after the eviction, want 2", got)
	}
	if ok, wait := l.allow(key("carol/desk")); ok || wait <= 3*time.Second || wait > 4*time.Second {
		t.Errorf("the busy bucket = %v, %v, want it empty for about 4s more: it was dropped or refilled", ok, wait)
	}
	// A peer that was dropped starts with a full bucket, as it would have
	// had anyway.
	for i := range 2 {
		if ok, _ := l.allow(key("bob/desk")); !ok {
			t.Fatalf("Allow %d of a dropped peer found no token", i+1)
		}
	}
	if ok, _ := l.allow(key("bob/desk")); ok {
		t.Fatal("a dropped peer got more than a full bucket")
	}

	// Nothing is dropped again before another window has passed, and then
	// every bucket goes once every peer was idle long enough.
	clock.Advance(9 * time.Second)
	l.allow(key("dave/desk"))
	if got := l.size(); got != 4 {
		t.Errorf("%d buckets before the next eviction, want 4", got)
	}
	clock.Advance(time.Hour)
	l.allow(key("erin/desk"))
	if got := l.size(); got != 1 {
		t.Errorf("%d buckets after a long pause, want 1", got)
	}
}

// TestRateLimiter_Concurrent: the limit holds exactly under concurrent
// callers.
func TestRateLimiter_Concurrent(t *testing.T) {
	const limit, callers = 50, 120
	l := newRateLimiter(limit, time.Hour, newTestClock().Now)
	key := limitKey{peer: "alice/laptop", log: broadcastLog}
	results := make(chan bool, callers)
	for range callers {
		go func() {
			ok, _ := l.allow(key)
			results <- ok
		}()
	}
	allowed := 0
	for range callers {
		select {
		case ok := <-results:
			if ok {
				allowed++
			}
		case <-time.After(requestTimeout):
			t.Fatal("an Allow did not return")
		}
	}
	if allowed != limit {
		t.Errorf("%d sends were allowed, want %d", allowed, limit)
	}
}

// TestSend_RateLimit: sends are limited per session and log, the refusal is
// a 429 that says how long to wait, and the bucket refills with time.
func TestSend_RateLimit(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit, c.RateWindow = 2, 10*time.Minute }))
	tb.ensureSession(t, "alice", "other")
	topic := func(login, session, name string) reply {
		return tb.sendMessage(t, login, session, wire.SendMessage{Kind: wire.KindTopic, To: name, Body: textBody("x")})
	}
	refused := func(r reply, seconds int, retryAfter string) {
		t.Helper()
		apiErr := errorOf(t, r, wire.CodeRateLimited)
		if r.status != http.StatusTooManyRequests {
			t.Errorf("status = %d, want 429", r.status)
		}
		if apiErr.RetryAfterSeconds != seconds || r.header.Get("Retry-After") != retryAfter {
			t.Errorf("retry_after_seconds = %d, Retry-After = %q, want %d and %q",
				apiErr.RetryAfterSeconds, r.header.Get("Retry-After"), seconds, retryAfter)
		}
	}

	for i := range 2 {
		if r := topic("alice", "laptop", topicName); r.status != http.StatusOK {
			t.Fatalf("send %d = %d: %s", i+1, r.status, r.body)
		}
	}
	// The bucket gains two tokens in ten minutes, so the next is 300 s away.
	refused(topic("alice", "laptop", topicName), 300, "300")

	// The limit is per log and per session: everything else still passes.
	others := map[string]reply{
		"another topic":                  topic("alice", "laptop", "notes"),
		"another session of the login":   topic("alice", "other", topicName),
		"a session of another login":     topic("bob", "desk", topicName),
		"the inbox of a peer":            tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("x")}),
		"the inbox of another peer":      tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindDirect, To: "alice/other", Body: textBody("x")}),
		"the broadcast log":              tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody("x")}),
		"the payload form to a new log":  tb.sendPayload(t, "alice", "laptop", payloadText(t, wire.Payload{From: "alice/laptop", To: "more-notes", Kind: wire.KindTopic}), nil),
		"the payload form to a full log": tb.sendPayload(t, "alice", "laptop", payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic}), nil),
	}
	for name, r := range others {
		if name == "the payload form to a full log" {
			refused(r, 300, "300")
			continue
		}
		if r.status != http.StatusOK {
			t.Errorf("%s = %d: %s", name, r.status, r.body)
		}
	}

	// Time refills the bucket, one token per five minutes, up to two.
	tb.clock.Advance(4*time.Minute + 30*time.Second)
	refused(topic("alice", "laptop", topicName), 30, "30")
	tb.clock.Advance(30 * time.Second)
	if r := topic("alice", "laptop", topicName); r.status != http.StatusOK {
		t.Fatalf("send after five minutes = %d: %s", r.status, r.body)
	}
	refused(topic("alice", "laptop", topicName), 300, "300")
	tb.clock.Advance(time.Hour)
	for i := range 2 {
		if r := topic("alice", "laptop", topicName); r.status != http.StatusOK {
			t.Fatalf("send %d after an hour = %d: %s", i+1, r.status, r.body)
		}
	}
	refused(topic("alice", "laptop", topicName), 300, "300")

	// A refused send posted nothing: alice/laptop got five messages into
	// the topic and the two other sessions one each, and seven messages went
	// to other logs.
	if head := tb.head(t, topicLog(topicName)); head != 7 {
		t.Errorf("head = %d, want 7", head)
	}
	if posts := tb.posts(t); len(posts) != 12 {
		t.Errorf("%d post events, want 12", len(posts))
	}
}

// TestSend_RateLimitOff: with the limit switched off a session posts as much
// as it likes.
func TestSend_RateLimitOff(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit = -1 }))
	if got := tb.svc.Info().Limits.RateLimit; got != 0 {
		t.Fatalf("info reports a rate limit of %d, want 0", got)
	}
	const sends = DefaultRateLimit + 10
	for i := range sends {
		if r := tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindTopic, To: topicName, Body: textBody("x")}); r.status != http.StatusOK {
			t.Fatalf("send %d = %d: %s", i+1, r.status, r.body)
		}
	}
	if head := tb.head(t, topicLog(topicName)); head != sends {
		t.Errorf("head = %d, want %d", head, sends)
	}
}

// TestSend_DefaultRateLimit: without configuration a session posts thirty
// messages to a log in ten minutes.
func TestSend_DefaultRateLimit(t *testing.T) {
	tb := twoPeers(t)
	for i := range DefaultRateLimit {
		if r := tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody("x")}); r.status != http.StatusOK {
			t.Fatalf("send %d = %d: %s", i+1, r.status, r.body)
		}
	}
	r := tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody("x")})
	if apiErr := errorOf(t, r, wire.CodeRateLimited); apiErr.RetryAfterSeconds != 20 {
		t.Errorf("retry_after_seconds = %d, want 20", apiErr.RetryAfterSeconds)
	}
	if spent := tb.tokensSpent(); spent != DefaultRateLimit {
		t.Errorf("%v tokens are spent, want %d", spent, DefaultRateLimit)
	}
}

// TestSend_UnknownRecipientAtTheLimit: the recipient is looked up before the
// limit is asked, so a sender that is over its limit for an inbox still
// learns that the inbox is gone.
func TestSend_UnknownRecipientAtTheLimit(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit = 1 }))
	direct := wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("x")}
	if r := tb.sendMessage(t, "alice", "laptop", direct); r.status != http.StatusOK {
		t.Fatalf("send = %d: %s", r.status, r.body)
	}
	wantError(t, tb.sendMessage(t, "alice", "laptop", direct), wire.CodeRateLimited)

	if r := tb.post(t, wire.PathSessionDelete, tb.token(t, "bob"), wire.SessionRequest{Session: "desk"}); r.status != http.StatusOK {
		t.Fatalf("session/delete = %d: %s", r.status, r.body)
	}
	wantError(t, tb.sendMessage(t, "alice", "laptop", direct), wire.CodeUnknownRecipient)
}

func TestBucket(t *testing.T) {
	clock := newTestClock()
	b := newBucket(2, 10*time.Second, clock.Now())
	take := func() (bool, time.Duration) { return b.take(clock.Now()) }

	for i := range 2 {
		if ok, wait := take(); !ok || wait != 0 {
			t.Fatalf("take %d = %v, %v, want a token", i+1, ok, wait)
		}
	}
	if ok, wait := take(); ok || wait != 5*time.Second {
		t.Fatalf("take from an empty bucket = %v, %v, want a wait of 5s", ok, wait)
	}
	clock.Advance(4 * time.Second)
	if ok, wait := take(); ok || wait <= 0 || wait > time.Second {
		t.Fatalf("take after 4s = %v, %v, want a wait of about 1s", ok, wait)
	}
	clock.Advance(2 * time.Second)
	if ok, _ := take(); !ok {
		t.Fatal("take after 6s found no token")
	}
	// A long pause fills the bucket and no further.
	clock.Advance(time.Hour)
	for i := range 2 {
		if ok, _ := take(); !ok {
			t.Fatalf("take %d after the pause found no token", i+1)
		}
	}
	if ok, _ := take(); ok {
		t.Fatal("the bucket holds more than its capacity")
	}
	// A clock that steps back takes nothing away and adds nothing.
	clock.Advance(-time.Minute)
	if ok, _ := take(); ok {
		t.Fatal("a clock stepping back filled the bucket")
	}
}
