package broker

import (
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The whole-broker limits of the OAuth facade, per minute. The broker usually
// sits behind a proxy and sees one address, so these are not per caller:
// whoever can reach the broker can use one up, which delays sign-ins and never
// exposes anything, and the work and memory a stranger can cost stay bounded.
const (
	// registerLimit bounds POST /oauth/register.
	registerLimit  = 30
	registerWindow = time.Minute
	// cimdFetchLimit bounds the fetches of client metadata documents. A
	// fresh cached document costs nothing.
	cimdFetchLimit  = 30
	cimdFetchWindow = time.Minute
	// tokenFailureLimit bounds the failed requests to POST /oauth/token. A
	// successful request gives its token back, so only failures use the
	// budget up.
	tokenFailureLimit  = 300
	tokenFailureWindow = time.Minute
	// revokeLimit bounds POST /oauth/revoke, whatever its answer.
	revokeLimit  = 300
	revokeWindow = time.Minute
)

// limitKey names one bucket of the send limit: the messages one peer posts
// to one log. The key lookup budget names a login by peer alone.
type limitKey struct {
	peer string
	log  wire.LogRef
}

// rateLimiter limits how many messages a peer posts to a log: a token bucket
// per limitKey that holds limit tokens and gains limit tokens per window,
// spread evenly. It is a backstop against two agents that answer each other
// without end, not a quota: another session or another log has a bucket of
// its own.
//
// The buckets live in memory, so a restart of the broker fills them all. A
// bucket nobody takes from fills up, and a full bucket is the same as no
// bucket, so full buckets are dropped once per window and the map stays as
// small as the number of peers that posted lately.
//
// A rateLimiter is safe for concurrent use.
type rateLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	buckets map[limitKey]*bucket
	// evictAt is when the full buckets are dropped next.
	evictAt time.Time
}

// newRateLimiter returns a limiter of limit messages per window that reads
// the time from now. A limit of 0 or less switches the limit off.
func newRateLimiter(limit int, window time.Duration, now func() time.Time) *rateLimiter {
	return &rateLimiter{
		limit:   limit,
		window:  window,
		now:     now,
		buckets: make(map[limitKey]*bucket),
		evictAt: now().Add(window),
	}
}

// allow takes one token from the bucket of key. When the bucket is empty it
// takes nothing and reports how long it takes until a token is there.
func (l *rateLimiter) allow(key limitKey) (ok bool, retryAfter time.Duration) {
	if l.limit <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.evict(now)
	b, found := l.buckets[key]
	if !found {
		b = newBucket(l.limit, l.window, now)
		l.buckets[key] = b
	}
	return b.take(now)
}

// refund gives back the token an allow of key took, for a send that posted
// nothing: a failed one, or a retry of a message that is already stored.
func (l *rateLimiter) refund(key limitKey) {
	if l.limit <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// A bucket that is gone was full, so it has the token back already.
	if b, found := l.buckets[key]; found {
		b.refund()
	}
}

// evict drops the buckets that are full at now, once per window. The caller
// holds l.mu.
func (l *rateLimiter) evict(now time.Time) {
	if now.Before(l.evictAt) {
		return
	}
	for key, b := range l.buckets {
		if b.full(now) {
			delete(l.buckets, key)
		}
	}
	l.evictAt = now.Add(l.window)
}

// bucket is a token bucket: it holds at most capacity tokens and gains
// capacity tokens per window, spread evenly. It is safe for concurrent use.
type bucket struct {
	mu       sync.Mutex
	capacity float64
	window   time.Duration
	tokens   float64
	last     time.Time
}

// newBucket returns a full bucket.
func newBucket(capacity int, window time.Duration, now time.Time) *bucket {
	return &bucket{capacity: float64(capacity), window: window, tokens: float64(capacity), last: now}
}

// take removes one token. When the bucket is empty it removes nothing and
// reports how long it takes until a token is there.
func (b *bucket) take(now time.Time) (ok bool, retryAfter time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(b.capacity, b.tokens+float64(elapsed)*b.capacity/float64(b.window))
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	missing := 1 - b.tokens
	return false, time.Duration(missing * float64(b.window) / b.capacity)
}

// refund puts one token back into the bucket, up to its capacity.
func (b *bucket) refund() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens = min(b.capacity, b.tokens+1)
}

// full reports whether the bucket holds its whole capacity at now.
func (b *bucket) full(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	tokens := b.tokens
	if elapsed := now.Sub(b.last); elapsed > 0 {
		tokens += float64(elapsed) * b.capacity / float64(b.window)
	}
	return tokens >= b.capacity
}
