package client

import (
	"container/list"
	"sync"
)

// Consumer-side dedupe. Delivery is at-least-once: a message that was
// consumed but whose ack did not reach the broker before a drop is sent again
// on the next attach, so the consumer must dedupe by message id before it
// surfaces anything. This is the single implementation; every adapter mode
// and the follower share it.
//
// The set is bounded with LRU eviction. An id old enough to be evicted was
// acked long ago and the broker will not send it again.

// DefaultDedupeSize is the default bound for the seen-id cache when a
// non-positive size is requested. It is comfortably larger than any
// plausible unacked in-flight window.
const DefaultDedupeSize = 4096

// Dedupe is a bounded, LRU-evicting set of message ids already surfaced to
// the host. Safe for concurrent use. Seen reports whether an id was
// already observed and records it; the most-recently-seen ids are kept and
// the oldest are evicted once the configured bound is exceeded.
type Dedupe struct {
	mu  sync.Mutex
	max int
	ll  *list.List               // front = most recently seen
	idx map[string]*list.Element // id -> element in ll
}

// NewDedupe constructs a Dedupe holding at most size ids. A non-positive
// size falls back to DefaultDedupeSize.
func NewDedupe(size int) *Dedupe {
	if size <= 0 {
		size = DefaultDedupeSize
	}
	return &Dedupe{
		max: size,
		ll:  list.New(),
		idx: make(map[string]*list.Element, size),
	}
}

// Seen reports whether id was already recorded. On first sighting it
// records id (evicting the least-recently-seen id if the cache is full)
// and returns false; on a repeat it refreshes the id's recency and
// returns true. The caller surfaces the message to the host only when
// Seen returns false.
func (d *Dedupe) Seen(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if el, ok := d.idx[id]; ok {
		d.ll.MoveToFront(el)
		return true
	}
	el := d.ll.PushFront(id)
	d.idx[id] = el
	if d.ll.Len() > d.max {
		oldest := d.ll.Back()
		if oldest != nil {
			d.ll.Remove(oldest)
			delete(d.idx, oldest.Value.(string))
		}
	}
	return false
}

// Len returns the number of ids currently retained (bounded by the
// configured max). Primarily for tests/observability.
func (d *Dedupe) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ll.Len()
}

// Forget removes id from the cache, so that a later delivery of it counts as
// new again. A consumer calls it when it failed to consume a message it had
// already marked as seen. Forgetting an absent id is a no-op.
func (d *Dedupe) Forget(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if el, ok := d.idx[id]; ok {
		d.ll.Remove(el)
		delete(d.idx, id)
	}
}

// Reset empties the cache. A client that subscribes with an explicit start
// position calls it, because the replay sends ids it has already seen.
func (d *Dedupe) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ll.Init()
	clear(d.idx)
}
