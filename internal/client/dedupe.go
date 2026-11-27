package client

import "sync"

// Consumer-side dedupe. Delivery is at-least-once: a message that was
// consumed but whose ack did not reach the broker before a drop is sent again
// on the next attach, so the consumer must dedupe by message id before it
// surfaces anything. This is the single implementation; every adapter mode
// and the follower share it.
//
// An id belongs in the set only while its ack is outstanding: from the moment
// the record is surfaced until the ack that covers it was confirmed, when the
// consumer forgets it (Receiver.Forget). A record whose ack was confirmed
// comes back only when somebody rewinds the cursor on purpose (a subscribe
// with an explicit from, made by this process or by any other), and such a
// replay has to be surfaced again. An id that stayed in the set would turn
// the replay into a silent drop.
//
// The set has no bound and evicts nothing. An evicted id is one whose
// redelivery would be shown a second time, and the set stays small without a
// bound: a stream consumer stops at the first ack that fails, and the generic
// adapter holds the ids of the batches it returned and could not ack yet,
// which a drain limits.

// Dedupe is the set of the message ids that were surfaced to the host and
// whose ack is not confirmed yet. Safe for concurrent use.
type Dedupe struct {
	mu  sync.Mutex
	ids map[string]struct{}
}

// NewDedupe returns an empty set.
func NewDedupe() *Dedupe {
	return &Dedupe{ids: make(map[string]struct{})}
}

// Seen reports whether id was already recorded, and records it. The caller
// surfaces the message to the host only when Seen returns false.
func (d *Dedupe) Seen(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.ids[id]; ok {
		return true
	}
	d.ids[id] = struct{}{}
	return false
}

// Len returns the number of ids currently held.
func (d *Dedupe) Len() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.ids)
}

// Forget removes id from the set, so that a later delivery of it counts as
// new again. A consumer calls it when the ack that covers the message was
// confirmed, and when it failed to consume a message it had already marked as
// seen. Forgetting an absent id is a no-op.
func (d *Dedupe) Forget(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.ids, id)
}

// Reset empties the set. A consumer calls it when it knows that no ack is
// outstanding any more: the follower does at the end of a backlog, which held
// every record the broker had not seen an ack for.
func (d *Dedupe) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.ids)
}
