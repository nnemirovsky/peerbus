package broker

import (
	"context"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// This file is the hub's side of the webhooks: the push sink of a session
// that has an active webhook, the lifecycle of the workers that serve the
// sinks (deliverer.go) and the order of the webhook changes of a session.

// webhookChangeLocks is the number of locks that order the webhook sets and
// clears of the sessions; see hub.holdWebhookChange.
const webhookChangeLocks = 64

// webhookSink is the hub's side of an active webhook: the push sink of a
// session that has one instead of a stream. The deliverer that works it
// follows the id and the owner, which a new set of the webhook replaces.
type webhookSink struct {
	pushState
	key store.SessionKey

	// genMu guards id, owner and cancel.
	genMu sync.Mutex
	// id is the generation of the webhook row the sink serves, and owner the
	// caller whose token set it.
	id    string
	owner Caller
	// cancel ends the delivery that is in flight, when there is one.
	cancel context.CancelFunc

	// changed holds at most one pending note that a new set replaced the id
	// and owner, so the worker ends a wait it is in.
	changed chan struct{}
	// done is closed when the hub drops the sink.
	done chan struct{}
	// started is set, under hub.mu, once a worker serves the sink.
	started bool
}

func newWebhookSink(key store.SessionKey, id string, owner Caller) *webhookSink {
	return &webhookSink{
		pushState: newPushState(), key: key, id: id, owner: owner,
		changed: make(chan struct{}, 1), done: make(chan struct{}),
	}
}

// generation returns the id and the owner the sink serves now.
func (w *webhookSink) generation() (string, Caller) {
	w.genMu.Lock()
	defer w.genMu.Unlock()
	return w.id, w.owner
}

// serves reports whether the sink serves the generation id now.
func (w *webhookSink) serves(id string) bool {
	current, _ := w.generation()
	return current == id
}

// replace makes the sink serve the generation id, owned by owner, and ends the
// delivery in flight, which belongs to the generation before.
func (w *webhookSink) replace(id string, owner Caller) {
	w.genMu.Lock()
	w.id, w.owner = id, owner
	w.genMu.Unlock()
	w.cancelPost()
}

// beginAttempt returns the generation the sink serves and a context that ends
// when the sink's delivery is cancelled (a new set, the sink being dropped) or
// when parent ends. The caller ends the attempt with the returned function.
func (w *webhookSink) beginAttempt(parent context.Context) (ctx context.Context, id string, owner Caller, end func()) {
	ctx, cancel := context.WithCancel(parent)
	w.genMu.Lock()
	w.cancel = cancel
	id, owner = w.id, w.owner
	w.genMu.Unlock()
	return ctx, id, owner, func() {
		w.genMu.Lock()
		w.cancel = nil
		w.genMu.Unlock()
		cancel()
	}
}

// superseded reports whether the sink no longer serves the generation id: the
// hub dropped it or a new set replaced the webhook.
func (w *webhookSink) superseded(id string) bool {
	select {
	case <-w.done:
		return true
	default:
	}
	return !w.serves(id)
}

// cancelPost ends the delivery in flight, if any.
func (w *webhookSink) cancelPost() {
	w.genMu.Lock()
	cancel := w.cancel
	w.genMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// errWebhookActive is the error of a stream that cannot attach to the session
// of key because it pushes to a webhook, and the closing event of a stream
// that a new webhook ended. Both are fatal for a follower. The message is
// framing.WebhookActive in the broker's words, which name no command.
func errWebhookActive(key store.SessionKey) *wire.Error {
	return wire.WebhookActive("session " + key.Peer() + " pushes to a webhook, so the broker does not deliver its messages " +
		"to a stream; clearing the webhook brings delivery back, and pull still works")
}

// setWebhook makes the webhook with the given generation id the push sink of
// the session, owned by the caller whose token set it. An attached stream is
// ended with the error "webhook_active". A sink the session has already takes
// the new id and owner and its delivery in flight is cancelled, so there is
// never a second sink. The store write of the webhook comes first, under the
// same hold of its caller.
func (h *hub) setWebhook(key store.SessionKey, id string, owner Caller) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if st := h.streams[key]; st != nil {
		h.end(st, ending{event: wire.EventError, err: errWebhookActive(key)})
	}
	sink := h.webhooks[key]
	if sink == nil {
		sink = newWebhookSink(key, id, owner)
		h.webhooks[key] = sink
		h.startWorker(sink)
		return
	}
	sink.replace(id, owner)
	select {
	case sink.changed <- struct{}{}:
	default:
	}
	sink.wakeUp()
}

// startWorker starts the worker of a sink, when the background work runs and
// the sink has none. The caller holds h.mu.
func (h *hub) startWorker(sink *webhookSink) {
	if h.runCtx == nil || h.stopped || sink.started {
		return
	}
	sink.started = true
	ctx, spawn := h.runCtx, h.spawn
	h.workers.Add(1)
	go func() {
		defer h.workers.Done()
		spawn(ctx, sink)
	}()
}

// run lets the webhook workers start: h.spawn runs one per sink in ctx, for
// the sinks that are there and for every later one.
func (h *hub) run(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.runCtx = ctx
	for _, sink := range h.webhooks {
		h.startWorker(sink)
	}
}

// stop starts no more workers and waits for the running ones, at most for
// bound. It reports whether they all returned.
func (h *hub) stop(bound time.Duration) bool {
	h.mu.Lock()
	h.stopped = true
	h.mu.Unlock()
	done := make(chan struct{})
	go func() {
		h.workers.Wait()
		close(done)
	}()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// clearWebhook removes the webhook sink of the session when it serves the
// given generation id; an empty id matches any (used by shutdown alone). The delivery in flight is
// cancelled. A sink of another generation stays.
func (h *hub) clearWebhook(key store.SessionKey, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropWebhook(key, id)
}

// retire is clearWebhook for the worker of sink, which found no row for the
// generation id: it removes the sink when it still serves id, and reports
// whether the worker is to stop because the sink is gone, removed now or
// before. A sink that a new set gave another generation stays, and its worker
// goes on with that one. The generation is compared and the sink removed
// under h.mu, so no set can come between the two.
func (h *hub) retire(sink *webhookSink, id string) (stop bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.webhooks[sink.key] != sink {
		return true
	}
	return h.dropWebhook(sink.key, id)
}

// dropWebhook is clearWebhook for a caller that holds h.mu. It reports whether
// it removed the sink.
func (h *hub) dropWebhook(key store.SessionKey, id string) bool {
	sink := h.webhooks[key]
	if sink == nil {
		return false
	}
	if id != "" && !sink.serves(id) {
		return false
	}
	delete(h.webhooks, key)
	close(sink.done)
	sink.cancelPost()
	return true
}

// holdWebhookChange takes the webhook change lock of the session until the
// returned function is called. A webhook set or clear holds it from before
// its store write until the hub has the result (setWebhook, clearWebhook), so
// the changes of one session reach the store and the hub in the same order
// and the sink always serves the generation the last change stored. Without
// it a set that ran between the store write and the hub update of another
// set or clear would be undone in the hub and not in the store. The worker
// holds it from its check of the row after a POST until the result is
// recorded and the record acked (worker.settle), so no set or clear comes
// between the check and the ack. A session delete holds it while it tells the
// hub (Service.closeSession). The lock order is: the caller's hold, then
// this lock, then h.mu; nobody holds it across a POST. waits, when not nil,
// runs before the caller waits for a lock that is taken.
func (h *hub) holdWebhookChange(key store.SessionKey, waits func(store.SessionKey)) (release func()) {
	m := &h.changes[lockHash(key)%webhookChangeLocks]
	if !m.TryLock() {
		if waits != nil {
			waits(key)
		}
		m.Lock()
	}
	return m.Unlock
}
