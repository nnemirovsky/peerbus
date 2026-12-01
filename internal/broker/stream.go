package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// streamPageSize is the most records a stream reads from the store in
	// one query. The byte budget of a page (Config.pageBytes) ends a read
	// earlier when the records are large.
	streamPageSize = 500
	// pingComment is the comment line a stream writes as its keep-alive.
	pingComment = "ping"
	// keptBufferBytes is the largest write buffer a stream keeps between two
	// events. A record near the size limit grows the buffer far beyond what
	// the next events need.
	keptBufferBytes = 64 << 10
	// placementLocks is the number of locks that order stream reads against
	// cursor placements.
	placementLocks = 64
)

var (
	// errStreamEnded says that the hub ended a stream; the stream's ending
	// holds the reason.
	errStreamEnded = errors.New("broker: the stream was ended")
	// errStreamWrite marks a failed write to a stream: the client is gone or
	// has stopped reading, so there is nobody left to tell.
	errStreamWrite = errors.New("broker: writing to the stream failed")
)

// streamHooks lets a test of this package watch an event stream from the
// inside. A broker in production has none.
type streamHooks struct {
	// backlogRead runs after a stream read a page of its backlog from the
	// store and before it writes that page.
	backlogRead func(store.SessionKey)
	// detached runs when the handler of a stream has left the hub and is
	// about to return.
	detached func(store.SessionKey)
	// posting runs when a webhook worker has prepared a delivery, handed its
	// record and released its hold, and is about to post it.
	posting func(store.SessionKey)
	// webhookWaits runs when a webhook set or clear finds the change lock of
	// its session taken (hub.holdWebhookChange) and is about to wait for it.
	webhookWaits func(store.SessionKey)
	// webhookStored runs when a webhook set or clear has written the store
	// and has not told the hub yet.
	webhookStored func(store.SessionKey)
	// leaving runs when a webhook worker found no row for its generation and
	// is about to retire it (worker.leave).
	leaving func(store.SessionKey)
}

// ending is why the hub ended a stream: the event the stream closes with.
// The zero ending is a shutdown of the broker, which has no closing event.
type ending struct {
	// event is wire.EventReplaced, wire.EventError or empty.
	event string
	// err is the data of an error event.
	err *wire.Error
}

// pushState is what the hub keeps for any push sink of a session, an event
// stream or a webhook worker: a pending wake-up and the cursor placements the
// sink has not looked at yet.
type pushState struct {
	// wake holds at most one pending wake-up: there may be something new to
	// send. A wake-up for a sink that is already woken is dropped, because
	// one look at the store finds everything.
	wake chan struct{}

	mu sync.Mutex
	// resets holds, per log id, a cursor the session's subscription was
	// placed at since the sink last looked: the sink forgets what it sent
	// from that log and reads it again from the cursor.
	resets map[int64]int64
}

func newPushState() pushState { return pushState{wake: make(chan struct{}, 1)} }

// wakeUp tells the sink to look at the store again.
func (p *pushState) wakeUp() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// reset makes the sink read the log again from cursor, and wakes it.
func (p *pushState) reset(logID, cursor int64) {
	p.mu.Lock()
	if p.resets == nil {
		p.resets = make(map[int64]int64)
	}
	p.resets[logID] = cursor
	p.mu.Unlock()
	p.wakeUp()
}

// takeResets returns the resets that arrived since the last call.
func (p *pushState) takeResets() map[int64]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	resets := p.resets
	p.resets = nil
	return resets
}

// stream is the hub's side of one event stream: what the rest of the broker
// uses to reach the goroutine that writes to the client.
type stream struct {
	pushState
	key store.SessionKey
	// done is closed when the hub ends the stream. end is set before that
	// and never changes afterwards.
	done chan struct{}
	end  ending
}

func newStream(key store.SessionKey) *stream {
	return &stream{pushState: newPushState(), key: key, done: make(chan struct{})}
}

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
	current, _ := w.generation()
	return current != id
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

// hub holds the push sinks of the attached sessions: event streams and
// active webhooks. A session has at most one sink, of one kind: a second
// stream for a session replaces the first, a webhook ends the stream, and a
// stream cannot attach to a session that has a webhook. The hub keeps nothing
// durable; after a restart every client attaches again and reads on from its
// cursors, and the webhooks are loaded from the store.
//
// A hub is safe for concurrent use.
type hub struct {
	store *store.Store
	log   *slog.Logger

	// mu guards streams, webhooks and closed. A key is in at most one of the
	// two maps.
	mu       sync.Mutex
	streams  map[store.SessionKey]*stream
	webhooks map[store.SessionKey]*webhookSink
	// closed is set by shutdown: the hub takes no stream or webhook any more.
	closed bool
	// spawn is what the worker of a sink runs (Service.runDeliverer), set
	// when the Service builds the hub. runCtx is set by run, once the
	// broker's background work started: the context the webhook workers live
	// in. A sink that arrives before gets its worker then.
	spawn  func(context.Context, *webhookSink)
	runCtx context.Context
	// stopped is set by stop: no worker is started any more.
	stopped bool
	// workers counts the running webhook workers.
	workers sync.WaitGroup

	// placement orders the reads of a stream against the placement of a
	// cursor; see placementLock.
	placement [placementLocks]sync.Mutex
	// changes orders the webhook sets and clears of a session; see
	// holdWebhookChange.
	changes [placementLocks]sync.Mutex
}

func newHub(st *store.Store, log *slog.Logger) *hub {
	return &hub{
		store:    st,
		log:      log,
		streams:  make(map[store.SessionKey]*stream),
		webhooks: make(map[store.SessionKey]*webhookSink),
	}
}

// attach registers a new stream for the session and returns it. A stream the
// session had before is ended with the event "replaced". A session that has a
// webhook sink refuses it with "webhook_active", and a hub that was shut down
// with "internal".
func (h *hub) attach(key store.SessionKey) (*stream, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, wire.Internal("the broker is shutting down")
	}
	if h.webhooks[key] != nil {
		return nil, errWebhookActive(key)
	}
	if old := h.streams[key]; old != nil {
		h.end(old, ending{event: wire.EventReplaced})
	}
	st := newStream(key)
	h.streams[key] = st
	return st, nil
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
	sink.genMu.Lock()
	sink.id, sink.owner = id, owner
	sink.genMu.Unlock()
	sink.cancelPost()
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
// given generation id; an empty id matches any. The delivery in flight is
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
	sink.genMu.Lock()
	same := id == "" || sink.id == id
	sink.genMu.Unlock()
	if !same {
		return false
	}
	delete(h.webhooks, key)
	close(sink.done)
	sink.cancelPost()
	return true
}

// detach takes a stream out of the hub when its handler returns. A stream
// that was replaced or ended is out already; the stream that took its place
// stays.
func (h *hub) detach(st *stream) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams[st.key] == st {
		delete(h.streams, st.key)
	}
}

// end takes a stream out of the hub and tells its handler why. The caller
// holds h.mu and found st in h.streams, so a stream is ended once.
func (h *hub) end(st *stream, why ending) {
	delete(h.streams, st.key)
	st.end = why
	close(st.done)
}

// sink names the push sink of the session: wire.SinkStream, wire.SinkWebhook
// or "".
func (h *hub) sink(key store.SessionKey) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.streams[key] != nil:
		return wire.SinkStream
	case h.webhooks[key] != nil:
		return wire.SinkWebhook
	}
	return ""
}

// idle reports whether no sink is attached at all.
func (h *hub) idle() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams) == 0 && len(h.webhooks) == 0
}

// wake wakes the sinks of the given sessions that are attached.
func (h *hub) wake(keys ...store.SessionKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, key := range keys {
		if st := h.streams[key]; st != nil {
			st.wakeUp()
		}
		if w := h.webhooks[key]; w != nil {
			w.wakeUp()
		}
	}
}

// wakeAll wakes every attached sink.
func (h *hub) wakeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, st := range h.streams {
		st.wakeUp()
	}
	for _, w := range h.webhooks {
		w.wakeUp()
	}
}

// notify wakes the attached sessions that read a log a message was just
// appended to: every session for the broadcast log, the owner for an inbox,
// the subscribers for a topic. The message is committed before notify runs,
// so a sink that attaches or subscribes at the same moment finds it in the
// store either way.
func (h *hub) notify(ref wire.LogRef, logID int64) {
	switch ref.Kind {
	case wire.KindBroadcast:
		h.wakeAll()
	case wire.KindDirect:
		if login, name, err := wire.SplitPeer(ref.Name); err == nil {
			h.wake(store.SessionKey{Login: login, Name: name})
		}
	default:
		if h.idle() {
			return
		}
		readers, err := h.store.Subscribers(logID)
		if err != nil {
			// A sink that is woken for nothing finds nothing; one that is not
			// woken waits for the next message.
			h.log.Warn("subscribers of a log not read, waking every stream", "err", err)
			h.wakeAll()
			return
		}
		h.wake(readers...)
	}
}

// placementLock returns the lock that orders the reads of a session's stream
// and the placements of its cursors. A fixed set of locks serves every
// session, so nothing has to be cleaned up when a session goes.
func (h *hub) placementLock(key store.SessionKey) *sync.Mutex {
	return &h.placement[lockIndex(key)]
}

// lockIndex returns the index of the session in a fixed set of locks.
func lockIndex(key store.SessionKey) uint32 {
	sum := fnv.New32a()
	_, _ = sum.Write([]byte(key.Login))
	_, _ = sum.Write([]byte{'/'})
	_, _ = sum.Write([]byte(key.Name))
	return sum.Sum32() % placementLocks
}

// holdWebhookChange takes the webhook change lock of the session until the
// returned function is called. A webhook set or clear holds it from before
// its store write until the hub has the result (setWebhook, clearWebhook), so
// the changes of one session reach the store and the hub in the same order
// and the sink always serves the generation the last change stored. Without
// it a set that ran between the store write and the hub update of another
// set or clear would be undone in the hub and not in the store. The lock is
// taken under the caller's hold and before h.mu. waits, when not nil, runs
// before the caller waits for a lock that is taken.
func (h *hub) holdWebhookChange(key store.SessionKey, waits func(store.SessionKey)) (release func()) {
	m := &h.changes[lockIndex(key)]
	if !m.TryLock() {
		if waits != nil {
			waits(key)
		}
		m.Lock()
	}
	return m.Unlock
}

// holdPlacement takes the placement lock of the session until the returned
// function is called. A caller that places a cursor of the session holds it
// from before the write to the store until it has told the stream with
// subscriptionChanged, and the stream reads the store under the same lock,
// so the stream sees the new cursor and the reset together or neither. A
// read that lands between the two would send the records of the new cursor,
// the client would ack some of them, and the reset would then make the
// stream read again from the moved cursor and send the rest a second time.
func (h *hub) holdPlacement(key store.SessionKey) (release func()) {
	m := h.placementLock(key)
	m.Lock()
	return m.Unlock
}

// subscriptionChanged tells the session's stream that its cursor on the log
// was placed at cursor, or with cursor 0 that the session stopped reading
// the log. The stream forgets what it sent from that log and reads it again
// from the cursor, so the backlog of a new or rewound subscription arrives
// without a new post.
func (h *hub) subscriptionChanged(key store.SessionKey, logID, cursor int64) {
	h.mu.Lock()
	st := h.streams[key]
	w := h.webhooks[key]
	h.mu.Unlock()
	if st != nil {
		st.reset(logID, cursor)
	}
	if w != nil {
		w.reset(logID, cursor)
	}
}

// closeSession ends the stream of the session, if it has one, with an error
// event that carries why, and removes its webhook sink.
func (h *hub) closeSession(key store.SessionKey, why *wire.Error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if st := h.streams[key]; st != nil {
		h.end(st, ending{event: wire.EventError, err: why})
	}
	h.dropWebhook(key, "")
}

// shutdown ends every stream without a closing event, removes every webhook
// sink and makes the hub refuse new ones.
func (h *hub) shutdown() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, st := range h.streams {
		h.end(st, ending{})
	}
	for key := range h.webhooks {
		h.dropWebhook(key, "")
	}
}

// eventWriter writes server-sent events to one client. Every event is
// flushed, and every write has a deadline, so a client that stops reading
// does not hold its stream forever.
//
// The deadline of an event is the time of transferTimeout for its size, as
// for a reply (writeJSON): timeout, and timeout again for every MiB. With one
// deadline for every size, a record that does not cross the client's line in
// that time is cut off in the middle, and it is the first record of the next
// attach as well, so the stream of its session never gets past it.
type eventWriter struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	timeout time.Duration
	buf     bytes.Buffer
}

func newEventWriter(w http.ResponseWriter, timeout time.Duration) *eventWriter {
	return &eventWriter{w: w, rc: http.NewResponseController(w), timeout: timeout}
}

// event writes one event with data as its JSON, on one line: the encoder
// escapes every line break inside a string. The characters <, > and & are
// written as they are, as in every other reply.
func (e *eventWriter) event(name string, data any) error {
	e.buf.WriteString("event: " + name + "\ndata: ")
	enc := json.NewEncoder(&e.buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(data); err != nil {
		e.buf.Reset()
		return fmt.Errorf("stream: encode the %s event: %w", name, err)
	}
	// Encode ended the data line; an empty line ends the event.
	e.buf.WriteByte('\n')
	return e.send()
}

// ping writes a comment line, which a client reads as a sign of life and
// otherwise ignores.
func (e *eventWriter) ping() error {
	e.buf.WriteString(": " + pingComment + "\n\n")
	return e.send()
}

// send writes what is in the buffer and flushes it, under a fresh deadline
// for that many bytes.
func (e *eventWriter) send() error {
	defer func() {
		if e.buf.Cap() > keptBufferBytes {
			e.buf = bytes.Buffer{}
		}
		e.buf.Reset()
	}()
	// A writer without deadlines still streams, so that alone is no failure.
	deadline := time.Now().Add(transferTimeout(e.timeout, e.buf.Len()))
	if err := e.rc.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return fmt.Errorf("%w: %v", errStreamWrite, err)
	}
	if _, err := e.w.Write(e.buf.Bytes()); err != nil {
		return fmt.Errorf("%w: %v", errStreamWrite, err)
	}
	if err := e.rc.Flush(); err != nil {
		return fmt.Errorf("%w: %v", errStreamWrite, err)
	}
	return nil
}

// delivery is one event stream at work: the goroutine of the HTTP request
// that reads the session's unread records and writes them to the client.
type delivery struct {
	s      *Service
	st     *stream
	caller Caller
	out    *eventWriter
	// tick fires once per keep-alive interval.
	tick <-chan time.Time
	// marks holds, per log id, the highest seq this stream has written. A
	// record is unread until the client acks it, so the cursor alone would
	// send it again on every wake-up.
	marks map[int64]int64
}

// serveStream answers GET /v2/stream?session=<name>: the event stream of the
// caller's session, which becomes the session's push sink.
//
// The stream starts with the event "hello", sends every unread record of the
// session as a "message" event, then "caught-up", and from there every
// record as it arrives in a log the session reads. A comment line goes out
// once per keep-alive interval. Nothing is acked here: a record comes back
// on the next attach until the client acks it with the ack operation.
//
// The stream ends when the client goes away, when another stream attaches
// for the session (event "replaced"), when the broker will not serve it any
// longer (event "error": the token stopped working, the login is not allowed
// any more, the session was deleted) or when the broker shuts down.
func (a *api) serveStream(w http.ResponseWriter, r *http.Request) {
	s := a.s
	if !a.allowMethod(w, r, http.MethodGet) {
		return
	}
	caller, st, err := a.attach(r)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	key := st.key
	defer func() {
		s.hub.detach(st)
		if s.hooks.detached != nil {
			s.hooks.detached(key)
		}
	}()

	h := w.Header()
	h.Set("Content-Type", wire.ContentTypeEventStream)
	noStore(h)
	h.Set("X-Accel-Buffering", "no")
	// The connection carries a write deadline when the stream ends, so it is
	// not handed to another request.
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusOK)

	ticker := time.NewTicker(s.cfg.keepAlive)
	defer ticker.Stop()
	d := &delivery{
		s:      s,
		st:     st,
		caller: caller,
		out:    newEventWriter(w, s.cfg.writeTimeout),
		tick:   ticker.C,
		marks:  make(map[int64]int64),
	}
	s.log.Debug("stream attached", "session", key.Peer())
	d.finish(r.Context(), d.run(r.Context()))
}

// attach authenticates the request of a stream and registers the stream of
// its session with the hub.
//
// It does both under one hold of the caller (Service.hold). A stream that is
// in the hub is ended by the hand-over of its login; one that is not there
// yet would be missed, and would then follow a session the new holder makes
// under the same name, until its next keep-alive.
//
// The stream joins the hub before it reads anything, so a message that is
// appended while the backlog is written wakes it and is not missed.
func (a *api) attach(r *http.Request) (Caller, *stream, error) {
	s := a.s
	caller, err := s.Authenticate(r.Context(), bearerToken(r))
	if err != nil {
		return Caller{}, nil, err
	}
	release, err := s.hold(caller)
	if err != nil {
		return Caller{}, nil, err
	}
	defer release()
	key, err := s.session(caller, r.URL.Query().Get(wire.StreamSessionParam))
	if err != nil {
		return Caller{}, nil, err
	}
	st, err := s.hub.attach(key)
	if err != nil {
		return Caller{}, nil, err
	}
	return caller, st, nil
}

// run writes the stream until it has to end, and returns why.
func (d *delivery) run(ctx context.Context) error {
	hello := wire.StreamHello{
		Session:          d.st.key.Peer(),
		ProtocolVersion:  wire.ProtocolVersion,
		KeepaliveSeconds: ceilSeconds(d.s.cfg.keepAlive),
	}
	if err := d.out.event(wire.EventHello, hello); err != nil {
		return err
	}
	if err := d.flush(ctx, true); err != nil {
		return err
	}
	if err := d.out.event(wire.EventCaughtUp, wire.Empty{}); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.st.done:
			return errStreamEnded
		case <-d.st.wake:
			if err := d.flush(ctx, false); err != nil {
				return err
			}
		case <-d.tick:
			if err := d.keepAlive(); err != nil {
				return err
			}
		}
	}
}

// flush writes every record the session has not acked and this stream has
// not written, page by page until nothing is left. backlog says that this is
// the first flush of the stream.
//
// Between two pages it gives way to whatever ends the stream and to a
// keep-alive that is due, so a long backlog delays neither.
func (d *delivery) flush(ctx context.Context, backlog bool) error {
	key := d.st.key
	peer := key.Peer()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.st.done:
			return errStreamEnded
		case <-d.tick:
			if err := d.keepAlive(); err != nil {
				return err
			}
		default:
		}
		rows, more, replaying, err := d.readUnread()
		if err != nil {
			return fmt.Errorf("stream: %w", err)
		}
		if backlog && d.s.hooks.backlogRead != nil {
			d.s.hooks.backlogRead(key)
		}
		for _, row := range rows {
			select {
			case <-d.st.done:
				return errStreamEnded
			default:
			}
			// Marked before it is written, so the ack of the client finds the
			// mark however fast it comes.
			if err := d.s.handing(key, replaying, row); err != nil {
				return fmt.Errorf("stream: %w", err)
			}
			if err := d.out.event(wire.EventMessage, record(row)); err != nil {
				return err
			}
			d.marks[row.LogID] = row.Seq
			d.s.delivered(row.ID, peer, viaStream)
		}
		if !more {
			return nil
		}
	}
}

// readUnread applies the resets that arrived and reads one page of the
// records the session has not acked and this stream has not written, and the
// logs of the session that are being replayed (see Service.handing). It runs
// under the placement lock of the session, so a cursor is never placed
// halfway through it: the page and the replays belong to one placement.
func (d *delivery) readUnread() (rows []store.MessageRow, more bool, replaying map[int64]bool, err error) {
	defer d.s.hub.holdPlacement(d.st.key)()
	for logID, cursor := range d.st.takeResets() {
		if cursor > 0 {
			d.marks[logID] = cursor
		} else {
			delete(d.marks, logID)
		}
	}
	rows, more, err = d.s.store.Unread(d.st.key, streamPageSize, d.s.cfg.pageBytes, d.marks)
	if err != nil || len(rows) == 0 {
		return nil, false, nil, err
	}
	replaying, err = d.s.store.Replays(d.st.key)
	if err != nil {
		return nil, false, nil, err
	}
	return rows, more, replaying, nil
}

// keepAlive does what is due once per keep-alive interval: it records that
// the session is in use, checks that the stream's caller may still read it,
// and writes a comment line so the client sees that the stream is alive.
//
// The check is the one of Authenticate, so a token that was revoked or has
// expired and a login the policy stopped serving end the stream within one
// interval, whichever way that came about.
func (d *delivery) keepAlive() error {
	key := d.st.key
	err := d.s.store.TouchSession(key)
	if errors.Is(err, store.ErrUnknownSession) {
		return unknownSession(key.Name)
	}
	if err != nil {
		return fmt.Errorf("stream: %w", err)
	}
	if err := d.s.recheck(d.caller); err != nil {
		return err
	}
	return d.out.ping()
}

// finish writes the closing event of a stream that ended for the given
// cause, when there is one to write and somebody to read it.
func (d *delivery) finish(ctx context.Context, cause error) {
	peer := d.st.key.Peer()
	reason := "client gone"
	var apiErr *wire.Error
	// When the hub ended the stream, that is the cause, whatever the handler
	// noticed first: a shutdown of the server ends the stream and the
	// context of its request in the same moment.
	select {
	case <-d.st.done:
		cause = errStreamEnded
	default:
	}
	switch {
	case errors.Is(cause, errStreamEnded):
		switch end := d.st.end; end.event {
		case wire.EventReplaced:
			reason = "replaced"
			_ = d.out.event(wire.EventReplaced, wire.Empty{})
		case wire.EventError:
			reason = end.err.Code
			_ = d.out.event(wire.EventError, end.err)
		default:
			reason = "shutdown"
		}
	case errors.Is(cause, errStreamWrite):
		// The server cancels the context of a request whose write failed, so
		// this case comes before the next one.
		reason = cause.Error()
	case ctx.Err() != nil:
	case errors.As(cause, &apiErr):
		reason = apiErr.Code
		_ = d.out.event(wire.EventError, apiErr)
	default:
		// A failure of the broker itself. The client learns only that, and
		// attaches again.
		reason = wire.CodeInternal
		d.s.log.Error("stream failed", "session", peer, "err", cause)
		_ = d.out.event(wire.EventError, wire.Internal(internalMessage))
	}
	d.s.log.Debug("stream closed", "session", peer, "reason", reason)
}
