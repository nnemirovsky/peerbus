package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// webhookBackoffBase and webhookBackoffMax bound the pause after a failed
	// delivery: it doubles from the first to the second, with full jitter.
	webhookBackoffBase = time.Second
	webhookBackoffMax  = 5 * time.Minute
	// webhookDisableFailures and webhookDisableSpan are the disable rule: this
	// many failures in a row, the run spanning at least this long.
	webhookDisableFailures = 20
	webhookDisableSpan     = time.Hour
	// reasonTokenGone is the disable reason of a webhook whose owner's token
	// no longer works.
	reasonTokenGone = "token no longer works"
)

// deliverTiming is what a test replaces to drive the deliverer without real
// time: how long a POST may take and how the worker waits and jitters.
type deliverTiming struct {
	// postTimeout bounds one POST.
	postTimeout time.Duration
	// after returns a channel that receives when d has passed.
	after func(d time.Duration) <-chan time.Time
	// jitter returns the wait for a backoff whose ceiling is ceiling.
	jitter func(ceiling time.Duration) time.Duration
}

func defaultDeliverTiming() deliverTiming {
	return deliverTiming{
		postTimeout: webhook.PostTimeout,
		after:       time.After,
		jitter:      func(ceiling time.Duration) time.Duration { return rand.N(ceiling + 1) },
	}
}

// deliveryID returns the id of the delivery of the record (log, seq) to a
// session, for the rewind count n of that log: "d_" and the first 16 bytes, in
// lower-case hex, of SHA-256 over the peer name of the session, its creation
// time (Unix nanoseconds on the broker's clock), the internal log id, seq and
// n, in decimal, each followed by a NUL but the last. A retry and a restart
// repeat it; a rewind changes it, and so does a session deleted and created
// again under the same name, whose rewind counts start over: the creation time
// tells the two apart.
func deliveryID(session string, created, logID, seq, rewinds int64) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%d\x00%d\x00%d", session, created, logID, seq, rewinds))
	return "d_" + hex.EncodeToString(sum[:16])
}

// outcome is what one step of a worker leads to.
type outcome int

const (
	// outProgress: a record was delivered or dropped, or the generation
	// changed; go on at once.
	outProgress outcome = iota
	// outIdle: there is nothing to deliver; wait for a wake-up.
	outIdle
	// outBackoff: the delivery failed; wait before the next try.
	outBackoff
	// outStop: the worker has no more to do.
	outStop
)

// worker delivers the records of one session to its webhook, one POST at a
// time, in the order a pull returns them.
type worker struct {
	s    *Service
	sink *webhookSink
	key  store.SessionKey
	// page holds the records read and not delivered yet; the first is the one
	// being delivered. pageOf is the generation (webhook row id) it was read
	// for: a page of another generation is dropped before the next record,
	// because the new generation can belong to a session deleted and created
	// again under the same name, whose records the old page is not.
	page   []store.MessageRow
	pageOf string
	// fails counts the failed deliveries in a row, for the backoff.
	fails int
}

// runDeliverer is the worker of a webhook sink. It returns when ctx ends, the
// hub drops the sink, or the webhook is disabled or gone.
func (s *Service) runDeliverer(ctx context.Context, sink *webhookSink) {
	w := &worker{s: s, sink: sink, key: sink.key}
	tick := time.NewTicker(s.cfg.keepAlive)
	defer tick.Stop()
	for ctx.Err() == nil {
		switch w.step(ctx) {
		case outStop:
			return
		case outProgress:
		case outIdle:
			if !w.wait(ctx, tick.C, nil) {
				return
			}
		case outBackoff:
			w.fails++
			if !w.wait(ctx, tick.C, s.deliver.after(w.backoff())) {
				return
			}
		}
	}
}

// backoffDoublings is how often the backoff doubles from webhookBackoffBase
// before it reaches webhookBackoffMax: from that many failures on the ceiling
// is the most, and a larger shift could overflow.
var backoffDoublings = bits.Len64(uint64(webhookBackoffMax / webhookBackoffBase))

// backoff returns the pause after the w.fails-th failure in a row.
func (w *worker) backoff() time.Duration {
	ceiling := webhookBackoffMax
	if shift := w.fails - 1; shift < backoffDoublings {
		ceiling = min(webhookBackoffBase<<shift, webhookBackoffMax)
	}
	return w.s.deliver.jitter(ceiling)
}

// wait blocks until the worker should look again. A nil timer is an idle wait,
// which a wake-up ends; with a timer (a backoff) a wake-up does not end it, so
// a failing receiver is not hit by every new message. A new set of the
// webhook ends either. The keep-alive tick is served inside the wait. It
// reports false when the worker is to stop.
func (w *worker) wait(ctx context.Context, tick <-chan time.Time, timer <-chan time.Time) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case <-w.sink.done:
			return false
		case <-w.sink.changed:
			w.fails = 0
			return true
		case <-w.sink.wake:
			if timer == nil {
				return true
			}
		case <-timer:
			return true
		case <-tick:
			if !w.keepAlive(ctx) {
				return false
			}
		}
	}
}

// holdOwner takes the owner's hold for a step of the worker. It returns nil,
// with what to do instead, when the hold failed (lost) or ctx ended while the
// worker waited for it: a worker writes nothing after its context ended, and a
// hold can be slow to come while a hand-over runs.
func (w *worker) holdOwner(ctx context.Context, id string, owner Caller) (func(), outcome) {
	release, err := w.s.hold(owner)
	switch {
	case ctx.Err() != nil:
		if err == nil {
			release()
		}
		return nil, outStop
	case err != nil:
		return nil, w.lost(id, err)
	}
	return release, outProgress
}

// keepAlive does what is due once per keep-alive interval: it takes the owner's
// hold, which checks the token and the policy, and records that the session is
// in use, so a session that only has a webhook does not expire and a token that
// stopped working is noticed within one interval. It reports false when the
// worker is to stop.
func (w *worker) keepAlive(ctx context.Context) bool {
	id, owner := w.sink.generation()
	release, out := w.holdOwner(ctx, id, owner)
	if release == nil {
		return out != outStop
	}
	defer release()
	err := w.s.store.TouchSession(w.key)
	switch {
	case errors.Is(err, store.ErrUnknownSession):
		return w.leave(id) != outStop
	case err != nil:
		w.s.log.Warn("webhook keep-alive failed", "session", w.key.Peer(), "err", err)
	}
	return true
}

// leave is what a worker does when its generation id has no row to serve: it
// stops, unless the sink serves another generation by now (a new set), which
// it goes on with. A sink that still serves the id is cleared. Whether the
// sink still serves the id is decided by the hub when it removes the sink
// (hub.retire), never before: a set that lands between a look and the removal
// would leave a sink that no worker serves.
func (w *worker) leave(id string) outcome {
	if hook := w.s.hooks.leaving; hook != nil {
		hook(w.key)
	}
	if w.s.hub.retire(w.sink, id) {
		return outStop
	}
	return outProgress
}

// lost handles a failed hold of the owner. A token that was revoked or has
// expired, or a login the policy no longer serves, disables the webhook; any
// other failure decides nothing and the worker tries again after a backoff.
func (w *worker) lost(id string, err error) outcome {
	var apiErr *wire.Error
	if errors.As(err, &apiErr) && (apiErr.Code == wire.CodeUnauthorized || apiErr.Code == wire.CodeForbidden) {
		if w.s.disableWebhook(w.key, id, reasonTokenGone, "") != nil {
			return outBackoff
		}
		return w.leave(id)
	}
	w.s.log.Warn("webhook owner not checked", "session", w.key.Peer(), "err", err)
	return outBackoff
}

// posting is a delivery that is ready to go out: the record, how it is
// classified, where it goes, and the generation it belongs to.
type posting struct {
	row        store.MessageRow
	surfaced   trust.Surfaced
	target     webhookTarget
	deliveryID string
	id         string
	owner      Caller
}

// step delivers the next record, or finds out why it cannot.
func (w *worker) step(ctx context.Context) outcome {
	attempt, id, owner, end := w.sink.beginAttempt(ctx)
	defer end()

	if w.sink.superseded(id) {
		return w.leave(id)
	}
	p, out := w.prepare(ctx, id, owner)
	if p == nil {
		return out
	}
	if hook := w.s.hooks.posting; hook != nil {
		hook(w.key)
	}

	// The POST runs outside any hold.
	now := w.s.now()
	body, err := webhook.Build(p.surfaced, p.deliveryID, w.key.Peer(), now)
	if err != nil {
		w.s.log.Error("webhook body not built", "session", w.key.Peer(), "err", err)
		return outBackoff
	}
	postCtx, cancel := context.WithTimeout(attempt, w.s.deliver.postTimeout)
	status, postErr := w.s.webhooks.client.Post(postCtx, p.target.url, p.target.headers(body, p.deliveryID, now), body)
	cancel()

	// A worker writes nothing after its context ended, and nothing for a
	// generation the sink has left.
	if ctx.Err() != nil {
		return outStop
	}
	if w.sink.superseded(id) {
		return w.leave(id)
	}
	return w.settle(ctx, p, status, postErr)
}

// prepare runs the part of a delivery that needs the owner's hold: it checks the
// webhook row, reads the next record, classifies it and hands it. It returns
// the posting, or nil with what to do instead.
func (w *worker) prepare(ctx context.Context, id string, owner Caller) (*posting, outcome) {
	s := w.s
	release, out := w.holdOwner(ctx, id, owner)
	if release == nil {
		return nil, out
	}
	defer release()

	row, out, ok := w.liveRow(id)
	if !ok {
		return nil, out
	}
	target, err := s.openWebhook(row)
	if err != nil {
		// The key changed under a running worker: nothing is written, the
		// webhook stays as it is and is inactive at the next start.
		s.log.Warn("webhook inactive", "session", w.key.Peer(), "reason", wire.InactiveKey)
		return nil, w.leave(id)
	}
	switch err := s.store.TouchSession(w.key); {
	case errors.Is(err, store.ErrUnknownSession):
		return nil, w.leave(id)
	case err != nil:
		s.log.Warn("webhook session not touched", "session", w.key.Peer(), "err", err)
		return nil, outBackoff
	}

	next, out, err := w.nextRecord(id)
	if err != nil {
		s.log.Warn("webhook records not read", "session", w.key.Peer(), "err", err)
		return nil, outBackoff
	}
	if next == nil {
		return nil, out
	}
	next.target, next.id, next.owner = target, id, owner
	return next, outProgress
}

// liveRow reads the webhook row of the generation id, for a caller that holds
// the owner's hold. ok is false when there is no row to serve, with what to do
// instead: a row that is gone or disabled leaves, and a failed read backs off.
func (w *worker) liveRow(id string) (row store.Webhook, out outcome, ok bool) {
	row, err := w.s.store.GetWebhookByID(id)
	switch {
	case errors.Is(err, store.ErrUnknownWebhook):
		return store.Webhook{}, w.leave(id), false
	case err != nil:
		w.s.log.Warn("webhook not read", "session", w.key.Peer(), "err", err)
		return store.Webhook{}, outBackoff, false
	case !row.Disabled.IsZero():
		return store.Webhook{}, w.leave(id), false
	}
	return row, outProgress, true
}

// nextRecord returns the record to deliver next for the generation id, handed
// to the session. It reads under the placement lock of the session, so a
// cursor is never placed halfway through: the page, the rewind counts and the
// replays belong to one placement. A page kept from another generation is
// dropped and read again, and so is the failure count of the backoff: a set
// can reuse the sink for a session deleted and created again under the same
// name, and the old page holds records of the deleted session (an inbox the
// delete removed, a broadcast from before the new session existed). A record
// that fails rule 1 is handed, acked and logged here, and nothing is returned
// for it.
func (w *worker) nextRecord(id string) (*posting, outcome, error) {
	s := w.s
	defer s.hub.holdPlacement(w.key)()
	if w.pageOf != id {
		w.page, w.pageOf, w.fails = nil, id, 0
	}
	if len(w.sink.takeResets()) > 0 {
		w.page = nil
	}
	if len(w.page) == 0 {
		rows, _, err := s.store.Unread(w.key, streamPageSize, s.cfg.pageBytes, nil)
		if err != nil {
			return nil, outBackoff, err
		}
		w.page = rows
	}
	if len(w.page) == 0 {
		return nil, outIdle, nil
	}
	row := w.page[0]
	replaying, err := s.store.Replays(w.key)
	if err != nil {
		return nil, outBackoff, err
	}
	rewinds, err := s.store.Rewinds(w.key)
	if err != nil {
		return nil, outBackoff, err
	}
	sess, err := s.store.GetSession(w.key)
	if err != nil {
		return nil, outBackoff, err
	}
	surfaced := surfaceOf(row, w.key.Peer())
	if err := s.handing(w.key, replaying, row); err != nil {
		return nil, outBackoff, err
	}
	if surfaced.Tier == trust.TierInvalid {
		s.log.Warn("invalid record not delivered to the webhook", "session", w.key.Peer(),
			"id", row.ID, "reason", surfaced.Note)
		if err := s.ackRow(w.key, row); err != nil {
			return nil, outBackoff, err
		}
		w.page = w.page[1:]
		return nil, outProgress, nil
	}
	return &posting{
		row:        row,
		surfaced:   surfaced,
		deliveryID: deliveryID(w.key.Peer(), sess.Created.UnixNano(), row.LogID, row.Seq, rewinds[row.LogID]),
	}, outProgress, nil
}

// ackRow acks a record for the session as a consumer that was handed it would
// (store.Ack, with all its fences) and records the ack in the audit log when
// it was applied.
func (s *Service) ackRow(key store.SessionKey, row store.MessageRow) error {
	applied, err := s.store.Ack(key, row.Log, row.Seq)
	if err != nil {
		return fmt.Errorf("ack: %w", err)
	}
	if applied {
		s.auditEvent(ackEvent{Session: key.Peer(), LogKind: string(row.Log.Kind), LogName: row.Log.Name, Seq: row.Seq})
	}
	return nil
}

// settle records the result of a POST. It takes the owner's hold again, and
// reads the webhook row by id: a row that is gone (replaced, cleared, handed
// over) means nothing is acked and nothing recorded, and the record comes
// again to whatever sink the session has next. On a 2xx the delivery and the
// success are recorded and then the record is acked. Otherwise the failure is
// counted, and the webhook is disabled on a 410 or by the disable rule, which
// is applied to the failure run the store returns; a failure that could not be
// recorded, or a disable that could not be stored, backs off.
//
// The check of the row and everything recorded for it run under the session's
// webhook change lock (hub.holdWebhookChange), as one change of the session's
// webhook: the owner's hold is shared with a set or clear by the same login,
// so without the lock a set could replace the row after the check and the old
// generation would still ack the record, which the session's new webhook
// then never gets. A set or clear waits until the result is recorded, and
// one that came first leaves no row to find. The lock order is the owner's
// hold, then the change lock, then h.mu (leave, hub.retire); the POST runs
// under none of them.
func (w *worker) settle(ctx context.Context, p *posting, status int, postErr error) outcome {
	s := w.s
	release, out := w.holdOwner(ctx, p.id, p.owner)
	if release == nil {
		return out
	}
	defer release()
	defer s.hub.holdWebhookChange(w.key, nil)()

	if _, out, ok := w.liveRow(p.id); !ok {
		return out
	}
	if hook := s.hooks.settling; hook != nil {
		hook(w.key)
	}
	class := webhook.ErrorClass(postErr, status)
	if class == "" {
		// The delivery and its result are recorded before the ack, as a
		// record is delivered before it is acked on every other way out:
		// whoever sees the record acked sees the delivery in the audit log
		// and the webhook's success. An ack that fails leaves the record for
		// the next POST, which is a delivery of its own.
		s.delivered(p.row.ID, w.key.Peer(), viaWebhook)
		if err := s.store.RecordWebhookSuccess(p.id); err != nil {
			s.log.Warn("webhook result not recorded", "session", w.key.Peer(), "err", err)
		}
		if err := s.ackRow(w.key, p.row); err != nil {
			s.log.Warn("webhook delivery not acked", "session", w.key.Peer(), "err", err)
			return outBackoff
		}
		w.page = w.page[1:]
		w.fails = 0
		return outProgress
	}

	failures, first, err := s.store.RecordWebhookFailure(p.id, class)
	switch {
	case errors.Is(err, store.ErrUnknownWebhook):
		return w.leave(p.id)
	case err != nil:
		s.log.Warn("webhook result not recorded", "session", w.key.Peer(), "err", err)
		return outBackoff
	}
	if status == http.StatusGone || (failures >= webhookDisableFailures && s.now().Sub(first) >= webhookDisableSpan) {
		if s.disableWebhook(w.key, p.id, class, p.target.url) != nil {
			return outBackoff
		}
		return w.leave(p.id)
	}
	return outBackoff
}

// disableWebhook disables the webhook of the given generation with a reason
// and records the event; the caller then leaves the generation (worker.leave),
// so whoever sees the sink gone sees the event. A generation that is gone, or
// disabled already, is left alone and is no error, so a late disable cannot
// touch the webhook that replaced it. A store write that failed is returned
// and the sink must stay: its row is still active, and a worker that left it
// would leave a webhook that nothing delivers to and nothing starts again
// before a restart. The caller backs off and the next step comes to the
// disable again. rawURL is named in the log through logURL, when it is known.
func (s *Service) disableWebhook(key store.SessionKey, id, reason, rawURL string) error {
	disabled, err := s.store.DisableWebhook(id, reason)
	if err != nil {
		s.log.Warn("webhook not disabled", "session", key.Peer(), "err", err)
		return err
	}
	if disabled {
		s.auditEvent(webhookDisableEvent{Session: key.Peer(), Reason: reason})
		s.log.Warn("webhook disabled", "session", key.Peer(), "url", logURL(rawURL), "reason", reason)
	}
	return nil
}
