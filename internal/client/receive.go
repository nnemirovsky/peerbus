package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"

	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Accept is what a receiver lets through to its surfaces.
type Accept int

const (
	// AcceptAny surfaces every message that is not invalid. A message whose
	// keys could not be looked up is surfaced as attested, with its note.
	AcceptAny Accept = iota
	// AcceptSigned surfaces signed messages only. A final attested message
	// is dropped like an invalid one (logged, acked, never surfaced); a
	// message whose keys could not be looked up is a failure to consume it
	// (UncheckedError): it is not acked and not dropped, and it holds back
	// its own log, and no other, until it can be checked (Holdback).
	AcceptSigned
)

// UncheckedError says a record could not be checked yet by a receiver that
// accepts signed messages only: the keys of its sender could not be looked up.
// The record must stay unread: it is not acked, and the consumer reads it
// again from its cursor. It holds back its log (Holdback): nothing behind it
// in that log is consumed meanwhile, while the other logs go on.
type UncheckedError struct {
	// ID is the message id.
	ID string
	// Log and Seq are where the record is.
	Log wire.LogRef
	Seq int64
	// Note is why the check could not be made.
	Note string
}

// Error returns the id and the reason.
func (e *UncheckedError) Error() string {
	return fmt.Sprintf("message %s could not be checked and stays unread: %s", wire.Echo(e.ID), wire.Echo(e.Note))
}

// Receiver decides what a consumer does with the records it was sent: it
// classifies each one, drops what is invalid or already seen, and works out
// the acks. It makes no call; the caller sends the acks when it wants to.
type Receiver struct {
	// Self is the receiving peer name "<login>/<session>"; a direct record
	// addressed to anyone else is invalid.
	Self string
	// Verifiers check signatures; a record whose algorithm has none is
	// attested, not signed.
	Verifiers []trust.Verifier
	// Accept is what the receiver lets through. The zero value is
	// AcceptAny.
	Accept Accept
	// Dedupe remembers the ids that were surfaced and whose ack is not
	// confirmed yet, so that a redelivery is not shown twice. Nil disables
	// the check.
	Dedupe *Dedupe
	// Logger receives one line per dropped invalid record. Nil means none
	// are written.
	Logger *slog.Logger
}

func (r *Receiver) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Examine classifies one record under ctx, which bounds its key lookups.
// surface is true when the record is new and acceptable and a surface should
// show it. A dropped record (invalid, attested under AcceptSigned, or an id
// seen before) is not shown but is still consumed: the caller acks it.
//
// A non-nil error is an *UncheckedError: under AcceptSigned the record's keys
// could not be looked up. The record is neither shown nor dropped, its id is
// not marked as seen, and the caller must not ack it, nor anything behind it
// in its log: the caller holds that log back (Holdback) and goes on with the
// others.
//
// An id is marked as seen by Examine, and the caller owes it a Forget: once
// the ack that covers the record was confirmed, or when it failed to consume
// the record, so that the redelivery counts as new. An id is never kept past
// its ack: the record of a confirmed ack comes back only through a deliberate
// rewind of the cursor, and that replay must be surfaced again.
func (r *Receiver) Examine(ctx context.Context, msg wire.Message) (s trust.Surfaced, surface bool, err error) {
	s = trust.Surfaced{Message: msg, Result: trust.ClassifyContext(ctx, msg, r.Self, r.Verifiers...)}
	if s.Tier == trust.TierInvalid {
		r.logger().Warn("dropped an invalid message",
			"id", msg.ID, "from", msg.Attestation.From, "reason", s.Note)
		return s, false, nil
	}
	if r.Accept == AcceptSigned && s.Tier != trust.TierSigned {
		if s.Unchecked {
			return s, false, &UncheckedError{ID: msg.ID, Log: msg.Log, Seq: msg.Seq, Note: s.Note}
		}
		r.logger().Warn("dropped a message that is not signed",
			"id", msg.ID, "from", msg.Attestation.From, "reason", s.Note)
		return s, false, nil
	}
	if r.Dedupe != nil && r.Dedupe.Seen(msg.ID) {
		return s, false, nil
	}
	return s, true, nil
}

// Forget drops ids from the seen-id cache. A consumer calls it for every
// record of a batch once the ack that covers the batch was confirmed, and for
// a record it could not consume. Ids the cache does not hold are ignored.
func (r *Receiver) Forget(ids ...string) {
	if r.Dedupe == nil {
		return
	}
	for _, id := range ids {
		r.Dedupe.Forget(id)
	}
}

// ForgetAll empties the seen-id cache. It is for the moment a consumer knows
// that none of its acks is outstanding any more.
func (r *Receiver) ForgetAll() {
	if r.Dedupe != nil {
		r.Dedupe.Reset()
	}
}

// Filter examines a batch in order. It returns the records to show and the
// cumulative ack per log that covers every record examined, dropped ones
// included, in the order the logs first appear. The ids of the batch stay in
// the seen-id cache until the caller, having sent those acks, calls Forget
// for them.
//
// A record Examine reports as unchecked holds back its log: it and the
// records behind it in that log are not examined and covered by no ack, so
// the caller keeps none of them; the records of the other logs are examined
// as usual. err is then the *UncheckedError of each log held back (the
// first one when there is one, joined otherwise). FilterHeld is Filter with
// the holdback in the caller's hands.
func (r *Receiver) Filter(ctx context.Context, msgs []wire.Message) (surface []trust.Surfaced, acks []wire.AckEntry, err error) {
	var held Holdback
	surface, acks, _ = r.FilterHeld(ctx, msgs, &held)
	return surface, acks, held.Err()
}

// FilterHeld is Filter for a consumer that reads several batches in one
// pass: a record of a log held already is skipped (not examined, not acked),
// and an unchecked record adds its log to held. consumed is the records that
// were examined and are covered by acks, in order: the ones shown and the
// ones dropped.
func (r *Receiver) FilterHeld(ctx context.Context, msgs []wire.Message, held *Holdback) (surface []trust.Surfaced, acks []wire.AckEntry, consumed []wire.Message) {
	for _, msg := range msgs {
		if held.Holds(msg.Log) {
			continue
		}
		s, ok, err := r.Examine(ctx, msg)
		if err != nil {
			var unchecked *UncheckedError
			if !errors.As(err, &unchecked) {
				// Examine fails with nothing else; a record it could not
				// examine holds its log back all the same
				unchecked = &UncheckedError{ID: msg.ID, Log: msg.Log, Seq: msg.Seq, Note: err.Error()}
			}
			held.Hold(unchecked)
			continue
		}
		if ok {
			surface = append(surface, s)
		}
		consumed = append(consumed, msg)
		acks = RaiseAck(acks, msg.Log, msg.Seq)
	}
	return surface, acks, consumed
}

// Holdback is the logs a consumer holds back in one pass over its unread
// records: the logs of the records a receiver that accepts signed messages
// only could not check. Nothing of a log held back is consumed or acked from
// its unchecked record on, while the consumer goes on with the other logs;
// the next pass reads the log again from its cursor. The zero value holds
// nothing. A Holdback is not safe for concurrent use.
type Holdback struct {
	held []*UncheckedError
}

// Hold holds back the log of err. A log already held keeps its first record.
func (h *Holdback) Hold(err *UncheckedError) {
	if !h.Holds(err.Log) {
		h.held = append(h.held, err)
	}
}

// Holds reports whether log is held back.
func (h *Holdback) Holds(log wire.LogRef) bool {
	for _, e := range h.held {
		if e.Log == log {
			return true
		}
	}
	return false
}

// Len is the number of logs held back.
func (h *Holdback) Len() int { return len(h.held) }

// Err returns nil when no log is held back, the *UncheckedError of the one
// log that is, or the errors of all of them joined, in the order they were
// held (errors.As finds the first).
func (h *Holdback) Err() error {
	switch len(h.held) {
	case 0:
		return nil
	case 1:
		return h.held[0]
	}
	errs := make([]error, len(h.held))
	for i, e := range h.held {
		errs[i] = e
	}
	return errors.Join(errs...)
}

// Floors returns floors with a floor for every log held back that is above
// any seq: a pull with them returns nothing more of those logs, and the
// records of the other logs behind them.
func (h *Holdback) Floors(floors []wire.PullFloor) []wire.PullFloor {
	for _, e := range h.held {
		floors = append(floors, wire.PullFloor{Log: e.Log, Seq: math.MaxInt64})
	}
	return floors
}

// RaiseAck returns acks with the entry of log raised to at least seq, added
// at the end when the log has none yet. Acks are cumulative per log, so the
// highest seq of a log is all a consumer has to keep.
func RaiseAck(acks []wire.AckEntry, log wire.LogRef, seq int64) []wire.AckEntry {
	for i := range acks {
		if acks[i].Log == log {
			acks[i].Seq = max(acks[i].Seq, seq)
			return acks
		}
	}
	return append(acks, wire.AckEntry{Log: log, Seq: seq})
}

// Floors returns the `after` floors of a pull that skip what acks cover: the
// same positions, as a request that moves no cursor.
func Floors(acks []wire.AckEntry) []wire.PullFloor {
	if len(acks) == 0 {
		return nil
	}
	floors := make([]wire.PullFloor, len(acks))
	for i, a := range acks {
		floors[i] = wire.PullFloor(a)
	}
	return floors
}
