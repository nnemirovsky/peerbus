package client

import (
	"log/slog"

	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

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
	// Dedupe remembers the ids that were surfaced and whose ack is not
	// confirmed yet, so that a redelivery is not shown twice. Nil disables
	// the check.
	Dedupe *Dedupe
	// Log receives one line per dropped invalid record. Nil means
	// slog.Default.
	Log *slog.Logger
}

func (r *Receiver) logger() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// Examine classifies one record. surface is true when the record is new and
// valid and a surface should show it. A dropped record (invalid, or an id
// seen before) is not shown but is still consumed: the caller acks it.
//
// An id is marked as seen by Examine, and the caller owes it a Forget: once
// the ack that covers the record was confirmed, or when it failed to consume
// the record, so that the redelivery counts as new. An id is never kept past
// its ack: the record of a confirmed ack comes back only through a deliberate
// rewind of the cursor, and that replay must be surfaced again.
func (r *Receiver) Examine(msg wire.Message) (s trust.Surfaced, surface bool) {
	s = trust.Surfaced{Message: msg, Result: trust.Classify(msg, r.Self, r.Verifiers...)}
	if s.Tier == trust.TierInvalid {
		r.logger().Warn("dropped an invalid message",
			"id", msg.ID, "from", msg.Attestation.From, "reason", s.Note)
		return s, false
	}
	if r.Dedupe != nil && r.Dedupe.Seen(msg.ID) {
		return s, false
	}
	return s, true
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
func (r *Receiver) Filter(msgs []wire.Message) (surface []trust.Surfaced, acks []wire.AckEntry) {
	index := make(map[wire.LogRef]int)
	for _, msg := range msgs {
		if s, ok := r.Examine(msg); ok {
			surface = append(surface, s)
		}
		if i, ok := index[msg.Log]; ok {
			acks[i].Seq = max(acks[i].Seq, msg.Seq)
			continue
		}
		index[msg.Log] = len(acks)
		acks = append(acks, wire.AckEntry{Log: msg.Log, Seq: msg.Seq})
	}
	return surface, acks
}
