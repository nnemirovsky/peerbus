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
	// Dedupe remembers the ids already surfaced. Nil disables the check.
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
// An id is marked as seen by Examine; a caller that then fails to consume the
// record calls Dedupe.Forget so that the redelivery counts as new.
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

// Filter examines a batch in order. It returns the records to show and the
// cumulative ack per log that covers every record examined, dropped ones
// included, in the order the logs first appear.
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
