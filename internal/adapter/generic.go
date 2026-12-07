package adapter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Generic adapter (--adapter=generic): a plain stdio MCP server with no push.
// The host calls bus_drain on its own schedule.
//
// A batch is acked by the next drain and by nothing else: the host coming
// back for more is the only sign that it has dealt with what it was given.
// The end of the adapter is no such sign. A host that crashes or is killed
// in the middle of a batch closes the pipe just as one that exits in good
// order does, so an ack at shutdown would lose that batch. The batch of the
// last drain therefore stays unacked and the next start returns it again:
// delivery is at-least-once, a duplicate is acceptable and a loss is not.

// ModeGeneric is the --adapter token of the generic adapter.
const ModeGeneric = "generic"

const (
	// defaultDrainRecords and defaultDrainBytes end a drain: once it has
	// examined that many records or that many payload bytes it reads no
	// further page and reports that more is waiting. A page is at most
	// 1 MiB on the broker, so a drain holds at most twice defaultDrainBytes.
	defaultDrainRecords = 500
	defaultDrainBytes   = 1 << 20
)

func init() { Register(ModeGeneric, newGeneric) }

// genericBus is apiBus plus Drain and the pending batch.
type genericBus struct {
	*apiBus
	rcv *client.Receiver

	maxRecords, maxBytes int

	// mu guards the pending batch and serialises drains.
	mu sync.Mutex
	// pendingAcks are the cumulative acks (highest seq per log) of the
	// batches returned and not acked yet; pendingIDs are the ids of every
	// record examined for them, with the log of each, which sit in the
	// seen-id cache until the ack of that log is settled.
	pendingAcks []wire.AckEntry
	pendingIDs  map[string]wire.LogRef
	// last is the batch of the last drain for as long as it can be taken
	// back: until the host comes back with the next drain. Nil otherwise.
	last *drainedBatch

	// movedMu guards moved: the topics whose cursor the host moved through
	// this adapter since the last drain (see cursorMoved).
	movedMu sync.Mutex
	moved   []wire.LogRef
}

// drainedBatch is what one drain added to the pending batch, kept so that the
// drain can be taken back when its result did not reach the host.
type drainedBatch struct {
	// acks and ids are the pending batch as it was before the drain pulled.
	acks []wire.AckEntry
	ids  map[string]wire.LogRef
	// fresh are the ids the drain put into the seen-id cache: the records it
	// returned.
	fresh []string
}

// undelivered takes batch back: the result of its drain did not reach the
// host. What the drain made pending is not pending any more, so the next
// flush does not ack it, and the records it returned leave the seen-id cache,
// so the next drain returns them again.
//
// It does nothing once the host came back: a drain that began counts the
// batch as received, and a request the host withdrew after it had made the
// next one is a duplicate at worst. That is also why a drain that is under
// way is not waited for: it holds the lock, it began with the batch, so there
// is nothing left to take back.
func (b *genericBus) undelivered(batch *drainedBatch) {
	if !b.mu.TryLock() {
		return
	}
	defer b.mu.Unlock()
	if b.last != batch {
		return
	}
	b.last = nil
	b.pendingAcks, b.pendingIDs = batch.acks, batch.ids
	b.rcv.Forget(batch.fresh...)
	b.log.Warn("the result of a drain did not reach the host; its messages come again with the next one",
		"messages", len(batch.fresh))
}

// settle drops what is pending for one log, or for every log when log is nil.
func (b *genericBus) settle(log *wire.LogRef) {
	for id, l := range b.pendingIDs {
		if log == nil || l == *log {
			b.rcv.Forget(id)
			delete(b.pendingIDs, id)
		}
	}
	if log == nil {
		b.pendingAcks = nil
		return
	}
	kept := b.pendingAcks[:0]
	for _, e := range b.pendingAcks {
		if e.Log != *log {
			kept = append(kept, e)
		}
	}
	b.pendingAcks = kept
}

// flushLocked sends the acks left pending and, when the broker confirmed
// them, forgets the ids of the batch and clears both. On failure both stay
// pending. The caller holds b.mu.
//
// An ack the broker will never take is given up, or it would stay pending for
// ever and every later drain would send it again: the session is gone and its
// cursors with it (unknown_session), or one entry
// points beyond the head of its log (bad_request). The broker never makes a
// log shorter (a log that is removed and made again goes on numbering), so
// the second is the answer of a broker whose database was put back to an
// earlier state. The other entries are still good then, so they are sent one
// by one.
//
// An ack the broker takes and does not apply is no failure: the entry was
// for a log the session does not read any more, or it is stale because the
// cursor was moved back since (the records come again, and the seen-id cache
// must let them through). Either way nothing is pending afterwards.
func (b *genericBus) flushLocked(ctx context.Context, session string) error {
	// The host came back: the batch of the last drain counts as received.
	b.last = nil
	if len(b.pendingAcks) == 0 {
		b.settle(nil)
		return nil
	}
	_, err := b.client.Ack(ctx, wire.AckRequest{Session: session, Acks: b.pendingAcks})
	switch {
	case err == nil:
		b.settle(nil)
		return nil
	case wire.IsCode(err, wire.CodeUnknownSession):
		b.log.Warn("the session is gone on the broker; the acks of the last batch are dropped", "err", err)
		b.settle(nil)
		return nil
	case !wire.IsCode(err, wire.CodeBadRequest):
		return err
	}
	var failed error
	for _, e := range append([]wire.AckEntry(nil), b.pendingAcks...) {
		_, err := b.client.Ack(ctx, wire.AckRequest{Session: session, Acks: []wire.AckEntry{e}})
		switch {
		case err == nil:
		case wire.IsCode(err, wire.CodeBadRequest, wire.CodeUnknownSession):
			b.log.Warn("the broker refuses an ack for good; it is dropped", "log", e.Log, "seq", e.Seq, "err", err)
		default:
			if failed == nil {
				failed = err
			}
			continue
		}
		b.settle(&e.Log)
	}
	return failed
}

// Drain acks the previous batch, then returns unread messages, each once. A
// failed ack is not fatal: the batch stays pending, the pull returns the same
// records again and the seen-id cache drops them as duplicates.
//
// A drain is bounded: it stops reading pages once it has examined maxRecords
// records (or limit, when the host passed a smaller one) or maxBytes of
// payload, and More then says that further messages wait for the next drain.
// So a first drain after subscribing to a busy topic does not put a whole
// retention window into the host's memory and context, and a host that cuts
// a long tool result short can keep each result small.
//
// What a drain returns is pending from then on, and the next drain acks it.
// That is right only when the host got the result, which the bus cannot see:
// the caller says when it did not (Undelivered of the result), and the batch
// is taken back.
func (b *genericBus) Drain(ctx context.Context, limit int) (out mcp.Drained, err error) {
	maxRecords := b.maxRecords
	if limit > 0 && limit < maxRecords {
		maxRecords = limit
	}
	err = b.withSession(ctx, func(session string) error {
		out, err = b.drain(ctx, session, maxRecords)
		return err
	})
	return out, err
}

func (b *genericBus) drain(ctx context.Context, session string, maxRecords int) (mcp.Drained, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dropMoved()
	if err := b.flushLocked(ctx, session); err != nil {
		b.log.Warn("could not acknowledge the previous batch, it stays pending", "err", err)
	}
	// What is pending now stays pending whatever becomes of this drain.
	batch := &drainedBatch{acks: slices.Clone(b.pendingAcks), ids: maps.Clone(b.pendingIDs)}
	handOver := func(out []mcp.InboundMessage, more bool) mcp.Drained {
		b.last = batch
		return mcp.Drained{Messages: out, More: more, Undelivered: func() { b.undelivered(batch) }}
	}

	var out []mcp.InboundMessage
	// read is how far this drain has read each log; the next page starts
	// above it. held is the logs held back by a record the receiver could
	// not check: the next pages leave them out.
	var read []wire.AckEntry
	var held client.Holdback
	records, bytes := 0, 0
	for {
		reply, err := b.client.Pull(ctx, wire.PullRequest{
			Session: session,
			Limit:   min(maxRecords-records, wire.MaxPullLimit),
			After:   held.Floors(client.Floors(read)),
		})
		if err != nil {
			if records > 0 {
				// What was examined is pending already: hand it over
				// rather than lose it to the ack of the next drain, which
				// reads on from where this one stopped.
				b.log.Warn("pull failed after a partial drain", "err", err)
				return handOver(out, true), nil
			}
			return mcp.Drained{}, fmt.Errorf("pull: %w", err)
		}
		// A record the receiver could not check holds back its log: it and
		// the records behind it in that log are neither pending nor acked,
		// so they come again at the next drain. The other logs go on.
		surfaced, acks, consumed := b.rcv.FilterHeld(ctx, reply.Messages, &held)
		if b.pendingIDs == nil {
			b.pendingIDs = make(map[string]wire.LogRef)
		}
		for _, m := range consumed {
			b.pendingIDs[m.ID] = m.Log
			bytes += len(m.Payload)
		}
		records += len(consumed)
		for _, e := range acks {
			b.pendingAcks = client.RaiseAck(b.pendingAcks, e.Log, e.Seq)
			read = client.RaiseAck(read, e.Log, e.Seq)
		}
		for _, s := range surfaced {
			batch.fresh = append(batch.fresh, s.Message.ID)
			out = append(out, inbound(s))
		}
		// a page can end early on the byte budget: only More says whether
		// anything is left
		if !reply.More || len(reply.Messages) == 0 {
			break
		}
		if records >= maxRecords || bytes >= b.maxBytes {
			return handOver(out, true), nil
		}
	}
	if err := held.Err(); err != nil {
		if records > 0 {
			b.log.Warn("a message could not be checked, it and its log stay unread", "err", err)
			return handOver(out, true), nil
		}
		return mcp.Drained{}, fmt.Errorf("drain: %w", err)
	}
	return handOver(out, false), nil
}

// Subscribe subscribes the session to a topic. An explicit from moves the
// cursor: see cursorMoved.
func (b *genericBus) Subscribe(ctx context.Context, topic, from string) error {
	err := b.apiBus.Subscribe(ctx, topic, from)
	if from != "" {
		b.cursorMoved(topic, err)
	}
	return err
}

// Unsubscribe removes the subscription to a topic, and its cursor with it: a
// later subscribe starts over. See cursorMoved.
func (b *genericBus) Unsubscribe(ctx context.Context, topic string) error {
	err := b.apiBus.Unsubscribe(ctx, topic)
	b.cursorMoved(topic, err)
	return err
}

// cursorMoved notes that the host moved the cursor of a topic through this
// adapter, with a call that ended with err. The next drain then drops what the
// adapter holds for that topic before it does anything else (dropMoved).
//
// The call itself acks nothing. A host that moves a cursor while it works
// through a batch has not come back for more, and a host that dies after the
// call must find the rest of the batch again, in every log. (The first
// version sent the pending ack before the call, so that an ack from before a
// rewind could not undo it. The broker closes that now: it does not apply a
// stale ack.)
//
// What the adapter holds for the topic is of no use after the move. The ack
// is one for the cursor as it was: the broker would not apply it, or it does
// not reach beyond the new cursor and changes nothing. The ids are what has
// to go.
// While they sit in the seen-id cache a replay is dropped as a redelivery,
// and they sit there until the ack of the batch is settled. When that ack
// fails and the pull behind it works, the broker hands the replay out, the
// cache drops it, and the drain after that acks it: the rewind the host asked
// for never reaches it. So they are forgotten whatever becomes of the ack.
//
// A call the broker refused moved nothing. Any other failure (the broker was
// not reached, a server error, an answer that could not be read) may be a
// call that was carried out with its answer lost, so it counts as a move:
// when it was none, the records of the topic that were pending come once
// more, and a duplicate is acceptable.
func (b *genericBus) cursorMoved(topic string, err error) {
	if refused(err) {
		return
	}
	b.movedMu.Lock()
	defer b.movedMu.Unlock()
	b.moved = append(b.moved, wire.LogRef{Kind: wire.KindTopic, Name: topic})
}

// refused reports whether err is the broker's answer that it did not carry a
// call out: an API error with a 4xx status.
func refused(err error) bool {
	var apiErr *wire.Error
	return errors.As(err, &apiErr) &&
		apiErr.Status >= http.StatusBadRequest && apiErr.Status < http.StatusInternalServerError
}

// dropMoved drops what is pending for the topics whose cursor the host moved
// since the last drain: their acks are not sent and their ids leave the
// seen-id cache. The caller holds b.mu. It runs at the start of a drain and
// not with the call that moved the cursor, so that the pending batch changes
// under b.mu in a drain and nowhere else (see undelivered), and a batch that
// is taken back in between is covered as well.
func (b *genericBus) dropMoved() {
	b.movedMu.Lock()
	moved := b.moved
	b.moved = nil
	b.movedMu.Unlock()
	for i := range moved {
		b.settle(&moved[i])
	}
}

// genericMode is the running generic adapter.
type genericMode struct {
	cfg  Config
	link *link
	bus  *genericBus
}

func newGeneric(cfg Config) (Mode, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if cfg.Session == "" {
		return nil, fmt.Errorf("adapter: the %s mode %w", ModeGeneric, ErrNoSession)
	}
	l := newLink()
	return &genericMode{cfg: cfg, link: l, bus: newGenericBus(cfg, l)}, nil
}

// newGenericBus builds the bus with bus_drain for a validated configuration.
// Its receiver does not know the peer name yet: the mode sets Receiver.Self
// when it has reached the broker, before it lets the link up.
func newGenericBus(cfg Config, l *link) *genericBus {
	bus := &genericBus{
		apiBus: newAPIBus(cfg, l),
		rcv: &client.Receiver{
			Verifiers: cfg.Verifiers,
			Accept:    cfg.Accept,
			Dedupe:    client.NewDedupe(),
			Logger:    cfg.logger(),
		},
		maxRecords: cfg.drainRecords,
		maxBytes:   cfg.drainBytes,
	}
	if bus.maxRecords <= 0 {
		bus.maxRecords = defaultDrainRecords
	}
	if bus.maxBytes <= 0 {
		bus.maxBytes = defaultDrainBytes
	}
	return bus
}

// Name returns "generic".
func (m *genericMode) Name() string { return ModeGeneric }

// connect reaches the broker and ensures the session; from then on the tools
// work.
func (m *genericMode) connect(ctx context.Context) error {
	session, self, err := m.cfg.connect(ctx, m.link, func(ctx context.Context) (string, error) {
		_, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: m.cfg.Session})
		return m.cfg.Session, err
	})
	if err != nil {
		return err
	}
	// a direct record addressed to anybody else is invalid
	m.bus.rcv.Self = self
	m.link.up(session, self)
	return nil
}

// Run serves MCP over stdio until the host closes the pipe or ctx ends, and
// connects to the broker next to it. It does not wait for a read of stdin to
// return after ctx ends, so a host that keeps the pipe open cannot hold the
// process. Nothing is acked on the way out: see the comment at the top.
func (m *genericMode) Run(ctx context.Context) error {
	in, out := m.cfg.stdio()
	srv := mcp.NewServer(m.bus, in, out, mcp.WithInstructions(framing.Instructions))
	return serveConnected(ctx, m.connect, srv.Serve)
}
