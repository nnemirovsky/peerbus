package adapter

import (
	"context"
	"fmt"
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

	// mu guards the pending batch and serialises drains and flushes.
	mu sync.Mutex
	// pendingAcks are the cumulative acks (highest seq per log) of the
	// batches returned and not acked yet; pendingIDs are the ids of every
	// record examined for them, with the log of each, which sit in the
	// seen-id cache until the ack of that log is settled.
	pendingAcks []wire.AckEntry
	pendingIDs  map[string]wire.LogRef
}

// flush sends the acks left pending and, when the broker confirmed them,
// forgets the ids of the batch and clears both. On failure both stay pending.
func (b *genericBus) flush(ctx context.Context, session string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.flushLocked(ctx, session)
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

// flushLocked is flush under b.mu.
//
// An ack the broker will never take is given up, or it would stay pending for
// ever and block every later subscribe with from and every unsubscribe: the
// session is gone and its cursors with it (unknown_session), or one entry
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
// records or maxBytes of payload, and more then says that further messages
// wait for the next drain. So a first drain after subscribing to a busy topic
// does not put a whole retention window into the host's memory and context.
func (b *genericBus) Drain(ctx context.Context) (msgs []mcp.InboundMessage, more bool, err error) {
	err = b.withSession(ctx, func(session string) error {
		msgs, more, err = b.drain(ctx, session)
		return err
	})
	return msgs, more, err
}

func (b *genericBus) drain(ctx context.Context, session string) ([]mcp.InboundMessage, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.flushLocked(ctx, session); err != nil {
		b.log.Warn("could not acknowledge the previous batch, it stays pending", "err", err)
	}

	var out []mcp.InboundMessage
	// read is how far this drain has read each log; the next page starts
	// above it
	var read []wire.AckEntry
	records, bytes := 0, 0
	for {
		reply, err := b.client.Pull(ctx, wire.PullRequest{
			Session: session,
			Limit:   min(b.maxRecords-records, wire.MaxPullLimit),
			After:   client.Floors(read),
		})
		if err != nil {
			if records > 0 {
				// What was examined is pending already: hand it over
				// rather than lose it to the ack of the next drain, which
				// reads on from where this one stopped.
				b.log.Warn("pull failed after a partial drain", "err", err)
				return out, true, nil
			}
			return nil, false, fmt.Errorf("pull: %w", err)
		}
		surfaced, acks := b.rcv.Filter(reply.Messages)
		if b.pendingIDs == nil {
			b.pendingIDs = make(map[string]wire.LogRef)
		}
		for _, m := range reply.Messages {
			b.pendingIDs[m.ID] = m.Log
			bytes += len(m.Payload)
		}
		records += len(reply.Messages)
		for _, e := range acks {
			b.pendingAcks = client.RaiseAck(b.pendingAcks, e.Log, e.Seq)
			read = client.RaiseAck(read, e.Log, e.Seq)
		}
		for _, s := range surfaced {
			out = append(out, inbound(s))
		}
		// a page can end early on the byte budget: only More says whether
		// anything is left
		if !reply.More || len(reply.Messages) == 0 {
			return out, false, nil
		}
		if records >= b.maxRecords || bytes >= b.maxBytes {
			return out, true, nil
		}
	}
}

// Subscribe subscribes the session to a topic. An explicit from moves the
// cursor, so the pending batch is flushed first: the host came back, so the
// batch counts as consumed, and its ack is one for the cursor as it was. An
// ack sets a cursor to max(cursor, seq); the broker does not let one from
// before a rewind undo the rewind (it does not apply a stale ack), and the
// adapter does not lean on that: it sends what it holds while it still means
// what it says. When the flush fails the call fails and the broker is not
// asked to subscribe.
func (b *genericBus) Subscribe(ctx context.Context, topic, from string) error {
	if from != "" {
		if err := b.beforeCursorMove(ctx); err != nil {
			return err
		}
	}
	return b.apiBus.Subscribe(ctx, topic, from)
}

// Unsubscribe removes the subscription to a topic, after the flush Subscribe
// describes: a later subscribe starts over, and a pending ack must not move
// its cursor.
func (b *genericBus) Unsubscribe(ctx context.Context, topic string) error {
	if err := b.beforeCursorMove(ctx); err != nil {
		return err
	}
	return b.apiBus.Unsubscribe(ctx, topic)
}

func (b *genericBus) beforeCursorMove(ctx context.Context) error {
	session, err := b.session(ctx)
	if err != nil {
		return err
	}
	if err := b.flush(ctx, session); err != nil {
		return fmt.Errorf("could not acknowledge the messages already returned, so the cursor was not moved: %w", err)
	}
	return nil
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
		return nil, fmt.Errorf("adapter: the %s mode needs a session", ModeGeneric)
	}
	l := newLink()
	bus := &genericBus{
		apiBus: newAPIBus(cfg, l),
		rcv: &client.Receiver{
			Verifiers: cfg.Verifiers,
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
	return &genericMode{cfg: cfg, link: l, bus: bus}, nil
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
