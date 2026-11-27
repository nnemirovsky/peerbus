package adapter

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Generic adapter (--adapter=generic): a plain stdio MCP server with no push.
// The host calls bus_drain on its own schedule. The ack of a batch is sent by
// the next drain (or a clean shutdown), never at once, so a crash between
// "returned" and "acked" re-delivers instead of losing.

// ModeGeneric is the --adapter token of the generic adapter.
const ModeGeneric = "generic"

// flushTimeout bounds the ack a shutdown sends.
const flushTimeout = 5 * time.Second

func init() { Register(ModeGeneric, newGeneric) }

// genericBus is apiBus plus Drain and the pending batch.
type genericBus struct {
	*apiBus
	rcv *client.Receiver
	log *slog.Logger

	// mu guards the pending batch and serialises drains and flushes.
	mu sync.Mutex
	// pendingAcks are the cumulative acks (highest seq per log) of the
	// batches returned and not acked yet; pendingIDs are the ids of every
	// record examined for them, which sit in the seen-id cache until the
	// ack is confirmed.
	pendingAcks []wire.AckEntry
	pendingIDs  map[string]struct{}
}

// flush sends the acks left pending and, when the broker confirmed them,
// forgets the ids of the batch and clears both. On failure both stay pending.
func (b *genericBus) flush(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.flushLocked(ctx)
}

func (b *genericBus) flushLocked(ctx context.Context) error {
	if len(b.pendingAcks) > 0 {
		if _, err := b.client.Ack(ctx, wire.AckRequest{Session: b.session, Acks: b.pendingAcks}); err != nil {
			return err
		}
	}
	for id := range b.pendingIDs {
		b.rcv.Forget(id)
	}
	b.pendingAcks, b.pendingIDs = nil, nil
	return nil
}

// mergeAck keeps the highest seq per log.
func mergeAck(acks []wire.AckEntry, e wire.AckEntry) []wire.AckEntry {
	for i := range acks {
		if acks[i].Log == e.Log {
			acks[i].Seq = max(acks[i].Seq, e.Seq)
			return acks
		}
	}
	return append(acks, e)
}

// raiseFloor keeps the highest floor per log.
func raiseFloor(floors []wire.PullFloor, e wire.AckEntry) []wire.PullFloor {
	for i := range floors {
		if floors[i].Log == e.Log {
			floors[i].Seq = max(floors[i].Seq, e.Seq)
			return floors
		}
	}
	return append(floors, wire.PullFloor(e))
}

// Drain acks the previous batch, then returns every unread message once. A
// failed ack is not fatal: the batch stays pending, the pull returns the same
// records again and the seen-id cache drops them as duplicates.
func (b *genericBus) Drain(ctx context.Context) ([]mcp.InboundMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.flushLocked(ctx); err != nil {
		b.log.Warn("could not acknowledge the previous batch, it stays pending", "error", err)
	}

	var out []mcp.InboundMessage
	var floors []wire.PullFloor
	for {
		reply, err := b.client.Pull(ctx, wire.PullRequest{Session: b.session, After: floors})
		if err != nil {
			if len(out) > 0 {
				// what was examined is pending; hand it over rather than
				// lose it, the next drain reads on from the cursor
				b.log.Warn("pull failed after a partial drain", "error", err)
				return out, nil
			}
			return nil, fmt.Errorf("pull: %w", err)
		}
		surfaced, acks := b.rcv.Filter(reply.Messages)
		if b.pendingIDs == nil {
			b.pendingIDs = make(map[string]struct{})
		}
		for _, m := range reply.Messages {
			b.pendingIDs[m.ID] = struct{}{}
		}
		for _, e := range acks {
			b.pendingAcks = mergeAck(b.pendingAcks, e)
			floors = raiseFloor(floors, e)
		}
		for _, s := range surfaced {
			out = append(out, inbound(s))
		}
		// a page can end early on the byte budget: only More says whether
		// anything is left
		if !reply.More || len(reply.Messages) == 0 {
			return out, nil
		}
	}
}

// genericMode is the running generic adapter.
type genericMode struct {
	cfg  Config
	bus  *genericBus
	self string
}

func newGeneric(cfg Config) (Mode, error) {
	self, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	bus := &genericBus{
		apiBus: newAPIBus(cfg, self),
		rcv: &client.Receiver{
			Self:      self,
			Verifiers: cfg.Verifiers,
			Dedupe:    client.NewDedupe(cfg.DedupeSize),
			Log:       cfg.logger(),
		},
		log: cfg.logger(),
	}
	bus.beforeCursorMove = bus.flush
	return &genericMode{cfg: cfg, bus: bus, self: self}, nil
}

// Name returns "generic".
func (m *genericMode) Name() string { return ModeGeneric }

// Run ensures the session and serves MCP over stdio until the host closes the
// pipe or ctx ends. It does not wait for a read of stdin to return after ctx
// ends, so a host that keeps the pipe open cannot hold the process. Pending
// acks are flushed on the way out, with a context of their own.
func (m *genericMode) Run(ctx context.Context) error {
	// whatever way Run ends, the acks of the last batch go out
	defer m.flushOnClose()
	if _, err := m.cfg.Client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: m.cfg.Session}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("ensure the session: %w", err)
	}
	in, out := m.cfg.stdio()
	srv := mcp.NewServer(m.bus, in, out,
		mcp.WithServerName("peerbus-generic-adapter"),
		mcp.WithInstructions(framing.Instructions),
		mcp.OnClose(m.flushOnClose))
	return serve(ctx, srv)
}

// flushOnClose sends the pending acks with a context of its own: it runs
// after the one of Run may have ended.
func (m *genericMode) flushOnClose() {
	ctx, cancel := context.WithTimeout(context.Background(), flushTimeout)
	defer cancel()
	if err := m.bus.flush(ctx); err != nil {
		m.cfg.logger().Warn("could not acknowledge the last batch on shutdown, it will be delivered again", "error", err)
	}
}

// serve runs srv.Serve in its own goroutine and returns when it does, or as
// soon as ctx ends: a read of stdin that never returns, as with a host that
// keeps the pipe open, must not hold the process.
func serve(ctx context.Context, srv interface{ Serve(context.Context) error }) error {
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
