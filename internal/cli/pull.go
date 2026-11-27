package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// maxPullPage is the largest page the broker serves.
const maxPullPage = 500

// pullRecord is the --json form of one message: the record plus how the
// receiver classified it and the framed text.
type pullRecord struct {
	wire.Message
	Tier     trust.Tier `json:"tier"`
	TierNote string     `json:"tier_note"`
	Text     string     `json:"text"`
}

// printer writes surfaced messages to stdout, flushing after each one.
type printer struct {
	w      io.Writer
	asJSON bool
	n      int
}

// flusher is what a buffered writer offers; plain files have nothing to
// flush.
type flusher interface{ Flush() error }

type voidFlusher interface{ Flush() }

func (p *printer) print(s trust.Surfaced) error {
	var out []byte
	if p.asJSON {
		rec, err := jsonLine(pullRecord{Message: s.Message, Tier: s.Tier, TierNote: s.Note, Text: framing.Text(s)})
		if err != nil {
			return fmt.Errorf("encode the record: %w", err)
		}
		out = rec
	} else {
		out = []byte(framing.Text(s) + "\n")
		if p.n > 0 {
			out = append([]byte("\n"), out...)
		}
	}
	p.n++
	if _, err := p.w.Write(out); err != nil {
		return err
	}
	switch f := p.w.(type) {
	case flusher:
		return f.Flush()
	case voidFlusher:
		f.Flush()
	}
	return nil
}

// pull implements `peerbus pull`.
func (a *app) pull(ctx context.Context, args []string) error {
	fs := a.flagSet("pull", "pull [--follow] [--json] [--no-ack] [--limit N]")
	follow := fs.Bool("follow", false, "stay attached and print messages as they arrive")
	asJSON := fs.Bool("json", false, "print one JSON object per message")
	noAck := fs.Bool("no-ack", false, "print without acking: the messages stay unread")
	limit := fs.Int("limit", 0, "print at most N messages (0 = all)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *limit < 0 {
		return usagef("--limit must not be negative")
	}
	if *follow && (*noAck || *limit > 0) {
		return usagef("--follow acks what it prints and runs until interrupted: it takes neither --no-ack nor --limit")
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	session, err := c.session()
	if err != nil {
		return err
	}
	rcv, err := c.receiver(ctx)
	if err != nil {
		return err
	}
	out := &printer{w: a.stdout(), asJSON: *asJSON}
	if *follow {
		return c.pullFollow(ctx, session, rcv, out)
	}
	if *noAck {
		// nothing is marked as seen: the next pull must show it again
		rcv.Dedupe = nil
	}
	dropped, err := c.pullPages(ctx, session, rcv, out, *limit, !*noAck)
	if dropped > 0 {
		_, _ = fmt.Fprintf(a.stderr(), "dropped %d invalid message(s)\n", dropped)
	}
	return err
}

// pullPages reads page after page until the broker says there is no more or
// limit messages were printed. Every record of a page is printed or dropped
// before the page is acked, so nothing unprinted is acked. Without ack the
// pages advance by `after` floors and no cursor moves.
func (c *conn) pullPages(ctx context.Context, session string, rcv *client.Receiver, out *printer, limit int, ack bool) (dropped int, err error) {
	var floors []wire.PullFloor
	for {
		want := 0
		if limit > 0 {
			want = min(limit-out.n, maxPullPage)
		}
		reply, err := c.client.Pull(ctx, wire.PullRequest{Session: session, Limit: want, After: floors})
		if err != nil {
			return dropped, apiFail(err, "cannot pull")
		}
		var acks []wire.AckEntry
		var ids []string
		for _, msg := range reply.Messages {
			ids = append(ids, msg.ID)
			s, surface := rcv.Examine(msg)
			switch {
			case surface:
				if err := out.print(s); err != nil {
					return dropped, failWrap(err, "cannot write the message")
				}
			case s.Tier == trust.TierInvalid:
				dropped++
			}
			acks = raise(acks, msg.Log, msg.Seq)
		}
		if ack {
			if len(acks) > 0 {
				if _, err := c.client.Ack(ctx, wire.AckRequest{Session: session, Acks: acks}); err != nil {
					return dropped, apiFail(err, "cannot ack")
				}
			}
			// acked: an id is remembered only while its ack is outstanding
			rcv.Forget(ids...)
		} else {
			for _, e := range acks {
				floors = raiseFloor(floors, e.Log, e.Seq)
			}
		}
		if !reply.More || len(reply.Messages) == 0 || (limit > 0 && out.n >= limit) {
			return dropped, nil
		}
	}
}

// raise keeps the highest seq per log, in the order the logs first appear.
func raise(acks []wire.AckEntry, log wire.LogRef, seq int64) []wire.AckEntry {
	for i := range acks {
		if acks[i].Log == log {
			acks[i].Seq = max(acks[i].Seq, seq)
			return acks
		}
	}
	return append(acks, wire.AckEntry{Log: log, Seq: seq})
}

func raiseFloor(floors []wire.PullFloor, log wire.LogRef, seq int64) []wire.PullFloor {
	for i := range floors {
		if floors[i].Log == log {
			floors[i].Seq = max(floors[i].Seq, seq)
			return floors
		}
	}
	return append(floors, wire.PullFloor{Log: log, Seq: seq})
}

// pullFollow stays on the event stream until interrupted. A write error on
// stdout ends it; so does another stream taking the session over.
func (c *conn) pullFollow(ctx context.Context, session string, rcv *client.Receiver, out *printer) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var writeErr error
	replaced := false
	f := &client.Follower{
		Client:   c.client,
		Session:  session,
		Receiver: rcv,
		Handler: func(_ context.Context, s trust.Surfaced) error {
			if err := out.print(s); err != nil {
				writeErr = err
				cancel()
				return err
			}
			return nil
		},
		OnReplaced: func() { replaced = true },
	}
	err := f.Run(runCtx)
	switch {
	case writeErr != nil:
		return failWrap(writeErr, "cannot write the message")
	case replaced:
		return failf("another stream took over the session %s", session)
	case ctx.Err() != nil:
		return nil
	case err == nil || errors.Is(err, context.Canceled):
		return nil
	}
	return apiFail(err, "cannot follow")
}
