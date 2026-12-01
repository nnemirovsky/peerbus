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

// pullRecord is the --json form of one message, of `pull` and of `message
// get`: the record plus how the receiver classified it and the framed text.
// Text is empty for an invalid record, which only `message get` prints.
type pullRecord struct {
	wire.Message
	Tier     trust.Tier `json:"tier"`
	TierNote string     `json:"tier_note"`
	// KeyFP and KeySource are the receiver's own result. The record's
	// attestation.key_fp is the broker's claim and decides nothing.
	KeyFP     string `json:"key_fp"`
	KeySource string `json:"key_source"`
	Text      string `json:"text"`
}

// printer writes surfaced messages to stdout, each with one Write, so a
// message is on the pipe as soon as it was printed.
type printer struct {
	w      io.Writer
	asJSON bool
	n      int
}

func (p *printer) print(s trust.Surfaced) error {
	var out []byte
	if p.asJSON {
		rec, err := jsonLine(pullRecord{Message: s.Message, Tier: s.Tier, TierNote: s.Note, KeyFP: s.KeyFP, KeySource: s.KeySource, Text: framing.Text(s)})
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
	_, err := p.w.Write(out)
	return err
}

// pull implements `peerbus pull`.
func (a *app) pull(ctx context.Context, args []string) error {
	fs := a.commandFlags("pull")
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
//
// A record the receiver could not check (client.AcceptSigned and its keys
// could not be looked up) holds back its log: it and the records behind it in
// that log are neither printed nor acked, and the following pages leave that
// log out (a floor above every seq) while the other logs are read to the end.
// The pull then fails, saying which message stays unread.
func (c *conn) pullPages(ctx context.Context, session string, rcv *client.Receiver, out *printer, limit int, ack bool) (dropped int, err error) {
	// seen is how far each log was read without acking; the next page
	// starts above it
	var seen []wire.AckEntry
	var held client.Holdback
	for {
		want := 0
		if limit > 0 {
			want = min(limit-out.n, wire.MaxPullLimit)
		}
		reply, err := c.client.Pull(ctx, wire.PullRequest{Session: session, Limit: want, After: held.Floors(client.Floors(seen))})
		if err != nil {
			return dropped, apiFail(err, "cannot pull")
		}
		var acks []wire.AckEntry
		var ids []string
		for _, msg := range reply.Messages {
			if held.Holds(msg.Log) {
				// behind a record that could not be checked
				continue
			}
			s, surface, err := rcv.Examine(ctx, msg)
			if err != nil {
				// Not checkable yet: the record and the ones behind it in
				// its log are not acked. Every other log goes on.
				var unchecked *client.UncheckedError
				if !errors.As(err, &unchecked) {
					return dropped, failWrap(err, "cannot check the message")
				}
				held.Hold(unchecked)
				continue
			}
			ids = append(ids, msg.ID)
			switch {
			case surface:
				if err := out.print(s); err != nil {
					return dropped, failWrap(err, "cannot write the message")
				}
			case s.Tier == trust.TierInvalid:
				dropped++
			}
			acks = client.RaiseAck(acks, msg.Log, msg.Seq)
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
				seen = client.RaiseAck(seen, e.Log, e.Seq)
			}
		}
		if !reply.More || len(reply.Messages) == 0 || (limit > 0 && out.n >= limit) {
			break
		}
	}
	if err := held.Err(); err != nil {
		return dropped, failf("%w", err)
	}
	return dropped, nil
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
	case wire.IsCode(err, wire.CodeWebhookActive):
		return failf("%s", wire.WebhookActiveMessage(session))
	}
	return apiFail(err, "cannot follow")
}
