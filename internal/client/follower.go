package client

import (
	"context"
	"time"

	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// DefaultMinBackoff is the first pause between two attaches of a
	// Follower.
	DefaultMinBackoff = 100 * time.Millisecond
	// DefaultMaxBackoff is the longest pause between two attaches.
	DefaultMaxBackoff = 5 * time.Second
)

// Follower keeps the event stream of one session attached and hands every
// record to a handler, one at a time, in arrival order.
//
// A record is acked only after the handler returned nil (or after it was
// dropped as invalid, as a duplicate, or as not signed under AcceptSigned). A
// record that a receiver under AcceptSigned could not check (its keys could
// not be looked up) is treated like a failing handler: not acked, the stream
// closed, the follower attached again. When the handler fails, the follower
// forgets the id, acks nothing, processes nothing behind the record, closes
// the stream and attaches again, so the broker sends everything from the
// cursor and nothing is lost. The backlog arrives as a plain sequence of
// message events that ends with caught-up; the follower never reads anything
// into page boundaries.
//
// The seen-id cache of the Receiver holds an id only while its ack is
// outstanding: the follower forgets it as soon as the ack was confirmed. A
// record that the broker sends again after that is a replay somebody asked
// for (a subscribe with an explicit from, by any process), and it reaches the
// handler again. An id whose ack failed stays in the cache, so the redelivery
// on the next attach is acked without a second handler call; whatever is
// still in the cache when that attach reaches caught-up was acked after all
// (the reply was lost) and is forgotten there.
type Follower struct {
	// Client is the broker client. It must not have a Timeout on its
	// http.Client.
	Client *Client
	// Session is the caller's session name, which must exist.
	Session string
	// Receiver classifies and dedupes. Its Dedupe should be set.
	Receiver *Receiver
	// Handler consumes one surfaced record. A returned error makes the
	// follower attach again.
	Handler func(ctx context.Context, s trust.Surfaced) error
	// OnConnect, when set, is called after each hello.
	OnConnect func()
	// OnReplaced, when set, is called when another stream took the
	// session over, just before Run returns.
	OnReplaced func()
	// MinBackoff and MaxBackoff bound the jittered exponential pause
	// between attaches. Zero means 100 ms and 5 s.
	MinBackoff, MaxBackoff time.Duration
}

// Run follows the session until it must stop. It returns nil after a
// replaced event, ctx.Err() when ctx ends, and the *wire.Error when the
// broker refuses the caller (unauthorized, forbidden) or the session is gone
// (unknown_session). Every other failure, an idle stream included, is
// followed by a new attach after the backoff.
func (f *Follower) Run(ctx context.Context) error {
	backoff := NewBackoff(f.MinBackoff, f.MaxBackoff, DefaultMinBackoff, DefaultMaxBackoff)
	for {
		stop, caughtUp, err := f.attach(ctx)
		if stop {
			return err
		}
		if caughtUp {
			backoff.Reset()
		}
		if err := Sleep(ctx, backoff.Next()); err != nil {
			return err
		}
	}
}

// fatal reports whether an error from the broker ends the follower.
func fatal(err error) bool {
	return wire.IsCode(err, wire.CodeUnauthorized, wire.CodeForbidden, wire.CodeUnknownSession)
}

// attach runs one stream until it ends. stop says Run must return err;
// caughtUp says the stream got through its backlog.
func (f *Follower) attach(ctx context.Context) (stop, caughtUp bool, err error) {
	stream, err := f.Client.Stream(ctx, f.Session)
	if err != nil {
		if ctx.Err() != nil {
			return true, false, ctx.Err()
		}
		return fatal(err), false, err
	}
	defer func() { _ = stream.Close() }()

	for {
		ev, err := stream.Next()
		if err != nil {
			if ctx.Err() != nil {
				return true, caughtUp, ctx.Err()
			}
			return false, caughtUp, err
		}
		switch ev := ev.(type) {
		case Hello:
			if f.OnConnect != nil {
				f.OnConnect()
			}
		case CaughtUp:
			caughtUp = true
			// The backlog held every record the broker has no ack for.
			// An id still in the cache was acked and only the reply was
			// lost: it will not be redelivered, so it must not shadow a
			// later replay.
			f.Receiver.ForgetAll()
		case Replaced:
			if f.OnReplaced != nil {
				f.OnReplaced()
			}
			return true, caughtUp, nil
		case Error:
			if fatal(ev.Err) {
				return true, caughtUp, ev.Err
			}
			return false, caughtUp, ev.Err
		case Message:
			if err := f.consume(ctx, ev.Message); err != nil {
				if ctx.Err() != nil {
					return true, caughtUp, ctx.Err()
				}
				return fatal(err), caughtUp, err
			}
		}
	}
}

// consume handles one record: it classifies it, runs the handler for a
// surfaced one, acks it and, once the ack is confirmed, forgets its id. A
// non-nil error ends the stream; an *UncheckedError is one, so the record is
// not acked and comes again after the follower attached anew.
func (f *Follower) consume(ctx context.Context, msg wire.Message) error {
	s, surface, err := f.Receiver.Examine(ctx, msg)
	if err != nil {
		// not checkable yet: never acked, and read again after the next
		// attach, from the cursor
		f.Receiver.Forget(msg.ID)
		return err
	}
	if surface {
		if err := f.Handler(ctx, s); err != nil {
			f.Receiver.Forget(msg.ID)
			return err
		}
	}
	if _, err := f.Client.Ack(ctx, wire.AckRequest{
		Session: f.Session,
		Acks:    []wire.AckEntry{{Log: msg.Log, Seq: msg.Seq}},
	}); err != nil {
		// the id stays: the redelivery after the next attach is a duplicate
		return err
	}
	f.Receiver.Forget(msg.ID)
	return nil
}
