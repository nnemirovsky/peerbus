package client

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// DefaultMinBackoff is the first pause between two attaches of a
	// Follower.
	DefaultMinBackoff = 100 * time.Millisecond
	// DefaultMaxBackoff is the longest pause between two attaches.
	DefaultMaxBackoff = 5 * time.Second
	// DefaultHeldPause is the shortest pause before a log held back is read
	// again: the failure backoff of the key cache, during which a lookup of
	// the same login fails again without asking the key source, so reading
	// the log sooner would only make the broker send it (and write a
	// deliver audit row for each record) once more for nothing.
	DefaultHeldPause = keys.DefaultFailBackoff
)

// Follower keeps the event stream of one session attached and hands every
// record to a handler, one at a time, in arrival order.
//
// A record is acked only after the handler returned nil (or after it was
// dropped as invalid, as a duplicate, or as not signed under AcceptSigned). A
// record that a receiver under AcceptSigned could not check (its keys could
// not be looked up) holds back its own log: it is not acked, and the records
// behind it in that log are skipped (neither handed to the handler nor
// acked), while the records of every other log are consumed as usual. After
// a pause the follower closes the stream and attaches again at once, so the
// log held back is read again from its cursor; the pause is the backoff,
// which grows while records stay unchecked, and at least HeldPause. The
// stream is never closed for that before its caught-up: the broker sends the
// backlog log by log, and a held log whose backlog takes longer than the
// pause to arrive would otherwise end every attach before the logs behind
// it. When the handler fails, the follower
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
	// HeldPause is the shortest pause before a log held back is read again.
	// Zero means DefaultHeldPause.
	HeldPause time.Duration

	// afterFunc starts the pause of a held log: it calls fn after d and
	// returns the function that stops it. Nil means time.AfterFunc; tests
	// replace it to end the pause at a moment of their choosing.
	afterFunc func(d time.Duration, fn func()) (stop func() bool)
}

// Run follows the session until it must stop. It returns nil after a
// replaced event, ctx.Err() when ctx ends, and the *wire.Error when the
// broker refuses the caller (unauthorized, forbidden) or the session is gone
// (unknown_session). Every other failure, an idle stream included, is
// followed by a new attach after the backoff.
func (f *Follower) Run(ctx context.Context) error {
	backoff := NewBackoff(f.MinBackoff, f.MaxBackoff, DefaultMinBackoff, DefaultMaxBackoff)
	for {
		stop, caughtUp, heldBack, err := f.attach(ctx, backoff)
		if stop {
			return err
		}
		if heldBack {
			// the attach paused for the backoff already, while it went on
			// with the other logs; the backoff keeps growing while a record
			// stays unchecked
			continue
		}
		if caughtUp {
			backoff.Reset()
		}
		if err := Sleep(ctx, backoff.Next()); err != nil {
			return err
		}
	}
}

// fatal reports whether an error from the broker ends the follower. A session
// that pushes to a webhook is one: its records go to the webhook, and a
// follower that tried again would be refused again.
func fatal(err error) bool {
	return wire.IsCode(err, wire.CodeUnauthorized, wire.CodeForbidden, wire.CodeUnknownSession, wire.CodeWebhookActive)
}

// attach runs one stream until it ends. stop says Run must return err;
// caughtUp says the stream got through its backlog; heldBack says the stream
// was ended to read a log held back again, after a pause of backoff.
func (f *Follower) attach(ctx context.Context, backoff *Backoff) (stop, caughtUp, heldBack bool, err error) {
	stream, err := f.Client.Stream(ctx, f.Session)
	if err != nil {
		if ctx.Err() != nil {
			return true, false, false, ctx.Err()
		}
		return fatal(err), false, false, err
	}
	defer func() { _ = stream.Close() }()

	// held is the logs held back by a record that could not be checked; the
	// first one starts the pause after which the stream is ended, once it
	// is through its backlog: due says the pause is over, backlogDone that
	// caught-up came, and whichever comes second ends the stream
	var held Holdback
	var reread, due, backlogDone atomic.Bool
	var stopPause func() bool
	defer func() {
		if stopPause != nil {
			stopPause()
		}
	}()

	for {
		ev, err := stream.Next()
		if err != nil {
			if ctx.Err() != nil {
				return true, caughtUp, false, ctx.Err()
			}
			if reread.Load() {
				return false, caughtUp, true, nil
			}
			return false, caughtUp, false, err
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
			backlogDone.Store(true)
			if due.Load() {
				// the pause ended while the backlog was still coming
				reread.Store(true)
				return false, caughtUp, true, nil
			}
		case Replaced:
			if f.OnReplaced != nil {
				f.OnReplaced()
			}
			return true, caughtUp, false, nil
		case Error:
			if fatal(ev.Err) {
				return true, caughtUp, false, ev.Err
			}
			return false, caughtUp, false, ev.Err
		case Message:
			if held.Holds(ev.Log) {
				// behind a record that could not be checked: neither
				// handled nor acked, it comes again after the next attach
				continue
			}
			err := f.consume(ctx, ev.Message)
			var unchecked *UncheckedError
			switch {
			case err == nil:
			case ctx.Err() != nil:
				return true, caughtUp, false, ctx.Err()
			case errors.As(err, &unchecked):
				held.Hold(unchecked)
				if stopPause == nil {
					stopPause = f.startPause(f.heldPause(backoff), func() {
						due.Store(true)
						if backlogDone.Load() {
							reread.Store(true)
							_ = stream.Close()
						}
					})
				}
			default:
				return fatal(err), caughtUp, false, err
			}
		}
	}
}

// startPause calls fn after d and returns the function that stops it.
func (f *Follower) startPause(d time.Duration, fn func()) func() bool {
	if f.afterFunc != nil {
		return f.afterFunc(d, fn)
	}
	return time.AfterFunc(d, fn).Stop
}

// heldPause returns the pause before a log held back is read again: the
// next pause of backoff, and at least HeldPause.
func (f *Follower) heldPause(backoff *Backoff) time.Duration {
	least := f.HeldPause
	if least <= 0 {
		least = DefaultHeldPause
	}
	return max(backoff.Next(), least)
}

// consume handles one record: it classifies it, runs the handler for a
// surfaced one, acks it and, once the ack is confirmed, forgets its id. A
// non-nil error ends the stream, except an *UncheckedError: the record is
// not acked, its log is held back, and it comes again after the follower
// attached anew.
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
