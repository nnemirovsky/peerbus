package client

import (
	"context"
	"math/rand/v2"
	"time"
)

// Backoff is the pause between two tries of something that keeps failing. It
// starts at a least pause and doubles with every try, up to a longest one,
// and every pause is jittered, so that clients that failed together do not
// come back together.
//
// A Backoff is not safe for concurrent use.
type Backoff struct {
	least, longest time.Duration
	// step is the upper bound of the next pause.
	step time.Duration
}

// NewBackoff returns a Backoff that starts at least and grows to longest. A
// least that is not positive means defaultLeast. A longest below the least
// pause means defaultLongest, or the least pause when that is longer.
func NewBackoff(least, longest, defaultLeast, defaultLongest time.Duration) *Backoff {
	if least <= 0 {
		least = defaultLeast
	}
	if longest < least {
		longest = max(defaultLongest, least)
	}
	return &Backoff{least: least, longest: longest, step: least}
}

// Next returns the pause before the next try, between half the current step
// and all of it, and doubles the step for the try after that.
func (b *Backoff) Next() time.Duration {
	pause := b.step/2 + rand.N(b.step/2+1)
	b.step = min(b.step*2, b.longest)
	return pause
}

// Reset starts over at the least pause: what was failing has worked.
func (b *Backoff) Reset() { b.step = b.least }

// Sleep waits for d. It returns early, with the error of ctx, when ctx ends.
func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
