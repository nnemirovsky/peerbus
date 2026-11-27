package client_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
)

func TestBackoff(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name           string
		least, longest time.Duration
		// steps are the upper bounds of the pauses, in order.
		steps []time.Duration
	}{
		{"as given", 100 * ms, 500 * ms, []time.Duration{100 * ms, 200 * ms, 400 * ms, 500 * ms, 500 * ms}},
		{"the defaults", 0, 0, []time.Duration{10 * ms, 20 * ms, 40 * ms, 40 * ms}},
		{"a negative least pause", -1, 25 * ms, []time.Duration{10 * ms, 20 * ms, 25 * ms}},
		{"a longest pause below the least", 30 * ms, 20 * ms, []time.Duration{30 * ms, 40 * ms, 40 * ms}},
		{"a least pause above the default longest", 90 * ms, 0, []time.Duration{90 * ms, 90 * ms}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := client.NewBackoff(tc.least, tc.longest, 10*ms, 40*ms)
			// Twice, with a reset in between: a reset starts over.
			for round := range 2 {
				for i, step := range tc.steps {
					if got := b.Next(); got < step/2 || got > step {
						t.Fatalf("round %d, pause %d = %v, want between %v and %v", round, i, got, step/2, step)
					}
				}
				b.Reset()
			}
		})
	}
}

// TestBackoffJitter: the pauses of one step are not all the same.
func TestBackoffJitter(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 64 {
		seen[client.NewBackoff(time.Second, time.Second, time.Second, time.Second).Next()] = true
	}
	if len(seen) < 2 {
		t.Fatalf("64 first pauses were all %v", seen)
	}
}

func TestSleep(t *testing.T) {
	if err := client.Sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("Sleep = %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := client.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("Sleep under an ended context = %v, want context.Canceled", err)
	}
	if waited := time.Since(start); waited > 10*time.Second {
		t.Fatalf("Sleep waited %v under an ended context", waited)
	}
}
