package identity

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestDeviceLogins runs the shared state machine with a scripted exchange,
// with a granted answer that is no string.
func TestDeviceLogins(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	d := newDeviceLogins[int](clock)
	handle := d.add("device-code", 5*time.Second, time.Minute)

	calls := 0
	script := []pollOutcome{pollPending, pollSlowDown, pollGranted}
	exchange := func(_ context.Context, code string) (pollOutcome, int, time.Duration, error) {
		if code != "device-code" {
			t.Errorf("exchange got code %q", code)
		}
		out := script[calls]
		calls++
		return out, 42, 0, nil
	}
	poll := func() (int, bool, error) { return d.poll(context.Background(), handle, exchange) }

	if _, pending, err := poll(); !pending || err != nil || calls != 1 {
		t.Fatalf("first poll: pending %v, %v, calls %d", pending, err, calls)
	}
	// Inside the interval: no request.
	if _, pending, err := poll(); !pending || err != nil || calls != 1 {
		t.Fatalf("early poll: pending %v, %v, calls %d", pending, err, calls)
	}
	now = now.Add(5 * time.Second)
	if _, pending, _ := poll(); !pending || calls != 2 {
		t.Fatalf("slow_down poll: pending %v, calls %d", pending, calls)
	}
	// slow_down added 5 seconds: 5 seconds later is still early.
	now = now.Add(5 * time.Second)
	if _, pending, _ := poll(); !pending || calls != 2 {
		t.Fatalf("poll inside the longer interval: pending %v, calls %d", pending, calls)
	}
	now = now.Add(5 * time.Second)
	got, pending, err := poll()
	if pending || err != nil || got != 42 {
		t.Fatalf("granted poll = %d, %v, %v", got, pending, err)
	}
	// The handle is spent.
	if _, _, err := poll(); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("poll after the grant = %v, want ErrUnknownHandle", err)
	}
}

func TestDeviceLogins_ExpiryAndFailure(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := newDeviceLogins[int](func() time.Time { return now })
	failing := func(context.Context, string) (pollOutcome, int, time.Duration, error) {
		return pollFailed, 0, 0, errors.New("boom")
	}
	h := d.add("c", 0, time.Minute)
	if _, _, err := d.poll(context.Background(), h, failing); err == nil || errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("failed poll = %v, want its own error", err)
	}
	// A failure keeps the handle.
	if len(d.pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(d.pending))
	}
	now = now.Add(time.Minute)
	if _, _, err := d.poll(context.Background(), h, failing); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("expired poll = %v, want ErrUnknownHandle", err)
	}
	if _, _, err := d.poll(context.Background(), "nope", failing); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("unknown handle = %v", err)
	}
}
