package client

import (
	"math"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

func TestIdleAfter(t *testing.T) {
	for _, tc := range []struct {
		keepalive int
		want      time.Duration
	}{
		{0, 60 * time.Second},
		{-1, 60 * time.Second},
		{20, 60 * time.Second},
		{1, 3 * time.Second},
		{30, 90 * time.Second},
	} {
		if got := idleAfter(tc.keepalive); got != tc.want {
			t.Errorf("idleAfter(%d) = %v, want %v", tc.keepalive, got, tc.want)
		}
	}
}

// TestEventLimit: the limit of a line and of an event follows the payload
// limit the broker announces, but only inside what a broker can be configured
// with.
func TestEventLimit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		announced int
		want      int
	}{
		{"none", 0, wire.BodyLimit(wire.DefaultMaxMessageBytes)},
		{"negative", -1, wire.BodyLimit(wire.DefaultMaxMessageBytes)},
		{"small", 100, wire.BodyLimit(100)},
		{"the largest a broker accepts", wire.MaxMessageBytesLimit, wire.BodyLimit(wire.MaxMessageBytesLimit)},
		{"more than any broker accepts", wire.MaxMessageBytesLimit + 1, wire.BodyLimit(wire.MaxMessageBytesLimit)},
		{"absurd", math.MaxInt, wire.BodyLimit(wire.MaxMessageBytesLimit)},
	} {
		if got := eventLimit(tc.announced); got != tc.want {
			t.Errorf("%s: eventLimit(%d) = %d, want %d", tc.name, tc.announced, got, tc.want)
		}
	}
}
