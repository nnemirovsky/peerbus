package client

import (
	"testing"
	"time"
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
