package client

import (
	"fmt"
	"testing"
)

// TestDedupe_RepeatIDSuppressed: the first sighting is new (Seen=false),
// every repeat is suppressed (Seen=true).
func TestDedupe_RepeatIDSuppressed(t *testing.T) {
	d := NewDedupe()
	if d.Seen("a") {
		t.Fatalf("first sighting of a must be new (Seen=false)")
	}
	if !d.Seen("a") {
		t.Fatalf("repeat of a must be suppressed (Seen=true)")
	}
	if !d.Seen("a") {
		t.Fatalf("second repeat of a must still be suppressed")
	}
}

// TestDedupe_DistinctIDsPass: different ids are each new on first sight.
func TestDedupe_DistinctIDsPass(t *testing.T) {
	d := NewDedupe()
	for _, id := range []string{"x", "y", "z"} {
		if d.Seen(id) {
			t.Fatalf("distinct id %q wrongly reported as already seen", id)
		}
	}
}

// TestDedupe_NothingIsEvicted: an id stays until it is forgotten, however
// many others follow. A set that evicted would show the redelivery of an
// evicted id a second time; the generic adapter holds the ids of a whole
// batch until its ack is confirmed.
func TestDedupe_NothingIsEvicted(t *testing.T) {
	const n = 10000
	d := NewDedupe()
	for i := range n {
		if d.Seen(fmt.Sprintf("id-%d", i)) {
			t.Fatalf("id-%d should be new", i)
		}
	}
	if d.Len() != n {
		t.Fatalf("len = %d, want %d", d.Len(), n)
	}
	for i := range n {
		if !d.Seen(fmt.Sprintf("id-%d", i)) {
			t.Fatalf("id-%d was dropped from the set", i)
		}
	}
}

// TestDedupe_Forget: forgetting an id makes a later sighting new again
// (the "redeliver until consumed" mechanism of the follower).
func TestDedupe_Forget(t *testing.T) {
	d := NewDedupe()
	d.Seen("k")
	if !d.Seen("k") {
		t.Fatalf("k should be seen before forget")
	}
	d.Forget("k")
	if d.Seen("k") {
		t.Fatalf("after forget, k must be treated as new again")
	}
	// forget of an absent id is a no-op.
	d.Forget("absent")
}

// TestDedupe_Reset: after a reset every id is new again.
func TestDedupe_Reset(t *testing.T) {
	d := NewDedupe()
	d.Seen("a")
	d.Seen("b")
	d.Reset()
	if d.Len() != 0 {
		t.Fatalf("len after reset = %d, want 0", d.Len())
	}
	if d.Seen("a") || d.Seen("b") {
		t.Fatalf("ids must be new after a reset")
	}
	if !d.Seen("a") {
		t.Fatalf("a must be seen again after being recorded")
	}
}
