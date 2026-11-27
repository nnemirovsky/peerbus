package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestAdapterNotAvailable: until the v2 adapter modes are wired in, `adapter`
// says so on stderr and exits 2, with or without a mode.
func TestAdapterNotAvailable(t *testing.T) {
	for _, args := range [][]string{
		{"adapter"},
		{"adapter", "--adapter=generic"},
		{"adapter", "--adapter=cc"},
		{"adapter", "--adapter=bogus"},
	} {
		var out, errb bytes.Buffer
		if code := dispatch(args, &out, &errb); code != 2 {
			t.Fatalf("%v exit %d, want 2 (stderr=%q)", args, code, errb.String())
		}
		if !strings.Contains(errb.String(), "adapter: not available in this build step") {
			t.Fatalf("%v stderr = %q, want the not-available message", args, errb.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%v stdout = %q, want nothing", args, out.String())
		}
	}
}
