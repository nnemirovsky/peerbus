package keys_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

func TestPinsRoundTrip(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	var p keys.Pins
	if _, err := p.Add("https://one.example", "Alice", line(k1, "work")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add("https://one.example", "alice", line(k2, "")); err != nil {
		t.Fatal(err)
	}
	// the same key again is not pinned twice
	if _, err := p.Add("https://one.example", "alice", line(k1, "other comment")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add("https://two.example", "bob", line(k2, "")); err != nil {
		t.Fatal(err)
	}
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := keys.ParsePins(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := back.Marshal()
	if err != nil || !bytes.Equal(data, again) {
		t.Fatalf("round trip changed the data:\n%s\n%s", data, again)
	}
	if got := back.Keys("https://one.example", "ALICE"); len(got) != 2 {
		t.Fatalf("alice has %d pins, want 2", len(got))
	}
	if got := back.Lines("https://one.example", "alice"); !strings.HasSuffix(got[0], " work") {
		t.Errorf("comment lost: %q", got[0])
	}
	// a pin of one broker is not visible for another
	if got := back.Keys("https://two.example", "alice"); len(got) != 0 {
		t.Errorf("alice pinned on one.example is visible on two.example: %v", got)
	}
	if got := back.Logins("https://one.example"); len(got) != 1 || got[0] != "alice" {
		t.Errorf("Logins = %v", got)
	}
}

func TestPinsRemove(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	var p keys.Pins
	for _, k := range []ssh.PublicKey{k1, k2} {
		if _, err := p.Add("b", "alice", line(k, "")); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.Remove("b", "alice", ssh.FingerprintSHA256(k1)); n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
	if got := p.Keys("b", "alice"); len(got) != 1 || ssh.FingerprintSHA256(got[0]) != ssh.FingerprintSHA256(k2) {
		t.Fatalf("remaining pins = %v", got)
	}
	if n := p.Remove("b", "alice", "SHA256:nope"); n != 0 {
		t.Errorf("removed %d for an unknown fingerprint", n)
	}
	if n := p.Remove("b", "alice", ""); n != 1 {
		t.Errorf("remove all removed %d, want 1", n)
	}
	if n := p.Remove("b", "alice", ""); n != 0 {
		t.Errorf("second remove all removed %d", n)
	}
	if got := p.Logins("b"); len(got) != 0 {
		t.Errorf("empty login kept: %v", got)
	}
	data, _ := p.Marshal()
	if strings.Contains(string(data), `"b"`) {
		t.Errorf("empty broker kept: %s", data)
	}
	var zero keys.Pins
	if n := zero.Remove("b", "alice", ""); n != 0 {
		t.Errorf("remove on the zero value removed %d", n)
	}
}

func TestPinsInvalid(t *testing.T) {
	good := line(newKey(t), "")
	var p keys.Pins
	for name, tc := range map[string][3]string{
		"bad line":   {"b", "alice", "ssh-ed25519 nope"},
		"options":    {"b", "alice", `command="x" ` + good},
		"bad login":  {"b", "a b", good},
		"no broker":  {"", "alice", good},
		"empty line": {"b", "alice", ""},
	} {
		if _, err := p.Add(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("%s: Add succeeded", name)
		}
	}
	for name, data := range map[string]string{
		"not json":     "{",
		"wrong shape":  `{"b": ["x"]}`,
		"invalid line": `{"b": {"alice": ["ssh-ed25519 nope"]}}`,
	} {
		if _, err := keys.ParsePins([]byte(data)); err == nil {
			t.Errorf("%s: ParsePins succeeded", name)
		}
	}
	if p2, err := keys.ParsePins(nil); err != nil || len(p2.Logins("b")) != 0 {
		t.Errorf("ParsePins(nil) = %v, %v", p2, err)
	}
}
