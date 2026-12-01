package keys_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

// line renders key as an authorized_keys line with the comment.
func line(key ssh.PublicKey, comment string) string {
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if comment != "" {
		l += " " + comment
	}
	return l
}

func TestParseStatic(t *testing.T) {
	alice1, alice2, bob := newKey(t), newKey(t), newKey(t)
	spec := "Alice=" + line(alice1, "laptop") + ";alice=" + line(alice2, "a=b c") + ";bob=" + line(bob, "") + ";"
	s, err := keys.ParseStatic(spec)
	if err != nil {
		t.Fatal(err)
	}
	set, err := s.Keys(context.Background(), "ALICE", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 2 {
		t.Fatalf("alice has %d keys, want 2 (login normalised, comment with =)", len(set.Keys))
	}
	for _, k := range []ssh.PublicKey{alice1, alice2} {
		if _, src, ok := set.Find(ssh.FingerprintSHA256(k)); !ok || src != keys.SourceStatic {
			t.Errorf("key %s: found=%v source=%q", ssh.FingerprintSHA256(k), ok, src)
		}
	}
	if got := len(s.Logins()); got != 2 {
		t.Errorf("Logins = %d, want 2", got)
	}
	none, err := s.Keys(context.Background(), "carol", "")
	if err != nil || len(none.Keys) != 0 {
		t.Errorf("unknown login: %v, %v; want an empty set", none, err)
	}
}

func TestParseStaticEmpty(t *testing.T) {
	s, err := keys.ParseStatic("")
	if err != nil || len(s.Logins()) != 0 {
		t.Fatalf("ParseStatic(\"\") = %v, %v", s, err)
	}
}

func TestParseStaticErrors(t *testing.T) {
	good := line(newKey(t), "")
	tests := []struct{ name, spec string }{
		{"no equals", "alice " + good},
		{"empty key", "alice="},
		{"not a key", "alice=ssh-ed25519 notbase64"},
		{"options", "alice=command=\"echo\" " + good},
		{"options with from", "alice=from=\"10.0.0.1\" " + good},
		{"bad login", "al ice=" + good},
		{"empty login", "=" + good},
		{"trailing text line", "alice=" + good + "\n" + good},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := keys.ParseStatic(tt.spec); err == nil {
				t.Errorf("ParseStatic(%q) succeeded, want an error", tt.spec)
			}
		})
	}
}
