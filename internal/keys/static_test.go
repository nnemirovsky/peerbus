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

// TestParseStaticErrorsEchoNothing checks that an error names an entry by
// its position and repeats no part of it, so the static-token list put into
// the keys variable by mistake leaves no token in a log.
func TestParseStaticErrorsEchoNothing(t *testing.T) {
	good := line(newKey(t), "")
	token := strings.Repeat("tok3n", 8)
	tests := []struct {
		name, spec, entry string
		secrets           []string
	}{
		// A base64 token often ends in "=", which splits the entry there, so
		// the text before it is validated as a login.
		{"the token list with a padded token", "alice:" + token + "=,bob:" + token + "==", "entry 1", []string{"alice:", token[:6]}},
		{"the token list without an equals sign", "alice:" + token + ",bob:" + token, "entry 1", []string{"alice:", token[:6]}},
		{"a later entry", "alice=" + good + ";bob:" + token + "=", "entry 2", []string{"bob:", token[:6]}},
		{"a bad key", "alice=" + good + ";;bob=ssh-ed25519 " + token, "entry 2", []string{"bob", token[:6]}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := keys.ParseStatic(tt.spec)
			if err == nil {
				t.Fatalf("ParseStatic succeeded, want an error")
			}
			if !strings.Contains(err.Error(), tt.entry) {
				t.Errorf("error %q does not name %s", err, tt.entry)
			}
			for _, s := range tt.secrets {
				if strings.Contains(err.Error(), s) {
					t.Errorf("error %q repeats %q of the entry", err, s)
				}
			}
		})
	}
}
