package keys_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

// newKey returns a fresh ed25519 public key.
func newKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSetAddFind(t *testing.T) {
	a, b := newKey(t), newKey(t)
	var set keys.Set
	set.Add(a, keys.SourcePinned)
	set.Add(a, keys.SourceGitHubAuth) // a duplicate keeps the first source
	set.Add(b, keys.SourceStatic)
	if len(set.Keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(set.Keys))
	}
	tests := []struct {
		name string
		key  ssh.PublicKey
		want keys.Source
		ok   bool
	}{
		{"first", a, keys.SourcePinned, true},
		{"second", b, keys.SourceStatic, true},
		{"unknown", newKey(t), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, src, ok := set.Find(ssh.FingerprintSHA256(tt.key))
			if ok != tt.ok || src != tt.want {
				t.Fatalf("Find = %v, %q; want %v, %q", ok, src, tt.ok, tt.want)
			}
			if ok && string(got.Marshal()) != string(tt.key.Marshal()) {
				t.Fatal("Find returned another key")
			}
		})
	}
	if empty := (keys.Set{}); true {
		if _, _, ok := empty.Find("SHA256:x"); ok {
			t.Fatal("the empty set found a key")
		}
	}
}
