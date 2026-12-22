package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func testKey(t *testing.T, fill byte) *Key {
	t.Helper()
	k, err := ParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, KeySize)))
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	return k
}

func TestParseKey(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, KeySize))
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"padded", good, true},
		{"unpadded", strings.TrimRight(good, "="), true},
		{"surrounding space", " " + good + "\n", true},
		{"short", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, KeySize-1)), false},
		{"long", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, KeySize+1)), false},
		{"empty", "", false},
		{"not base64", "!!!not base64!!!", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseKey(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("ParseKey(%q) error = %v, want ok=%v", tt.in, err, tt.ok)
			}
			if err != nil && tt.in != "" && strings.Contains(err.Error(), tt.in) {
				t.Errorf("error repeats the value: %v", err)
			}
		})
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := testKey(t, 1)
	aad := []byte("id|alice/laptop|url")
	for _, plain := range [][]byte{[]byte("https://hooks.example/a/b"), {}, bytes.Repeat([]byte("x"), 4096)} {
		sealed, err := k.Seal(plain, aad)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if len(plain) > 0 && bytes.Contains(sealed, plain) {
			t.Error("sealed blob holds the plain text")
		}
		got, err := k.Open(sealed, aad)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Errorf("Open = %q, want %q", got, plain)
		}
	}
}

func TestSealUsesFreshNonces(t *testing.T) {
	k := testKey(t, 1)
	a, _ := k.Seal([]byte("same"), nil)
	b, _ := k.Seal([]byte("same"), nil)
	if bytes.Equal(a, b) {
		t.Error("two seals of one value are identical")
	}
}

func TestOpenRefuses(t *testing.T) {
	k := testKey(t, 1)
	aad := []byte("id|alice/laptop|secret")
	sealed, err := k.Seal([]byte("value"), aad)
	if err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), sealed...)
	flipped[len(flipped)-1] ^= 1
	flippedNonce := append([]byte(nil), sealed...)
	flippedNonce[0] ^= 1
	tests := []struct {
		name   string
		key    *Key
		sealed []byte
		aad    []byte
	}{
		{"wrong key", testKey(t, 2), sealed, aad},
		{"wrong aad", k, sealed, []byte("id|alice/laptop|url")},
		{"no aad", k, sealed, nil},
		{"tampered tag", k, flipped, aad},
		{"tampered nonce", k, flippedNonce, aad},
		{"truncated", k, sealed[:len(sealed)-1], aad},
		{"too short", k, sealed[:5], aad},
		{"empty", k, nil, aad},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.key.Open(tt.sealed, tt.aad); !errors.Is(err, ErrOpen) {
				t.Errorf("Open error = %v, want ErrOpen", err)
			}
		})
	}
}

// TestOpenBlobOfPreviousBuild opens a blob made by the sealing code before it
// moved out of the webhook package: the key bytes, the layout (nonce, then
// ciphertext and tag) and the additional data are the stored format.
func TestOpenBlobOfPreviousBuild(t *testing.T) {
	const fixture = "0303030303030303030303034d8ad7732912716d122f2c3798799a748c519083d1baf55f4d82d1aa789ae8c742b2f7e9c6313adab6"
	sealed, err := hex.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	got, err := testKey(t, 7).Open(sealed, []byte("id|alice/laptop|url"))
	if err != nil || string(got) != "https://hooks.example/a/b" {
		t.Fatalf("Open = %q, %v, want the sealed URL", got, err)
	}
}
