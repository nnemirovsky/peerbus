// Package seal seals small values at rest with AES-256-GCM under a 32-byte
// key, binding each blob to additional data so a blob never opens for another
// owner. The broker seals webhook URLs and secrets, and the refresh tokens of
// an OpenID Connect login, with it. It imports nothing of this module.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// KeySize is the length in bytes of a sealing key.
const KeySize = 32

// ErrOpen is returned by Open for a blob that was not sealed with the key and
// the additional data, or that was changed. It says nothing more, so a caller
// cannot tell the causes apart.
var ErrOpen = errors.New("seal: cannot open sealed value")

// Key seals and opens values with AES-256-GCM. The zero Key is unusable;
// build one with ParseKey.
type Key struct {
	aead cipher.AEAD
}

// ParseKey reads a key from its base64 form (standard alphabet, padding
// optional). The decoded key must be exactly KeySize bytes. The error never
// repeats the value.
func ParseKey(s string) (*Key, error) {
	s = strings.TrimSpace(s)
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, errors.New("seal key: not valid base64")
	}
	if len(raw) != KeySize {
		return nil, fmt.Errorf("seal key: %d bytes, want %d", len(raw), KeySize)
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, fmt.Errorf("seal key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("seal key: %w", err)
	}
	return &Key{aead: aead}, nil
}

// Seal encrypts plain under a fresh random nonce, binding it to aad. The
// result is the nonce followed by the ciphertext and tag.
func (k *Key) Seal(plain, aad []byte) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	return k.aead.Seal(nonce, nonce, plain, aad), nil
}

// Open decrypts a blob made by Seal with the same key and aad. Any failure is
// ErrOpen.
func (k *Key) Open(sealed, aad []byte) ([]byte, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n+k.aead.Overhead() {
		return nil, ErrOpen
	}
	plain, err := k.aead.Open(nil, sealed[:n], sealed[n:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}
