// Package hmac signs and verifies a message payload with HMAC-SHA256 under a
// shared secret.
//
// The MAC covers the payload bytes exactly as the sender produced them. A
// receiver verifies it over the payload text it received and never rebuilds
// that text, so there is no canonical form to agree on. The broker never
// holds the secret: only the peers sign and verify, so a broker host cannot
// forge a message.
package hmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// MinSecretLen is the minimum accepted length of the shared secret, in bytes.
//
// The strength of HMAC-SHA256 is bounded by the entropy of its key. 32 bytes
// matches the SHA-256 output size and is the usual floor for a secret that is
// handed out out-of-band; anything shorter is rejected instead of being used
// to sign with a weak key.
const MinSecretLen = 32

var (
	// ErrShortSecret is returned when the secret is shorter than MinSecretLen.
	ErrShortSecret = fmt.Errorf("hmac: secret must be at least %d bytes", MinSecretLen)
	// ErrBadHex is returned when the MAC to verify is not valid hex.
	ErrBadHex = errors.New("hmac: mac is not valid hex")
	// ErrVerify is returned when the MAC does not match the payload.
	ErrVerify = errors.New("hmac: signature mismatch")
)

// Sign returns HMAC-SHA256(secret, payload) as lowercase hex.
func Sign(secret, payload []byte) (string, error) {
	sum, err := sum(secret, payload)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

// Verify recomputes the MAC of payload and compares it with hexMAC in
// constant time. It returns nil only on an exact match. The hex is decoded
// before the comparison, so its letter case does not matter.
func Verify(secret, payload []byte, hexMAC string) error {
	want, err := sum(secret, payload)
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(hexMAC)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadHex, err)
	}
	if !hmac.Equal(got, want) {
		return ErrVerify
	}
	return nil
}

func sum(secret, payload []byte) ([]byte, error) {
	if len(secret) < MinSecretLen {
		return nil, ErrShortSecret
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return mac.Sum(nil), nil
}
