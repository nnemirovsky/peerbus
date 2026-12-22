package oauth

import (
	"crypto/sha256"
	"encoding/base64"
)

// The bounds of a PKCE code verifier and of a code challenge (RFC 7636
// section 4.1 and 4.2; the S256 challenge of a 32-byte hash is 43 characters).
const (
	MinVerifierLen = 43
	MaxVerifierLen = 128
	MethodS256     = "S256"
)

// ValidPKCE reports whether s is a code verifier or a code challenge: 43 to
// 128 characters of the unreserved set [A-Za-z0-9-._~].
func ValidPKCE(s string) bool {
	if len(s) < MinVerifierLen || len(s) > MaxVerifierLen {
		return false
	}
	return Unreserved(s)
}

// Unreserved reports whether every byte of s is in the unreserved set
// [A-Za-z0-9-._~] of RFC 3986.
func Unreserved(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// S256 returns the S256 challenge of a verifier: BASE64URL(SHA256(verifier))
// without padding. The broker compares it with the code's challenge in
// constant time, in the store's transaction.
func S256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
