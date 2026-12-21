package oauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
)

// The bounds of a PKCE code verifier and of a code challenge (RFC 7636
// section 4.1 and 4.2; the S256 challenge of a 32-byte hash is 43 characters).
const (
	MinVerifierLen = 43
	MaxVerifierLen = 128
	MethodS256     = "S256"
)

// validPKCEString reports whether s is 43 to 128 characters of the unreserved
// set [A-Za-z0-9-._~].
func validPKCEString(s string) bool {
	if len(s) < MinVerifierLen || len(s) > MaxVerifierLen {
		return false
	}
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

// ValidChallenge reports whether s is a code challenge: 43 to 128 characters
// of [A-Za-z0-9-._~].
func ValidChallenge(s string) bool { return validPKCEString(s) }

// ValidVerifier reports whether s is a code verifier: 43 to 128 characters of
// [A-Za-z0-9-._~].
func ValidVerifier(s string) bool { return validPKCEString(s) }

// S256 returns the S256 challenge of a verifier: BASE64URL(SHA256(verifier))
// without padding.
func S256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifyS256 reports whether the verifier is valid and its S256 challenge
// equals challenge. The comparison takes the same time whatever the
// challenge holds.
func VerifyS256(verifier, challenge string) bool {
	if !ValidVerifier(verifier) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(S256(verifier)), []byte(challenge)) == 1
}
