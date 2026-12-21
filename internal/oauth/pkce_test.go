package oauth

import (
	"strings"
	"testing"
)

// The verifier and the challenge of RFC 7636 appendix B.
const (
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func TestS256Vector(t *testing.T) {
	if got := S256(rfcVerifier); got != rfcChallenge {
		t.Errorf("S256 = %q, want %q", got, rfcChallenge)
	}
	if !VerifyS256(rfcVerifier, rfcChallenge) {
		t.Error("the RFC 7636 vector does not verify")
	}
	if VerifyS256(rfcVerifier, rfcChallenge[:len(rfcChallenge)-1]+"A") {
		t.Error("a challenge that differs in its last character verifies")
	}
	if VerifyS256(rfcVerifier+"x", rfcChallenge) {
		t.Error("another verifier verifies")
	}
	if VerifyS256(rfcVerifier, rfcVerifier) {
		t.Error("the plain method verifies as S256")
	}
	if VerifyS256(rfcVerifier[:42], S256(rfcVerifier[:42])) {
		t.Error("a verifier that is too short verifies")
	}
}

func TestPKCELengthsAndCharacters(t *testing.T) {
	cases := []struct {
		name string
		s    string
		ok   bool
	}{
		{"42", strings.Repeat("a", 42), false},
		{"43", strings.Repeat("a", 43), true},
		{"128", strings.Repeat("a", 128), true},
		{"129", strings.Repeat("a", 129), false},
		{"every allowed character", strings.Repeat("aZ09-._~", 6), true},
		{"a plus", strings.Repeat("a", 42) + "+", false},
		{"a slash", strings.Repeat("a", 42) + "/", false},
		{"padding", strings.Repeat("a", 42) + "=", false},
		{"a space", strings.Repeat("a", 42) + " ", false},
		{"non-ASCII", strings.Repeat("a", 42) + "é", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		if got := ValidChallenge(c.s); got != c.ok {
			t.Errorf("ValidChallenge(%s) = %v, want %v", c.name, got, c.ok)
		}
		if got := ValidVerifier(c.s); got != c.ok {
			t.Errorf("ValidVerifier(%s) = %v, want %v", c.name, got, c.ok)
		}
	}
}
