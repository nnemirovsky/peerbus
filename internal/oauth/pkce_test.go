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
	if S256(rfcVerifier+"x") == rfcChallenge {
		t.Error("another verifier has the same challenge")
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
		if got := ValidPKCE(c.s); got != c.ok {
			t.Errorf("ValidPKCE(%s) = %v, want %v", c.name, got, c.ok)
		}
	}
}
