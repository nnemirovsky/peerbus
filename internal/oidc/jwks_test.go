package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseJWKSKeyTypes(t *testing.T) {
	rsaKey, _, _ := rsaKeys(t)
	ec := p256(t)
	ed := ed25519Key(t)
	body := jwksOf(t,
		jwkJSON(t, &rsaKey.PublicKey, "rsa", "RS256", "sig"),
		jwkJSON(t, &ec.PublicKey, "ec", "ES256", ""),
		jwkJSON(t, ed.Public(), "ed", "EdDSA", "sig"),
	)
	set, err := ParseJWKS(body)
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 3 || set.Skipped() != 0 {
		t.Fatalf("Len=%d Skipped=%d, want 3 and 0", set.Len(), set.Skipped())
	}
	for kid, alg := range map[string]string{"rsa": "RS256", "ec": "ES256", "ed": "EdDSA"} {
		k, err := set.Key(kid, alg)
		if err != nil || k.ID != kid || k.Alg != alg {
			t.Errorf("Key(%q, %q) = %+v, %v", kid, alg, k, err)
		}
	}
}

func TestParseJWKSSkippedKeys(t *testing.T) {
	good, other, small := rsaKeys(t)
	ec := p256(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private := func(k any, kid string) json.RawMessage { return jwkPrivate(t, k, kid) }
	// a P-256 point that is not on the curve
	offCurve := mustJSON(t, map[string]any{
		"kty": "EC", "crv": "P-256", "kid": "off",
		"x": b64(make([]byte, 32)), "y": b64(append(make([]byte, 31), 1)),
	})
	tests := []struct {
		name string
		key  json.RawMessage
	}{
		{"RSA 1024", jwkJSON(t, &small.PublicKey, "k", "", "sig")},
		{"P-384", jwkJSON(t, &p384.PublicKey, "k", "", "sig")},
		{"use enc", jwkJSON(t, &other.PublicKey, "k", "", "enc")},
		{"private RSA key", private(other, "k")},
		{"private EC key", private(ec, "k")},
		{"key_ops without verify", withMember(t, jwkJSON(t, &other.PublicKey, "k", "", ""), "key_ops", []string{"encrypt"})},
		{"alg HS256", withMember(t, jwkJSON(t, &other.PublicKey, "k", "", ""), "alg", "HS256")},
		{"alg RS384", jwkJSON(t, &other.PublicKey, "k", "RS384", "")},
		{"alg for another type", jwkJSON(t, &other.PublicKey, "k", "ES256", "")},
		{"oct key", mustJSON(t, map[string]any{"kty": "oct", "k": "c2VjcmV0", "kid": "k"})},
		{"unknown type", mustJSON(t, map[string]any{"kty": "XYZ", "kid": "k"})},
		{"off-curve point", offCurve},
		{"not an object", json.RawMessage(`"x"`)},
		{"repeated member", json.RawMessage(`{"kty":"RSA","kty":"RSA"}`)},
		{"x25519", mustJSON(t, map[string]any{"kty": "OKP", "crv": "X25519", "x": b64(make([]byte, 32)), "kid": "k"})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, err := ParseJWKS(jwksOf(t, tt.key, jwkJSON(t, &good.PublicKey, "good", "RS256", "sig")))
			if err != nil {
				t.Fatal(err)
			}
			if set.Len() != 1 || set.Skipped() != 1 {
				t.Fatalf("Len=%d Skipped=%d, want 1 and 1", set.Len(), set.Skipped())
			}
			if _, err := set.Key("k", "RS256"); !errors.Is(err, ErrKeyNotFound) {
				t.Errorf("the skipped key was found: %v", err)
			}
		})
	}
}

func withMember(t *testing.T, raw json.RawMessage, name string, value any) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m[name] = value
	return mustJSON(t, m)
}

func TestParseJWKSDocumentErrors(t *testing.T) {
	rsaKey, _, _ := rsaKeys(t)
	good := jwkJSON(t, &rsaKey.PublicKey, "k", "RS256", "sig")
	many := make([]json.RawMessage, MaxJWKSKeys+1)
	for i := range many {
		many[i] = good
	}
	tests := map[string][]byte{
		"empty":           nil,
		"not json":        []byte("{"),
		"no keys member":  []byte(`{}`),
		"keys not array":  []byte(`{"keys":{}}`),
		"keys null":       []byte(`{"keys":null}`),
		"empty keys":      []byte(`{"keys":[]}`),
		"only bad keys":   []byte(`{"keys":[{"kty":"oct","k":"AA"}]}`),
		"repeated keys":   append(append([]byte(`{"keys":[],"keys":[`), good...), []byte(`]}`)...),
		"too many keys":   jwksOf(t, many...),
		"too large":       []byte(`{"keys":[],"x":"` + strings.Repeat("a", MaxJWKSBytes) + `"}`),
		"invalid utf-8":   []byte("{\"keys\":[],\"x\":\"\xff\"}"),
		"array":           []byte(`[]`),
		"keys of strings": []byte(`{"keys":["a"]}`),
	}
	for name, body := range tests {
		if _, err := ParseJWKS(body); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseJWKS(jwksOf(t, many[:MaxJWKSKeys]...)); err != nil {
		t.Errorf("a set of exactly %d keys: %v", MaxJWKSKeys, err)
	}
}

func TestKeySetKeyChoice(t *testing.T) {
	rsaA, rsaB, _ := rsaKeys(t)
	ec := p256(t)
	pub := func(k *rsa.PrivateKey) *rsa.PublicKey { return &k.PublicKey }

	t.Run("by kid", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, pub(rsaA), "a", "", ""), jwkJSON(t, pub(rsaB), "b", "", "")))
		if err != nil {
			t.Fatal(err)
		}
		k, err := set.Key("b", "RS256")
		if err != nil || k.ID != "b" {
			t.Fatalf("Key = %+v, %v", k, err)
		}
		if _, err := set.Key("c", "RS256"); !errors.Is(err, ErrKeyNotFound) {
			t.Errorf("unknown kid: %v", err)
		}
	})
	t.Run("no kid, one key of the algorithm", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, pub(rsaA), "a", "", ""), jwkJSON(t, &ec.PublicKey, "e", "", "")))
		if err != nil {
			t.Fatal(err)
		}
		k, err := set.Key("", "ES256")
		if err != nil || k.ID != "e" {
			t.Fatalf("Key = %+v, %v", k, err)
		}
		if k, err := set.Key("", "RS256"); err != nil || k.ID != "a" {
			t.Fatalf("Key = %+v, %v", k, err)
		}
		if _, err := set.Key("", "EdDSA"); !errors.Is(err, ErrKeyNotFound) {
			t.Errorf("no key of the algorithm: %v", err)
		}
	})
	t.Run("no kid, two keys of the algorithm", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, pub(rsaA), "a", "", ""), jwkJSON(t, pub(rsaB), "b", "", "")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Key("", "RS256"); !errors.Is(err, ErrKeyAmbiguous) {
			t.Errorf("err = %v, want ErrKeyAmbiguous", err)
		}
	})
	t.Run("one kid on two keys of the algorithm", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, pub(rsaA), "same", "", ""), jwkJSON(t, pub(rsaB), "same", "", "")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Key("same", "RS256"); !errors.Is(err, ErrKeyAmbiguous) {
			t.Errorf("err = %v, want ErrKeyAmbiguous", err)
		}
	})
	t.Run("a key's alg must be the header's", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, &ec.PublicKey, "e", "ES256", "")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Key("e", "RS256"); !errors.Is(err, ErrKeyAlg) {
			t.Errorf("a kid of a key of another algorithm: %v", err)
		}
		if _, err := set.Key("e", "HS256"); !errors.Is(err, ErrKeyAlg) {
			t.Errorf("an algorithm outside the allowlist: %v", err)
		}
	})
	t.Run("a key without a kid is not found by one", func(t *testing.T) {
		set, err := ParseJWKS(jwksOf(t, jwkJSON(t, pub(rsaA), "", "", "")))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := set.Key("x", "RS256"); !errors.Is(err, ErrKeyNotFound) {
			t.Errorf("err = %v", err)
		}
		if _, err := set.Key("", "RS256"); err != nil {
			t.Errorf("no kid at all: %v", err)
		}
	})
}
