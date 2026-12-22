package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	testIssuer = "https://idp.example"
	testClient = "peerbus-client"
)

var testNow = time.Unix(1_800_000_000, 0)

var (
	rsaOnce    sync.Once
	rsa2048    *rsa.PrivateKey
	rsa2048b   *rsa.PrivateKey
	rsa1024Key *rsa.PrivateKey
	rsaOnceErr error
)

func rsaKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	rsaOnce.Do(func() {
		var err error
		if rsa2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			rsaOnceErr = err
			return
		}
		if rsa2048b, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			rsaOnceErr = err
			return
		}
		rsa1024Key, rsaOnceErr = rsa.GenerateKey(rand.Reader, 1024)
	})
	if rsaOnceErr != nil {
		t.Fatalf("generate RSA key: %v", rsaOnceErr)
	}
	return rsa2048, rsa2048b, rsa1024Key
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signJWS builds a compact JWS by hand, so a test can make a header the
// libraries would not.
func signJWS(t *testing.T, alg string, key any, header map[string]any, payload []byte) string {
	t.Helper()
	if _, there := header["alg"]; !there {
		header["alg"] = alg
	}
	input := b64(mustJSON(t, header)) + "." + b64(payload)
	var sig []byte
	switch alg {
	case "RS256", "RS384":
		h := crypto.SHA256
		if alg == "RS384" {
			h = crypto.SHA384
		}
		hh := h.New()
		hh.Write([]byte(input))
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), h, hh.Sum(nil)); err != nil {
			t.Fatal(err)
		}
	case "ES256":
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key.(*ecdsa.PrivateKey), sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case "EdDSA":
		sig = ed25519.Sign(key.(ed25519.PrivateKey), []byte(input))
	case "HS256":
		m := hmac.New(sha256.New, key.([]byte))
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "HS512":
		m := hmac.New(sha512.New, key.([]byte))
		m.Write([]byte(input))
		sig = m.Sum(nil)
	case "none":
	default:
		t.Fatalf("unknown alg %q", alg)
	}
	return input + "." + b64(sig)
}

// jwkJSON marshals a public key as a JWK.
func jwkJSON(t *testing.T, pub any, kid, alg, use string) json.RawMessage {
	t.Helper()
	b, err := (jose.JSONWebKey{Key: pub, KeyID: kid, Algorithm: alg, Use: use}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func jwksOf(t *testing.T, keys ...json.RawMessage) []byte {
	t.Helper()
	return mustJSON(t, map[string]any{"keys": keys})
}

// merge returns a copy of base with the members of over applied; a nil value
// deletes the member.
func merge(base, over map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

func validClaims() map[string]any {
	return map[string]any{
		"iss":   testIssuer,
		"aud":   testClient,
		"sub":   "user-1",
		"exp":   testNow.Add(time.Hour).Unix(),
		"iat":   testNow.Unix(),
		"nonce": "n-0",
	}
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func ed25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// jwkPrivate marshals a private key as a JWK.
func jwkPrivate(t *testing.T, key any, kid string) json.RawMessage {
	t.Helper()
	b, err := (jose.JSONWebKey{Key: key, KeyID: kid}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
