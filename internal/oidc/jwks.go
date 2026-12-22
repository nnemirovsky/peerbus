package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
)

// The bounds of a key set: at most 256 KiB of reply and 100 keys, and RSA keys
// of at least MinRSABits.
const (
	MaxJWKSBytes = 256 << 10
	MaxJWKSKeys  = 100
	// MinRSABits is the smallest RSA modulus the broker takes.
	MinRSABits = 2048
)

// Errors of the key choice. A token's key is the one with its kid; ErrKeyNotFound
// is what a caller answers by fetching the set again (once), and the others
// are final.
var (
	ErrKeyNotFound  = errors.New("oidc: no key of the issuer matches the token")
	ErrKeyAmbiguous = errors.New("oidc: more than one key of the issuer matches the token")
	ErrKeyAlg       = errors.New("oidc: the key does not belong to the algorithm of the token")
)

var errNoKeys = errors.New("oidc: the key set holds no usable key")

// Key is a usable public signing key of an issuer.
type Key struct {
	// ID is the key's kid ("" when it has none).
	ID string
	// Alg is the algorithm the key states for itself ("" when it states none).
	Alg string
	// Public is the *rsa.PublicKey, *ecdsa.PublicKey or ed25519.PublicKey.
	Public any
}

// KeySet is the set of usable signing keys of an issuer, as ParseJWKS
// returns it. It is immutable.
type KeySet struct {
	keys    []Key
	skipped int
}

// Len returns the number of usable keys.
func (s *KeySet) Len() int { return len(s.keys) }

// Skipped returns how many keys of the document were not usable and were left
// out (a wrong use or key_ops, a type, curve or size outside the allowlist, a
// private part, a key that did not parse).
func (s *KeySet) Skipped() int { return s.skipped }

// ParseJWKS reads a JSON Web Key Set (RFC 7517). The document is a JSON object
// with a keys array of at most 100 keys. A key is skipped, and counted, when
// its use is not sig, its key_ops lack verify, its type or curve is outside
// RSA (2048 bits or more), EC P-256 and OKP Ed25519, it carries a private
// part, its own alg is outside the allowlist or does not suit its type, or it
// does not parse (an EC point off the curve included). A set with no usable
// key is an error, so a failed fetch keeps the last good set.
func ParseJWKS(body []byte) (*KeySet, error) {
	if len(body) > MaxJWKSBytes {
		return nil, errors.New("oidc: the key set is too large")
	}
	obj, err := parseObject(body)
	if err != nil {
		return nil, errors.New("oidc: the key set is no JSON object of valid UTF-8 without a repeated member")
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(obj["keys"], &raws); err != nil {
		return nil, errors.New("oidc: the key set has no keys array")
	}
	if len(raws) > MaxJWKSKeys {
		return nil, errors.New("oidc: the key set holds too many keys")
	}
	set := &KeySet{}
	for _, raw := range raws {
		key, ok := parseKey(raw)
		if !ok {
			set.skipped++
			continue
		}
		set.keys = append(set.keys, key)
	}
	if len(set.keys) == 0 {
		return nil, errNoKeys
	}
	return set, nil
}

// privateMembers are the members of a JWK that hold a private or symmetric
// part: a key with one is never taken, even if it would verify.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

func parseKey(raw json.RawMessage) (Key, bool) {
	obj, err := parseObject(raw)
	if err != nil {
		return Key{}, false
	}
	for _, m := range privateMembers {
		if _, there := obj[m]; there {
			return Key{}, false
		}
	}
	if use, present, ok := obj.str("use"); !ok || present && use != "sig" {
		return Key{}, false
	}
	if ops, present, ok := obj.strs("key_ops", false); !ok || present && !slices.Contains(ops, "verify") {
		return Key{}, false
	}
	var jwk jose.JSONWebKey
	if err := jwk.UnmarshalJSON(raw); err != nil || !jwk.Valid() || !jwk.IsPublic() {
		return Key{}, false
	}
	key := Key{ID: jwk.KeyID, Alg: jwk.Algorithm, Public: jwk.Key}
	kind, ok := keyAlg(jwk.Key)
	if !ok {
		return Key{}, false
	}
	if key.Alg != "" && (!AllowedAlg(key.Alg) || key.Alg != kind) {
		return Key{}, false
	}
	return key, true
}

// keyAlg returns the one allowed algorithm a public key suits, and false for a
// key outside the allowlist (a short RSA key, another curve).
func keyAlg(pub any) (string, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < MinRSABits {
			return "", false
		}
		return AlgRS256, true
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", false
		}
		return AlgES256, true
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", false
		}
		return AlgEdDSA, true
	}
	return "", false
}

// Key returns the key that verifies a token whose header names kid ("" when
// it has none) and alg. With a kid the key is the one with it; without one it
// is the only usable key of the algorithm (more than one is ErrKeyAmbiguous).
// A key that states an alg of its own must state the header's.
func (s *KeySet) Key(kid, alg string) (Key, error) {
	if !AllowedAlg(alg) {
		return Key{}, ErrKeyAlg
	}
	var byID, fits []Key
	for _, k := range s.keys {
		if kid != "" && k.ID != kid {
			continue
		}
		byID = append(byID, k)
		if kind, _ := keyAlg(k.Public); kind == alg && (k.Alg == "" || k.Alg == alg) {
			fits = append(fits, k)
		}
	}
	switch {
	case len(fits) == 1:
		return fits[0], nil
	case len(fits) > 1:
		return Key{}, ErrKeyAmbiguous
	case kid != "" && len(byID) > 0:
		return Key{}, ErrKeyAlg
	}
	return Key{}, ErrKeyNotFound
}
