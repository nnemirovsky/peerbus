// Package keys resolves the SSH public keys that belong to a login: the
// keys a signature has to come from to count as the sender's own.
//
// A Resolver answers for one login. The sources in this package are GitHub
// (the account's SSH signing keys, then its authentication keys when it has
// no signing key), and, in later files, a cache, a static list and a
// receiver's pins. Every Set records which source vouched for each key, so a
// tier note can say where a key came from.
//
// A lookup has four kinds of outcome: a Set (possibly empty: the login is
// known to have no keys here), ErrNoSource (final: no source covers this
// login), an error that wraps ErrLookupFinal (the lookup failed for a reason
// that asking again does not change) and any other error (the lookup failed,
// and a later one may succeed). A caller never reads a failed lookup as "no
// keys".
package keys

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"
)

// Source says where a key of a Set came from.
type Source string

// The key sources.
const (
	// SourcePinned is a key a receiver pinned for the login.
	SourcePinned Source = "pinned"
	// SourceGitHubSigning is an SSH signing key of a GitHub account.
	SourceGitHubSigning Source = "github-signing"
	// SourceGitHubAuth is an SSH authentication key of a GitHub account.
	SourceGitHubAuth Source = "github-auth"
	// SourceStatic is a key from the broker's static configuration.
	SourceStatic Source = "static-config"
)

// ErrNoSource reports that no key source covers a login. It is final: asking
// again changes nothing until the configuration does.
var ErrNoSource = errors.New("keys: no key source for the login")

// ErrLookupFinal marks a failed lookup that asking again does not change: the
// source answered, and the answer is not a key list it will ever turn into
// one (a list longer than one page of 100 keys, a refusal that is no rate
// limit). A receiver takes the signature as checked and not bound (attested,
// final) rather than holding the message back for good; a failure that can
// change (the network, a server error, a rate limit, a timeout, a backoff)
// does not wrap it.
var ErrLookupFinal = errors.New("keys: the lookup cannot succeed by asking again")

// ErrTokenRefused reports that a source refused a lookup made with a token
// (a 401, or a 403 that is no rate limit): the token has expired, was
// revoked or lacks a right. It is not final, because fixing the token makes
// the next lookup succeed, and it is a problem of the operator, not of the
// sender, so the broker logs it as a warning.
var ErrTokenRefused = errors.New("keys: the source refused the token")

// Set is the keys of one login. Source names the source of each key by its
// fingerprint.
type Set struct {
	Keys   []ssh.PublicKey
	Source map[string]Source
}

// Add appends key to the set, from src. A key already in the set (by
// fingerprint) is left as it is.
func (s *Set) Add(key ssh.PublicKey, src Source) {
	fp := ssh.FingerprintSHA256(key)
	if _, ok := s.Source[fp]; ok {
		return
	}
	if s.Source == nil {
		s.Source = make(map[string]Source)
	}
	s.Keys = append(s.Keys, key)
	s.Source[fp] = src
}

// Find returns the key with the given fingerprint and its source.
func (s *Set) Find(fp string) (ssh.PublicKey, Source, bool) {
	src, ok := s.Source[fp]
	if !ok {
		return nil, "", false
	}
	for _, k := range s.Keys {
		if ssh.FingerprintSHA256(k) == fp {
			return k, src, true
		}
	}
	return nil, "", false
}

// Resolver finds the keys of a login.
//
// login is normalised by the resolver (wire.NormalizeLogin). want is the
// fingerprint the caller needs to bind, or "" when it wants every key; a
// source that has no cache ignores it. The Set is the keys the source
// answered with; an empty Set is a source's answer that the login has none.
type Resolver interface {
	Keys(ctx context.Context, login, want string) (Set, error)
}
