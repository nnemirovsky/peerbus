package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// defaultKeyLookupTimeout bounds the key lookup of one send. It is longer
// than a receiver's, because the broker's answer decides whether the post is
// stored, and a lookup that is cut short makes the post "unverified".
const defaultKeyLookupTimeout = 10 * time.Second

// The lookup budget of a login: how many key lookups that ask the key source
// (GitHub) the posts of one login may cause per keyLookupWindow, as a token
// bucket. A lookup the resolver answers from what it holds (a cached entry,
// the static list, a backoff) costs nothing, so a sender whose keys are
// cached never meets the budget; a lookup past it is not made and the post
// is "unverified". prepareSig runs before every other check of a send, so
// this, not the send limit, is what bounds the requests one caller can make
// the broker send to GitHub. The cache allows about one source request per
// login per minute (MissRefresh, FailBackoff); the budget holds a caller well
// below the 60 requests an hour of a broker without a token.
const (
	keyLookupBudget = 10
	keyLookupWindow = time.Hour
)

// sigBinding is what the broker found out about the signature of a send
// before it took the hold of the caller: the sig_check value to store and
// the fingerprint of the key the signature was made with. The zero value is
// "not examined": the signature, if there is one, is stored as unverified.
type sigBinding struct {
	check string
	keyFP string
}

// keyLookupTimeout returns the bound on one key lookup.
func (c Config) keyLookupTimeout() time.Duration {
	if c.keyTimeout > 0 {
		return c.keyTimeout
	}
	return defaultKeyLookupTimeout
}

// prepareSig is the first step of a send, which runs outside the hold of the
// caller: it works out the sigBinding of the request. Nothing in it touches
// the store, and nothing in it waits for GitHub while the caller is held.
//
// A signature of another algorithm than sshsig, and a request that has none,
// need no work here. For an sshsig signature it checks the math over the
// exact payload bytes, and then looks for the key among the keys of the
// caller's login (caller.Login, never the "from" of the payload): the key is
// "verified" when it is one of them, "unknown_key" when the lookup answered
// and it is not or failed for good (keys.ErrLookupFinal), and "unverified"
// when the lookup failed otherwise or ran out of time,
// or would ask the key source while the login's lookup budget is spent. A
// request that is not well formed is left for Send to refuse.
func (s *Service) prepareSig(ctx context.Context, caller Caller, req wire.SendRequest) (sigBinding, error) {
	if req.Payload == "" || req.Message != nil || req.Sig == nil || req.Sig.Alg != wire.AlgSSHSig {
		return sigBinding{}, nil
	}
	if len(req.Payload) > s.cfg.MaxMessageBytes || wire.ValidSigValue(req.Sig.Alg, req.Sig.Value) != nil {
		return sigBinding{}, nil
	}
	blob, err := base64.StdEncoding.DecodeString(req.Sig.Value)
	if err != nil {
		return sigBinding{}, nil
	}
	parsed, err := sshsig.Parse(blob)
	if err == nil {
		err = parsed.Verify([]byte(req.Payload))
	}
	switch {
	case errors.Is(err, sshsig.ErrUnsupported):
		return sigBinding{}, wire.UnsupportedSig(fmt.Sprintf("sig: %v", err))
	case err != nil:
		return sigBinding{}, wire.InvalidSignature(fmt.Sprintf("sig: %v", err))
	}

	fp := sshsig.Fingerprint(parsed.Key)
	if s.keys == nil {
		return sigBinding{check: wire.SigCheckUnknownKey, keyFP: fp}, nil
	}
	if !s.lookupAllowed(caller.Login, fp) {
		s.log.Debug("key lookup budget spent", "login", caller.Login)
		return sigBinding{check: wire.SigCheckUnverified, keyFP: fp}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, s.cfg.keyLookupTimeout())
	defer cancel()
	set, err := s.keys.Keys(lctx, caller.Login, fp)
	switch {
	case errors.Is(err, keys.ErrNoSource):
		return sigBinding{check: wire.SigCheckUnknownKey, keyFP: fp}, nil
	case errors.Is(err, keys.ErrLookupFinal):
		// No key can bind, now or on a retry: a lookup that failed for good
		// (a key list over the page limit) is no outage to answer with
		// keys_unavailable, which a sender retries. The operator hears why
		// the post is stored unknown_key, once per request to the source
		// (the answers of the backoff after it say the same thing again).
		s.logLookupFailure("key lookup failed for good; the post is stored unknown_key", caller.Login, err)
		return sigBinding{check: wire.SigCheckUnknownKey, keyFP: fp}, nil
	case errors.Is(err, keys.ErrTokenRefused):
		// The broker's own token: the operator's problem, not the sender's.
		s.logLookupFailure("the key source refused the broker's token ("+EnvGitHubOrgToken+
			"); posts are stored unverified until it is fixed", caller.Login, err)
		return sigBinding{check: wire.SigCheckUnverified, keyFP: fp}, nil
	case err != nil:
		s.log.Debug("key lookup failed", "login", caller.Login, "err", err)
		return sigBinding{check: wire.SigCheckUnverified, keyFP: fp}, nil
	}
	if _, _, ok := set.Find(fp); ok {
		return sigBinding{check: wire.SigCheckVerified, keyFP: fp}, nil
	}
	return sigBinding{check: wire.SigCheckUnknownKey, keyFP: fp}, nil
}

// logLookupFailure logs a lookup failure the operator should hear about at
// Warn, and at Debug when the cache answered from its failure backoff, which
// repeats the answer of a request already logged.
func (s *Service) logLookupFailure(msg, login string, err error) {
	if errors.Is(err, keys.ErrSourceBackoff) {
		s.log.Debug(msg, "login", login, "err", err)
		return
	}
	s.log.Warn(msg, "login", login, "err", err)
}

// lookupAllowed reports whether a lookup of the key fp for login may go to
// the resolver, and charges the lookup budget of login when the lookup would
// ask the key source. A resolver that cannot tell (it is no keys.Prober) is
// charged for every lookup.
func (s *Service) lookupAllowed(login, fp string) bool {
	if p, ok := s.keys.(keys.Prober); ok && !p.WouldFetch(login, fp) {
		return true
	}
	ok, _ := s.keyLookups.allow(limitKey{peer: login})
	return ok
}
