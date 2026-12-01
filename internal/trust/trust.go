// Package trust decides how far a received message can be trusted.
//
// The receiver computes the tier itself, from the message record and the
// verifiers it has configured: nothing the broker says is taken as proof of a
// signature. An invalid message is never surfaced to an agent.
package trust

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/hmac"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Tier is the trust level of a received message.
type Tier string

// The three tiers.
const (
	// TierSigned: the payload carries a signature and a verifier configured
	// here accepted it.
	TierSigned Tier = "signed"
	// TierAttested: the sender is the one the broker authenticated, and no
	// signature was checked here (there is none, or no verifier for it).
	TierAttested Tier = "attested"
	// TierInvalid: the record contradicts itself or its signature fails. Such
	// a message is dropped before any surface sees it.
	TierInvalid Tier = "invalid"
)

// NoteSigUnchecked is the Result.Note of an attested message that carries a
// signature no verifier configured here can check.
const NoteSigUnchecked = "signature present, not checked here"

// ErrWrongAlg is returned by a verifier that is handed a signature of another
// algorithm than its own.
var ErrWrongAlg = errors.New("trust: signature algorithm does not match the verifier")

// Signer signs the payload bytes of an outgoing message.
type Signer interface {
	Sign(payload []byte) (wire.Sig, error)
}

// Binding is what a verifier found out about a signature whose math holds.
// The zero value means signed: the signature is the sender's own.
//
// Unbound means the signature holds but cannot be tied to the sender: the
// message is attested, with Note saying why. Unchecked is an attested result
// that is not final: the check could not be completed (a key lookup failed)
// and a later look may find the message signed. KeyFP and KeySource name the
// key the signature was made with, and the source that vouched for it.
type Binding struct {
	KeyFP     string
	KeySource string
	Note      string
	Unbound   bool
	Unchecked bool
}

// Verifier checks signatures of one algorithm. from is the payload's sender
// (a peer name): a verifier that holds a key per sender uses it to pick the
// key, a shared-secret verifier ignores it.
//
// An error means the signature is invalid. A nil error with a zero Binding
// means signed.
type Verifier interface {
	Alg() string
	Verify(ctx context.Context, payload []byte, sig wire.Sig, from string) (Binding, error)
}

// cloneSecret returns a copy of a shared HMAC secret, or hmac.ErrShortSecret
// and no copy for one shorter than hmac.MinSecretLen.
func cloneSecret(secret []byte) ([]byte, error) {
	if len(secret) < hmac.MinSecretLen {
		return nil, hmac.ErrShortSecret
	}
	return bytes.Clone(secret), nil
}

// HMACSigner signs with HMAC-SHA256 under a shared secret. The zero value
// holds no secret and fails every Sign with hmac.ErrShortSecret.
type HMACSigner struct {
	secret []byte
}

// NewHMACSigner returns a signer for secret, which must be at least
// hmac.MinSecretLen bytes (hmac.ErrShortSecret otherwise). The secret is
// copied.
func NewHMACSigner(secret []byte) (HMACSigner, error) {
	key, err := cloneSecret(secret)
	return HMACSigner{secret: key}, err
}

// Sign returns the hmac-sha256 signature of payload.
func (s HMACSigner) Sign(payload []byte) (wire.Sig, error) {
	value, err := hmac.Sign(s.secret, payload)
	if err != nil {
		return wire.Sig{}, err
	}
	return wire.Sig{Alg: wire.AlgHMAC, Value: value}, nil
}

// HMACVerifier verifies hmac-sha256 signatures under a shared secret. The
// zero value holds no secret and fails every Verify with hmac.ErrShortSecret.
type HMACVerifier struct {
	secret []byte
}

// NewHMACVerifier returns a verifier for secret, which must be at least
// hmac.MinSecretLen bytes (hmac.ErrShortSecret otherwise). The secret is
// copied.
func NewHMACVerifier(secret []byte) (HMACVerifier, error) {
	key, err := cloneSecret(secret)
	return HMACVerifier{secret: key}, err
}

// Alg returns wire.AlgHMAC.
func (HMACVerifier) Alg() string { return wire.AlgHMAC }

// Verify checks sig over payload. The secret is shared by every peer, so the
// sender's name plays no part.
func (v HMACVerifier) Verify(_ context.Context, payload []byte, sig wire.Sig, _ string) (Binding, error) {
	if sig.Alg != wire.AlgHMAC {
		return Binding{}, fmt.Errorf("%w: %s", ErrWrongAlg, wire.Echo(sig.Alg))
	}
	return Binding{}, hmac.Verify(v.secret, payload, sig.Value)
}

// Result is what Classify found out about a message.
//
// SigAlg is the algorithm of the signature the message carries, empty for an
// unsigned one, whether or not the signature was checked. Note explains the
// tier where it needs explaining: why a message is invalid, or
// NoteSigUnchecked, or what vouched for a signed one. KeyFP and KeySource name
// the key of a signature whose math holds and the source that bound it
// (KeySource only when it did). Unchecked marks an attested result that is not
// final: the keys could not be looked up, so a later look may decide
// otherwise. Payload is the parsed payload; it is the zero value when the
// payload text does not parse.
type Result struct {
	Tier
	SigAlg    string
	Note      string
	KeyFP     string
	KeySource string
	Unchecked bool
	Payload   wire.Payload
}

// Surfaced is a message together with its classification: the unit every
// surface renders.
type Surfaced struct {
	Message wire.Message
	Result
}

// Classify computes the trust tier of a message record.
//
// self is the receiving peer name for a record that arrived through pull or
// the event stream, and empty for a lookup by id. The rules, in order:
//
//  1. The payload does not parse, or its id is not the record's id, or its
//     sender is not the one the broker attested, or its kind and target do
//     not name the record's log, or (self is set and) it is a direct message
//     addressed to another peer: invalid. The last check stops a broker from
//     replaying a signed direct message into another session.
//  2. No signature: attested.
//  3. A verifier for the signature's algorithm is given: signed when it
//     accepts the signature and binds it to the sender, attested when the
//     signature holds but is not tied to the sender (or the check could not
//     be completed: Result.Unchecked), invalid when it fails. With several
//     verifiers for one algorithm (two secrets during a rotation) one
//     acceptance is enough, and a signed answer beats any other.
//  4. No verifier for the algorithm: attested, with NoteSigUnchecked.
//
// A signature is checked over the payload text as it was received. Nothing is
// re-encoded.
//
// Classify is ClassifyContext under a background context.
func Classify(msg wire.Message, self string, verifiers ...Verifier) Result {
	return ClassifyContext(context.Background(), msg, self, verifiers...)
}

// ClassifyContext is Classify with a context that bounds the key lookups a
// verifier may make.
func ClassifyContext(ctx context.Context, msg wire.Message, self string, verifiers ...Verifier) Result {
	var res Result
	if msg.Sig != nil {
		res.SigAlg = msg.Sig.Alg
	}
	invalid := func(format string, args ...any) Result {
		res.Tier = TierInvalid
		res.Note = fmt.Sprintf(format, args...)
		return res
	}

	raw := []byte(msg.Payload)
	p, err := wire.ParsePayload(raw)
	if err != nil {
		return invalid("payload does not parse: %v", err)
	}
	res.Payload = p
	if p.ID != msg.ID {
		return invalid("payload id %q is not the record id %s", p.ID, wire.Echo(msg.ID))
	}
	if p.From != msg.Attestation.From {
		return invalid("payload sender %q is not the attested sender %s", p.From, wire.Echo(msg.Attestation.From))
	}
	if want := wire.LogRefFor(p); want != msg.Log {
		return invalid("payload belongs to log %s %q, the record is in log %s %s",
			want.Kind, want.Name, wire.Echo(string(msg.Log.Kind)), wire.Echo(msg.Log.Name))
	}
	if self != "" && p.Kind == wire.KindDirect && p.To != self {
		return invalid("direct message addressed to %q, received as %s", p.To, wire.Echo(self))
	}

	if msg.Sig == nil {
		res.Tier = TierAttested
		return res
	}

	var (
		failure error
		// held is the best answer that is not signed: an unchecked one
		// outranks an unbound one, since a later look may still bind it.
		held   Binding
		hasOne bool
	)
	for _, v := range verifiers {
		if v == nil || v.Alg() != msg.Sig.Alg {
			continue
		}
		b, err := v.Verify(ctx, raw, *msg.Sig, p.From)
		if err != nil {
			if failure == nil {
				failure = err
			}
			continue
		}
		if !b.Unbound && !b.Unchecked {
			res.Tier = TierSigned
			res.KeyFP, res.KeySource, res.Note = b.KeyFP, b.KeySource, b.Note
			return res
		}
		if !hasOne || (b.Unchecked && !held.Unchecked) {
			held, hasOne = b, true
		}
	}
	if hasOne {
		res.Tier = TierAttested
		res.KeyFP, res.Note, res.Unchecked = held.KeyFP, held.Note, held.Unchecked
		return res
	}
	if failure != nil {
		return invalid("signature check failed: %v", failure)
	}

	res.Tier = TierAttested
	res.Note = NoteSigUnchecked
	return res
}
