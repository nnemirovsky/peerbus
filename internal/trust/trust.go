// Package trust decides how far a received message can be trusted.
//
// The receiver computes the tier itself, from the message record and the
// verifiers it has configured: nothing the broker says is taken as proof of a
// signature. An invalid message is never surfaced to an agent.
package trust

import (
	"bytes"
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

// Verifier checks signatures of one algorithm. from is the payload's sender
// (a peer name): a verifier that holds a key per sender uses it to pick the
// key, a shared-secret verifier ignores it.
type Verifier interface {
	Alg() string
	Verify(payload []byte, sig wire.Sig, from string) error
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
	if len(secret) < hmac.MinSecretLen {
		return HMACSigner{}, hmac.ErrShortSecret
	}
	return HMACSigner{secret: bytes.Clone(secret)}, nil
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
	if len(secret) < hmac.MinSecretLen {
		return HMACVerifier{}, hmac.ErrShortSecret
	}
	return HMACVerifier{secret: bytes.Clone(secret)}, nil
}

// Alg returns wire.AlgHMAC.
func (HMACVerifier) Alg() string { return wire.AlgHMAC }

// Verify checks sig over payload. The secret is shared by every peer, so the
// sender's name plays no part.
func (v HMACVerifier) Verify(payload []byte, sig wire.Sig, _ string) error {
	if sig.Alg != wire.AlgHMAC {
		return fmt.Errorf("%w: %s", ErrWrongAlg, echo(sig.Alg))
	}
	return hmac.Verify(v.secret, payload, sig.Value)
}

// Result is what Classify found out about a message.
//
// SigAlg is the algorithm of the signature the message carries, empty for an
// unsigned one, whether or not the signature was checked. Note explains the
// tier where it needs explaining: why a message is invalid, or
// NoteSigUnchecked. Payload is the parsed payload; it is the zero value when
// the payload text does not parse.
type Result struct {
	Tier
	SigAlg  string
	Note    string
	Payload wire.Payload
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
//     accepts the signature, invalid when it does not. With several verifiers
//     for one algorithm (two secrets during a rotation) one acceptance is
//     enough.
//  4. No verifier for the algorithm: attested, with NoteSigUnchecked.
//
// A signature is checked over the payload text as it was received. Nothing is
// re-encoded.
func Classify(msg wire.Message, self string, verifiers ...Verifier) Result {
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
		return invalid("payload id %q is not the record id %s", p.ID, echo(msg.ID))
	}
	if p.From != msg.Attestation.From {
		return invalid("payload sender %q is not the attested sender %s", p.From, echo(msg.Attestation.From))
	}
	if want := wire.LogRefFor(p); want != msg.Log {
		return invalid("payload belongs to log %s %q, the record is in log %s %s",
			want.Kind, want.Name, echo(string(msg.Log.Kind)), echo(msg.Log.Name))
	}
	if self != "" && p.Kind == wire.KindDirect && p.To != self {
		return invalid("direct message addressed to %q, received as %s", p.To, echo(self))
	}

	if msg.Sig == nil {
		res.Tier = TierAttested
		return res
	}

	var failure error
	for _, v := range verifiers {
		if v == nil || v.Alg() != msg.Sig.Alg {
			continue
		}
		err := v.Verify(raw, *msg.Sig, p.From)
		if err == nil {
			res.Tier = TierSigned
			return res
		}
		if failure == nil {
			failure = err
		}
	}
	if failure != nil {
		return invalid("signature check failed: %v", failure)
	}

	res.Tier = TierAttested
	res.Note = NoteSigUnchecked
	return res
}

// maxEchoLen bounds how much of a value from the record a note repeats. The
// record comes from the broker and only the parsed payload has been
// validated, so the rest may be of any length.
const maxEchoLen = 80

// echo quotes a value for a note, cut to maxEchoLen bytes.
func echo(s string) string {
	if len(s) > maxEchoLen {
		return fmt.Sprintf("%q…", s[:maxEchoLen])
	}
	return fmt.Sprintf("%q", s)
}
