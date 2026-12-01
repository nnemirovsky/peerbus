package wire

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// AlgHMAC is the signature algorithm of a shared-secret signature: the
// lowercase hex of HMAC-SHA256(secret, payload bytes).
const AlgHMAC = "hmac-sha256"

// AlgSSHSig is the signature algorithm of an SSH key signature: the standard
// padded base64 of the binary OpenSSH SSHSIG blob (namespace "peerbus") over
// the payload bytes.
const AlgSSHSig = "sshsig"

// MaxSigValueLen is the longest sig.value, in bytes of the encoded text, a
// broker accepts.
const MaxSigValueLen = 8192

// ValidSigValue checks the encoding of a signature value for its algorithm:
// non-empty hex for AlgHMAC, canonical standard padded base64 for AlgSSHSig,
// at most MaxSigValueLen bytes either way. Canonical means that decoding and
// encoding again gives the same text, so one signature has one spelling (Go's
// decoder skips line breaks, which would give a blob many).
func ValidSigValue(alg, value string) error {
	if value == "" {
		return errors.New("the value is empty")
	}
	if len(value) > MaxSigValueLen {
		return fmt.Errorf("the value is longer than %d bytes", MaxSigValueLen)
	}
	switch alg {
	case AlgHMAC:
		if _, err := hex.DecodeString(value); err != nil {
			return errors.New("the value is not hex")
		}
	case AlgSSHSig:
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil || base64.StdEncoding.EncodeToString(raw) != value {
			return errors.New("the value is not canonical standard base64")
		}
	default:
		return fmt.Errorf("unknown signature algorithm %q", alg)
	}
	return nil
}

// The values of Attestation.SigCheck: what the broker did with a signature.
const (
	// SigCheckNone: the message carries no signature.
	SigCheckNone = "none"
	// SigCheckUnverified: a signature is present and the broker did not
	// check it. It cannot check an HMAC, because it never holds the secret.
	SigCheckUnverified = "unverified"
	// SigCheckVerified: the broker checked the signature and it holds.
	SigCheckVerified = "verified"
	// SigCheckUnknownKey: the signature holds, but the key is not one of the
	// sender's keys.
	SigCheckUnknownKey = "unknown_key"
)

// LogRef names one log. Every message is appended to exactly one: a topic
// log, a session's inbox (kind direct, named after the recipient peer) or the
// built-in broadcast log (named BroadcastTo).
type LogRef struct {
	Kind Kind   `json:"kind"`
	Name string `json:"name"`
}

// LogRefFor returns the log a payload belongs to.
func LogRefFor(p Payload) LogRef {
	if p.Kind == KindBroadcast {
		return LogRef{Kind: KindBroadcast, Name: BroadcastTo}
	}
	return LogRef{Kind: p.Kind, Name: p.To}
}

// Sig is a signature over the payload bytes.
type Sig struct {
	Alg   string `json:"alg"`
	Value string `json:"value"`
}

// Attestation is what the broker records next to a message. No signature
// covers it. From is the authenticated sender, SigCheck is one of the
// SigCheck* values and KeyFP is the fingerprint of the key a verified
// signature was made with (empty otherwise).
type Attestation struct {
	From       string    `json:"from"`
	SigCheck   string    `json:"sig_check"`
	KeyFP      string    `json:"key_fp"`
	ReceivedAt time.Time `json:"received_at"`
}

// Message is the record that pull, the event stream and message/get return.
//
// Payload is the sender's payload text, carried as a JSON string so that it
// arrives byte for byte: a signature is checked against []byte(Payload).
// Seq starts at 1 and grows by 1 per log. Sig is nil (JSON null) for an
// unsigned message.
type Message struct {
	ID          string      `json:"id"`
	Log         LogRef      `json:"log"`
	Seq         int64       `json:"seq"`
	Payload     string      `json:"payload"`
	Sig         *Sig        `json:"sig"`
	Attestation Attestation `json:"attestation"`
}
