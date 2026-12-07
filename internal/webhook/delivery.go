package webhook

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/trust"
)

// The signature formats of a webhook.
const (
	// FormatGitHub signs the body with HMAC-SHA256 into one configurable
	// header.
	FormatGitHub = "github"
	// FormatStandard follows the Standard Webhooks specification.
	FormatStandard = "standard"
)

// The encodings of a github-format signature.
const (
	EncodingHex    = "hex"
	EncodingBase64 = "base64"
)

// Defaults of the github format.
const (
	DefaultHeader   = "X-Peerbus-Signature"
	DefaultPrefix   = "sha256="
	DefaultEncoding = EncodingHex
)

// The headers of the standard format.
const (
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"
)

// secretPrefix starts a Standard Webhooks secret: the key is the base64 part.
const secretPrefix = "whsec_"

// peerbusHeaderPrefix starts the names the broker reserves for itself.
const peerbusHeaderPrefix = "x-peerbus-"

// headerNamePattern is what a signature header name may look like.
var headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// reservedHeaders are the names a signature header may not take, in lower
// case: the ones the delivery sets itself, the hop-by-hop names (RFC 9110
// section 7.6.1, plus Proxy-Connection) and the ones net/http drops or acts on
// when it writes a request (Trailer, Expect, Content-Encoding), any of which
// would leave the delivery unsigned or change how it is sent.
var reservedHeaders = map[string]bool{
	"content-type":         true,
	"content-length":       true,
	"content-encoding":     true,
	"host":                 true,
	"user-agent":           true,
	"transfer-encoding":    true,
	"connection":           true,
	"keep-alive":           true,
	"proxy-connection":     true,
	"proxy-authenticate":   true,
	"proxy-authorization":  true,
	"te":                   true,
	"trailer":              true,
	"upgrade":              true,
	"expect":               true,
	HeaderWebhookID:        true,
	HeaderWebhookTimestamp: true,
	HeaderWebhookSignature: true,
}

// ValidateHeaderName checks the name of a github-format signature header: 1 to
// 64 letters, digits and hyphens, and none of the names the delivery sets
// itself (compared without case), nor any X-Peerbus-* name other than the
// default. The error states the rule without naming the field, which the
// caller adds, and never repeats the value.
func ValidateHeaderName(name string) error {
	if !headerNamePattern.MatchString(name) {
		return errors.New("must be 1-64 letters, digits or hyphens")
	}
	lower := strings.ToLower(name)
	if reservedHeaders[lower] {
		return errors.New("is a name the delivery sets itself")
	}
	if strings.HasPrefix(lower, peerbusHeaderPrefix) && !strings.EqualFold(name, DefaultHeader) {
		return errors.New("may not start with X-Peerbus-")
	}
	return nil
}

// envelope is the members every delivery body starts with: the type of the
// delivery, its id, when it was sent and the session it is for.
type envelope struct {
	Type       string `json:"type"`
	DeliveryID string `json:"delivery_id"`
	SentAt     string `json:"sent_at"`
	Session    string `json:"session"`
}

// newEnvelope returns the envelope of a delivery of the given type sent at now.
func newEnvelope(kind, deliveryID, session string, now time.Time) envelope {
	return envelope{Type: kind, DeliveryID: deliveryID, SentAt: now.UTC().Format(time.RFC3339), Session: session}
}

// body is the JSON of a message delivery: the envelope, then the members of
// the embedded item (message, broker_check, text).
type body struct {
	envelope
	framing.BrokerItem
}

// Build returns the body of one message delivery to session, encoded with
// framing.JSON. The broker's check comes from the record's attestation.
func Build(record trust.Surfaced, deliveryID, session string, now time.Time) ([]byte, error) {
	return framing.JSON(body{
		envelope:   newEnvelope("message", deliveryID, session, now),
		BrokerItem: framing.BrokerItemOf(record),
	})
}

// BuildTest returns the body of a test delivery and its delivery id, which is
// random and starts with "test_".
func BuildTest(session string, now time.Time) (raw []byte, deliveryID string, err error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, "", fmt.Errorf("webhook: delivery id: %w", err)
	}
	deliveryID = "test_" + hex.EncodeToString(id[:])
	raw, err = framing.JSON(newEnvelope("test", deliveryID, session, now))
	return raw, deliveryID, err
}

// ParseSecret returns the HMAC key of a webhook secret. A github-format secret
// is its own bytes. A standard-format secret is "whsec_" and base64, and the
// key is the base64 part, decoded: the Standard Webhooks specification
// serializes a secret that way and its reference libraries always decode the
// part after an optional "whsec_", so a secret without the prefix, or one
// whose base64 part does not decode, is an error (signing with the raw text
// would fail every check at the receiver). The error never repeats the secret.
func ParseSecret(format string, secret []byte) ([]byte, error) {
	if format != FormatStandard {
		return secret, nil
	}
	rest, ok := strings.CutPrefix(string(secret), secretPrefix)
	if !ok {
		return nil, errors.New("the standard format takes a whsec_<base64> secret")
	}
	key, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return nil, errors.New("the part after whsec_ is not valid base64")
	}
	return key, nil
}

// MaxPrefixLen is the longest prefix of a github-format signature.
const MaxPrefixLen = 32

// Signature is how a webhook signs its deliveries: the format and, for the
// github format, the header, the prefix and the encoding.
type Signature struct {
	Format   string
	Header   string
	Prefix   string
	Encoding string
}

// NewSignature checks the signature settings of a webhook against "Defaults
// and limits" and fills in the defaults: format github, and for it the header
// X-Peerbus-Signature, the prefix "sha256=" (an empty prefix is the default)
// and the encoding hex. The prefix is printable ASCII with no leading or
// trailing space, so the receiver gets it byte for byte. The standard format
// takes none of the three. An error names the field and the rule and never
// repeats the value.
func NewSignature(format, header, prefix, encoding string) (Signature, error) {
	sig := Signature{Format: format, Header: header, Prefix: prefix, Encoding: encoding}
	switch sig.Format {
	case "":
		sig.Format = FormatGitHub
	case FormatGitHub, FormatStandard:
	default:
		return sig, errors.New("format: must be github or standard")
	}
	if sig.Format == FormatStandard {
		if header != "" || prefix != "" || encoding != "" {
			return sig, errors.New("header, prefix and encoding apply to the github format only")
		}
		return sig, nil
	}
	if sig.Header == "" {
		sig.Header = DefaultHeader
	} else if err := ValidateHeaderName(sig.Header); err != nil {
		return sig, errors.New("header: " + err.Error())
	}
	if sig.Prefix == "" {
		sig.Prefix = DefaultPrefix
	}
	if len(sig.Prefix) > MaxPrefixLen {
		return sig, fmt.Errorf("prefix: at most %d characters", MaxPrefixLen)
	}
	for i := 0; i < len(sig.Prefix); i++ {
		if c := sig.Prefix[i]; c < 0x20 || c > 0x7e {
			return sig, errors.New("prefix: printable ASCII only")
		}
	}
	// The prefix is sent as it is set and shown as it is set, so it holds no
	// byte that HTTP would change on the way: a leading space is trimmed from
	// a header value, and a trailing one is a mistake no receiver expects.
	if strings.TrimSpace(sig.Prefix) != sig.Prefix {
		return sig, errors.New("prefix: no leading or trailing space")
	}
	switch sig.Encoding {
	case "":
		sig.Encoding = DefaultEncoding
	case EncodingHex, EncodingBase64:
	default:
		return sig, errors.New("encoding: must be hex or base64")
	}
	return sig, nil
}

// Signer signs the deliveries of one webhook: its Signature and the HMAC key
// of its secret. Signature.Signer is the only way to make one, so a delivery
// is never signed with a secret that was not parsed.
type Signer struct {
	sig Signature
	key []byte
}

// Signer returns the signer of a webhook with this secret, keyed with what
// ParseSecret makes of it. Its error is the one of ParseSecret, which never
// repeats the secret.
func (sig Signature) Signer(secret []byte) (Signer, error) {
	key, err := ParseSecret(sig.Format, secret)
	if err != nil {
		return Signer{}, err
	}
	return Signer{sig: sig, key: key}, nil
}

// Sign returns the signature headers of a delivery body. For FormatStandard
// they are webhook-id (id), webhook-timestamp (ts, unix seconds) and
// webhook-signature "v1,<base64 HMAC-SHA256(key, id.ts.body)>"; header, prefix
// and encoding are ignored. For any other format it is the one header, named
// Header, holding Prefix and the HMAC-SHA256 of the body in the given
// encoding (base64 or, by default, hex).
func (s Signer) Sign(body []byte, id string, ts int64) http.Header {
	sig := s.sig
	h := http.Header{}
	mac := hmac.New(sha256.New, s.key)
	if sig.Format == FormatStandard {
		stamp := strconv.FormatInt(ts, 10)
		mac.Write([]byte(id + "." + stamp + "."))
		mac.Write(body)
		h.Set(HeaderWebhookID, id)
		h.Set(HeaderWebhookTimestamp, stamp)
		h.Set(HeaderWebhookSignature, "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		return h
	}
	mac.Write(body)
	sum := mac.Sum(nil)
	var enc string
	if sig.Encoding == EncodingBase64 {
		enc = base64.StdEncoding.EncodeToString(sum)
	} else {
		enc = hex.EncodeToString(sum)
	}
	h.Set(sig.Header, sig.Prefix+enc)
	return h
}
