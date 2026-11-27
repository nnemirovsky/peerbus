package wire

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// ProtocolVersion is the only wire protocol version this build speaks. The
// policy is exact match: there is no negotiation.
const ProtocolVersion = "v2"

// ErrInvalidPayload is wrapped by BuildPayload and ParsePayload for every
// rejection that is not a malformed name (those wrap ErrInvalidName). The
// broker maps it to the invalid_payload error code.
var ErrInvalidPayload = errors.New("wire: invalid payload")

// Kind says which log a message goes to.
type Kind string

// The three message kinds. The kind fixes what `to` holds: a topic name, a
// peer name, or BroadcastTo.
const (
	KindTopic     Kind = "topic"
	KindDirect    Kind = "direct"
	KindBroadcast Kind = "broadcast"
)

// Payload is the signed content of a message: a JSON object with exactly
// these eight members, all present. The sender produces it as a JSON text,
// the broker stores and returns that exact text, and a signature covers its
// UTF-8 bytes. Nobody re-encodes a received payload.
//
// The struct carries no JSON tags on purpose: encode it with BuildPayload and
// decode it with ParsePayload. json.Marshal would compact and HTML-escape the
// body, which changes the bytes a signature covers.
type Payload struct {
	ProtocolVersion string
	ID              string
	From            string
	To              string
	Kind            Kind
	TS              string
	Source          string
	// Body is any JSON value, kept as the sender wrote it.
	Body json.RawMessage
}

// payloadHead is the part of a payload before `body`, in the reference member
// order. encoding/json emits struct fields in declaration order.
type payloadHead struct {
	ProtocolVersion string `json:"protocol_version"`
	ID              string `json:"id"`
	From            string `json:"from"`
	To              string `json:"to"`
	Kind            Kind   `json:"kind"`
	TS              string `json:"ts"`
	Source          string `json:"source"`
}

// The member names of a payload.
const (
	memberProtocolVersion = "protocol_version"
	memberID              = "id"
	memberFrom            = "from"
	memberTo              = "to"
	memberKind            = "kind"
	memberTS              = "ts"
	memberSource          = "source"
	memberBody            = "body"
)

// payloadMembers lists every member of a payload, in the reference order.
var payloadMembers = [...]string{
	memberProtocolVersion, memberID, memberFrom, memberTo,
	memberKind, memberTS, memberSource, memberBody,
}

// jsonWhitespace is the whitespace JSON allows around a value.
const jsonWhitespace = " \t\r\n"

// BuildPayload is the reference encoder. It emits the members in the order
// protocol_version, id, from, to, kind, ts, source, body, with the body
// spliced in as it is: the body is never decoded and re-encoded, so its bytes
// (member order, inner whitespace, escapes) survive. Whitespace around the
// body is dropped and an absent body becomes null. An empty ProtocolVersion
// means the current one.
//
// The member order is a convention for readability only. A receiver verifies
// a signature over the payload text it received and never rebuilds it.
//
// BuildPayload rejects what ParsePayload rejects, so a payload it returns is
// accepted by the broker as far as its shape goes.
func BuildPayload(p Payload) ([]byte, error) {
	if p.ProtocolVersion == "" {
		p.ProtocolVersion = ProtocolVersion
	}
	p.Body = bytes.Trim(p.Body, jsonWhitespace)
	if len(p.Body) == 0 {
		p.Body = json.RawMessage("null")
	}
	if !utf8.Valid(p.Body) {
		return nil, fmt.Errorf("%w: body is not valid UTF-8", ErrInvalidPayload)
	}
	if !json.Valid(p.Body) {
		return nil, fmt.Errorf("%w: body is not valid JSON", ErrInvalidPayload)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	head, err := json.Marshal(payloadHead{
		ProtocolVersion: p.ProtocolVersion,
		ID:              p.ID,
		From:            p.From,
		To:              p.To,
		Kind:            p.Kind,
		TS:              p.TS,
		Source:          p.Source,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	out := make([]byte, 0, len(head)+len(`,"body":`)+len(p.Body))
	out = append(out, head[:len(head)-1]...) // without the closing brace
	out = append(out, `,"`+memberBody+`":`...)
	out = append(out, p.Body...)
	out = append(out, '}')
	return out, nil
}

// ParsePayload decodes and validates a payload text. It rejects:
//
//   - bytes that are not valid UTF-8 (carrying them as a JSON string would
//     change them);
//   - anything that is not one JSON object;
//   - a repeated top-level member name (parsers disagree on which copy wins,
//     so a receiver in another language could read a different `from` than
//     the one the broker checked);
//   - unknown and missing members, and a string member that is not a string;
//   - a protocol version other than ProtocolVersion;
//   - a `kind` and `to` that do not fit together;
//   - a malformed or non-canonical name (wrapping ErrInvalidName);
//   - a `ts` that is not RFC 3339.
//
// The returned Body holds the body's bytes exactly as they appear in raw.
func ParsePayload(raw []byte) (Payload, error) {
	if !utf8.Valid(raw) {
		return Payload{}, fmt.Errorf("%w: not valid UTF-8", ErrInvalidPayload)
	}
	if !json.Valid(raw) {
		return Payload{}, fmt.Errorf("%w: not valid JSON", ErrInvalidPayload)
	}
	members, err := topLevelMembers(raw)
	if err != nil {
		return Payload{}, err
	}
	for _, name := range payloadMembers {
		if _, ok := members[name]; !ok {
			return Payload{}, fmt.Errorf("%w: missing member %q", ErrInvalidPayload, name)
		}
	}
	var p Payload
	var kind string
	for _, m := range []struct {
		name string
		dst  *string
	}{
		{memberProtocolVersion, &p.ProtocolVersion},
		{memberID, &p.ID},
		{memberFrom, &p.From},
		{memberTo, &p.To},
		{memberKind, &kind},
		{memberTS, &p.TS},
		{memberSource, &p.Source},
	} {
		v := members[m.name]
		if len(v) == 0 || v[0] != '"' {
			return Payload{}, fmt.Errorf("%w: member %q must be a string", ErrInvalidPayload, m.name)
		}
		if err := json.Unmarshal(v, m.dst); err != nil {
			return Payload{}, fmt.Errorf("%w: member %q: %v", ErrInvalidPayload, m.name, err)
		}
	}
	p.Kind = Kind(kind)
	p.Body = members[memberBody]
	if err := p.validate(); err != nil {
		return Payload{}, err
	}
	return p, nil
}

// topLevelMembers walks the tokens of one JSON object and returns the raw
// bytes of each member value. Walking the tokens, instead of unmarshalling
// into a struct or a map, is what makes a repeated member name visible:
// encoding/json keeps the last copy silently. The decoder unescapes a member
// name before it is compared, so "from" and "fr\u006fm" are the same name.
func topLevelMembers(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("%w: not a JSON object", ErrInvalidPayload)
	}
	members := make(map[string]json.RawMessage, len(payloadMembers))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
		}
		name, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: member name is not a string", ErrInvalidPayload)
		}
		if !isPayloadMember(name) {
			return nil, fmt.Errorf("%w: unknown member %s", ErrInvalidPayload, Echo(name))
		}
		if _, dup := members[name]; dup {
			return nil, fmt.Errorf("%w: repeated member %q", ErrInvalidPayload, name)
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: member %q: %v", ErrInvalidPayload, name, err)
		}
		members[name] = value
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the JSON object", ErrInvalidPayload)
	}
	return members, nil
}

func isPayloadMember(name string) bool {
	for _, m := range payloadMembers {
		if m == name {
			return true
		}
	}
	return false
}

// validate applies the rules a payload must satisfy once its members are
// known. A malformed name wraps ErrInvalidName, everything else wraps
// ErrInvalidPayload.
func (p Payload) validate() error {
	if p.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("%w: protocol_version %s, want %q", ErrInvalidPayload, Echo(p.ProtocolVersion), ProtocolVersion)
	}
	if err := ValidateMessageID(p.ID); err != nil {
		return err
	}
	if err := ValidatePeer(p.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	if err := validateTarget(p.Kind, p.To); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339, p.TS); err != nil {
		return fmt.Errorf("%w: ts %s is not RFC 3339", ErrInvalidPayload, Echo(p.TS))
	}
	return ValidateSource(p.Source)
}

// validateTarget checks that `to` is what `kind` says it is.
func validateTarget(kind Kind, to string) error {
	switch kind {
	case KindBroadcast:
		if to != BroadcastTo {
			return fmt.Errorf("%w: a broadcast must be addressed to %q", ErrInvalidPayload, BroadcastTo)
		}
		return nil
	case KindTopic, KindDirect:
		if to == BroadcastTo {
			return fmt.Errorf("%w: kind %q cannot be addressed to %q", ErrInvalidPayload, kind, BroadcastTo)
		}
		if kind == KindTopic {
			return ValidateTopic(to)
		}
		if err := ValidatePeer(to); err != nil {
			return fmt.Errorf("to: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown kind %s", ErrInvalidPayload, Echo(string(kind)))
	}
}

// NewMessageID returns a fresh message id: 128 random bits as 32 lowercase
// hex characters.
func NewMessageID() string {
	var b [16]byte
	// crypto/rand.Read never returns an error: it aborts the program when the
	// system has no entropy source.
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
