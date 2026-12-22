package wire

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidName is wrapped by every validator in this file. The broker maps
// it to the invalid_name error code.
var ErrInvalidName = errors.New("wire: invalid name")

// BroadcastTo is the `to` of a broadcast payload and the name of the built-in
// broadcast log.
const BroadcastTo = "*"

// Length limits of the names below.
const (
	MaxLoginLen     = 39
	MaxSessionLen   = 63
	MaxTopicLen     = 200
	MinMessageIDLen = 8
	MaxMessageIDLen = 64
	MaxSourceLen    = 64
)

// LoginRule is the rule of a login, for messages that must not repeat the
// value they refuse.
const LoginRule = "[A-Za-z0-9-][A-Za-z0-9._-]{0,38}"

// The character sets hold no whitespace, quotes or angle brackets, so a valid
// name is safe as a channel meta attribute without escaping.

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isLower(c) || isUpper(c) || isDigit(c) }

func isLoginChar(c byte) bool   { return isIDChar(c) }
func isSessionChar(c byte) bool { return isLower(c) || isDigit(c) || c == '.' || c == '_' || c == '-' }
func isTopicChar(c byte) bool   { return isIDChar(c) || c == '+' || c == '/' }
func isIDChar(c byte) bool      { return isAlnum(c) || c == '.' || c == '_' || c == '-' }

// all reports whether every byte of s satisfies ok. A multi-byte UTF-8
// sequence never does, so the names are ASCII only.
func all(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}

// maxEchoLen bounds how much of a value an error message repeats.
const maxEchoLen = 80

// peerSeparator stands between the login and the session of a peer name.
const peerSeparator = "/"

func invalid(what, s, rule string) error {
	return fmt.Errorf("%w: %s %s must match %s", ErrInvalidName, what, Echo(s), rule)
}

// Echo quotes a value that came from outside for an error message or a note,
// cut to 80 bytes so an oversized input cannot produce an oversized message.
func Echo(s string) string {
	if len(s) > maxEchoLen {
		return fmt.Sprintf("%q…", s[:maxEchoLen])
	}
	return fmt.Sprintf("%q", s)
}

// NormalizeLogin lowercases a login that arrives from outside (an identity
// provider, the static-token configuration, an allow or deny list). Logins
// are compared and stored lowercase.
func NormalizeLogin(login string) string { return strings.ToLower(login) }

// ValidateLogin checks a login against LoginRule. The first character is no dot
// or underscore, so no login is "." or "..". Uppercase is accepted here because a login is normalised with NormalizeLogin before it is stored;
// the login part of a peer name must already be lowercase (see SplitPeer).
func ValidateLogin(login string) error {
	if len(login) < 1 || len(login) > MaxLoginLen || !all(login, isLoginChar) ||
		login[0] == '.' || login[0] == '_' {
		return invalid("login", login, LoginRule)
	}
	return nil
}

// ValidateSessionName checks a session name: [a-z0-9][a-z0-9._-]{0,62}.
func ValidateSessionName(name string) error {
	if len(name) < 1 || len(name) > MaxSessionLen || !all(name, isSessionChar) ||
		!isLower(name[0]) && !isDigit(name[0]) {
		return invalid("session name", name, "[a-z0-9][a-z0-9._-]{0,62}")
	}
	return nil
}

// PeerName joins a login and a session name into a peer name. The login is
// lowercased, so the result is canonical when both parts are valid.
func PeerName(login, session string) string {
	return NormalizeLogin(login) + peerSeparator + session
}

// LoginOf returns the login part of a peer name: what stands before the
// separator. It checks nothing, and a name without a separator is returned
// whole.
func LoginOf(peer string) string {
	login, _, _ := strings.Cut(peer, peerSeparator)
	return login
}

// SplitPeer splits a peer name "<login>/<session>" and validates both parts.
// A peer name on the wire is canonical: an uppercase letter in the login part
// is rejected rather than folded, because the broker never rewrites a name
// inside a signed payload.
func SplitPeer(peer string) (login, session string, err error) {
	login, session, ok := strings.Cut(peer, peerSeparator)
	if !ok {
		return "", "", invalid("peer name", peer, "<login>/<session>")
	}
	if err := ValidateLogin(login); err != nil {
		return "", "", fmt.Errorf("peer name %s: %w", Echo(peer), err)
	}
	if login != NormalizeLogin(login) {
		return "", "", fmt.Errorf("%w: peer name %s: the login part must be lowercase", ErrInvalidName, Echo(peer))
	}
	if err := ValidateSessionName(session); err != nil {
		return "", "", fmt.Errorf("peer name %s: %w", Echo(peer), err)
	}
	return login, session, nil
}

// ValidatePeer checks a peer name with SplitPeer and discards the parts.
func ValidatePeer(peer string) error {
	_, _, err := SplitPeer(peer)
	return err
}

// CanonicalPeer turns what a person or an agent typed as a recipient,
// "<login>/<session>", into the peer name the wire format wants: the login
// part in lower case. Everything else about the name is checked as it is.
func CanonicalPeer(to string) (string, error) {
	login, session, ok := strings.Cut(to, peerSeparator)
	if !ok {
		return "", invalid("peer name", to, "<login>/<session>")
	}
	peer := PeerName(login, session)
	if err := ValidatePeer(peer); err != nil {
		return "", err
	}
	return peer, nil
}

// ValidateTopic checks a topic name: [A-Za-z0-9][A-Za-z0-9._+/-]{0,199},
// case-sensitive.
func ValidateTopic(topic string) error {
	if len(topic) < 1 || len(topic) > MaxTopicLen || !all(topic, isTopicChar) || !isAlnum(topic[0]) {
		return invalid("topic", topic, "[A-Za-z0-9][A-Za-z0-9._+/-]{0,199}")
	}
	return nil
}

// ValidateMessageID checks a message id: [A-Za-z0-9._-]{8,64}.
func ValidateMessageID(id string) error {
	if len(id) < MinMessageIDLen || len(id) > MaxMessageIDLen || !all(id, isIDChar) {
		return invalid("message id", id, "[A-Za-z0-9._-]{8,64}")
	}
	return nil
}

// ValidateSource checks a source tag: [A-Za-z0-9._-]{0,64}. Empty is valid.
func ValidateSource(source string) error {
	if len(source) > MaxSourceLen || !all(source, isIDChar) {
		return invalid("source", source, "[A-Za-z0-9._-]{0,64}")
	}
	return nil
}
