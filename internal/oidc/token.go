package oidc

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// The bounds of a token endpoint answer.
const (
	// MaxTokenAnswerBytes is the largest token or userinfo answer.
	MaxTokenAnswerBytes = 64 << 10
	// MaxRefreshTokenBytes is the longest refresh token the broker keeps; a
	// longer one refuses the answer.
	MaxRefreshTokenBytes = 8 << 10
)

// The error codes of a token endpoint the broker acts on (RFC 6749 section
// 5.2, RFC 8628 section 3.5).
const (
	CodeAuthorizationPending = "authorization_pending"
	CodeSlowDown             = "slow_down"
	CodeExpiredToken         = "expired_token"
	CodeAccessDenied         = "access_denied"
	CodeInvalidGrant         = "invalid_grant"
	CodeInvalidClient        = "invalid_client"
)

// ErrTokenAnswer is a token endpoint answer that is neither a grant nor a
// protocol error: a status the specification does not give, a body that is
// no JSON object, a grant without an access token or of another type, an
// oversized token.
var ErrTokenAnswer = errors.New("oidc: unusable answer of the token endpoint")

// TokenAnswer is a granted answer of a token endpoint (RFC 6749 section 5.1,
// OpenID Connect Core section 3.1.3.3). Every token in it is a secret: it
// prints as a fixed word in every formatting path.
type TokenAnswer struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
	// ExpiresIn is the lifetime of the access token in seconds (0 when absent).
	ExpiresIn int64
	// Scope is the granted scope, "" when the answer has none.
	Scope string
}

// Format implements fmt.Formatter: an answer never prints its members.
func (TokenAnswer) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "oidc.TokenAnswer{redacted}")
}

// TokenError is a refusal of a token endpoint: a 4xx answer with a JSON body
// whose error member is read. Code is the OAuth error code, or "" when the
// member is missing or does not look like a code (it comes from a reply that
// can hold anything, so it is not repeated). Status is the HTTP status.
type TokenError struct {
	Code   string
	Status int
}

// Error implements error. The text holds a recognised code and the status.
func (e *TokenError) Error() string {
	code := e.Code
	if code == "" {
		code = "an unrecognised error"
	}
	return fmt.Sprintf("oidc: the token endpoint refused the request (%d): %s", e.Status, code)
}

// ErrorCode returns the OAuth error code of a *TokenError in err's chain, and
// "" for any other error.
func ErrorCode(err error) string {
	var te *TokenError
	if errors.As(err, &te) {
		return te.Code
	}
	return ""
}

// SafeCode returns an OAuth error code when s looks like one (at most 64
// bytes of a-z, 0-9 and underscore) and "" otherwise.
func SafeCode(s string) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return ""
		}
	}
	return s
}

// ParseTokenAnswer reads the answer of a token endpoint. A 200 is a grant: a
// JSON object with a non-empty access_token and a token_type of Bearer (any
// case); id_token, refresh_token (at most 8 KiB), expires_in and scope are read
// when present. A 400 or 401 (any 4xx) with a JSON object body is a
// *TokenError carrying the code of its error member. Anything else is
// ErrTokenAnswer. Nothing of the body is repeated in an error.
func ParseTokenAnswer(status int, body []byte) (*TokenAnswer, error) {
	if len(body) > MaxTokenAnswerBytes {
		return nil, ErrTokenAnswer
	}
	obj, err := parseObject(body)
	if err != nil {
		return nil, ErrTokenAnswer
	}
	switch {
	case status == 200:
	case status >= 400 && status < 500:
		code, _, _ := obj.str("error")
		return nil, &TokenError{Code: SafeCode(code), Status: status}
	default:
		return nil, ErrTokenAnswer
	}
	var a TokenAnswer
	for _, m := range []struct {
		name     string
		dst      *string
		required bool
	}{
		{"access_token", &a.AccessToken, true},
		{"id_token", &a.IDToken, false},
		{"refresh_token", &a.RefreshToken, false},
		{"scope", &a.Scope, false},
	} {
		v, present, ok := obj.str(m.name)
		if !ok || m.required && (!present || v == "") {
			return nil, ErrTokenAnswer
		}
		*m.dst = v
	}
	if typ, present, ok := obj.str("token_type"); !present || !ok || !strings.EqualFold(typ, "Bearer") {
		return nil, ErrTokenAnswer
	}
	if len(a.IDToken) > MaxIDTokenBytes || len(a.RefreshToken) > MaxRefreshTokenBytes {
		return nil, ErrTokenAnswer
	}
	if exp, present, ok := obj.number("expires_in"); !ok {
		return nil, ErrTokenAnswer
	} else if present {
		a.ExpiresIn = exp.Unix()
	}
	return &a, nil
}

// RotatedRefreshToken returns the refresh_token member of a 200 answer of a
// token endpoint whatever else the answer holds, so that a grant
// ParseTokenAnswer refuses still gives up the token the issuer may have
// rotated to: the one presented is then already spent. answered is set when
// the answer is a 200 whose body is a JSON object of at most
// MaxTokenAnswerBytes, the issuer's own answer to the token presented. token
// is "" when answered is not set, or the member is absent, empty, not a
// string or over MaxRefreshTokenBytes.
func RotatedRefreshToken(status int, body []byte) (token string, answered bool) {
	if status != 200 || len(body) > MaxTokenAnswerBytes {
		return "", false
	}
	obj, err := parseObject(body)
	if err != nil {
		return "", false
	}
	token, _, ok := obj.str("refresh_token")
	if !ok || len(token) > MaxRefreshTokenBytes {
		return "", true
	}
	return token, true
}
