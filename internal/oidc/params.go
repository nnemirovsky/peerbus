package oidc

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// The bounds of the operator's parameters.
const (
	// MaxAuthParamsBytes is the longest extra authorization parameter string.
	MaxAuthParamsBytes = 2048
	// MaxScopeLen is the longest scope token.
	MaxScopeLen = 128
)

// reservedParams are the parameters of an authorization request that the
// broker sets itself: the operator's extra parameters may not name one.
var reservedParams = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "response_mode", "request", "request_uri",
}

// ParseAuthParams reads the extra parameters of the authorization request, in
// query form (a=b&c=d). An empty string is no parameters. A string that does
// not parse, a name that is empty or holds a control byte, and a name the
// broker sets itself (any case) is an error. No error quotes the input, and
// none wraps the error of the URL parser, which does.
func ParseAuthParams(s string) (url.Values, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > MaxAuthParamsBytes || !utf8.ValidString(s) || strings.Contains(s, ";") {
		return nil, errors.New("oidc: the extra authorization parameters are not a query string of name=value pairs")
	}
	values, err := url.ParseQuery(s)
	if err != nil || len(values) == 0 {
		return nil, errors.New("oidc: the extra authorization parameters are not a query string of name=value pairs")
	}
	for name := range values {
		if name == "" || hasControl(name) {
			return nil, errors.New("oidc: an extra authorization parameter has no usable name")
		}
		if i := slices.Index(reservedParams, strings.ToLower(name)); i >= 0 {
			return nil, fmt.Errorf("oidc: the extra authorization parameters name %s, which the broker sets", reservedParams[i])
		}
	}
	return values, nil
}

// ValidScopeToken reports whether s is one scope token (RFC 6749 section
// 3.3): 1 to 128 printable ASCII bytes with no space, quote or backslash.
func ValidScopeToken(s string) bool {
	if s == "" || len(s) > MaxScopeLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != 0x21 && (c < 0x23 || c > 0x5b) && (c < 0x5d || c > 0x7e) {
			return false
		}
	}
	return true
}

// ParseScopes reads the operator's comma-separated scopes, without spaces
// around them being significant. Each must be a scope token. An empty string
// is none.
func ParseScopes(list string) ([]string, error) {
	var scopes []string
	for _, part := range strings.Split(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !ValidScopeToken(part) {
			return nil, errors.New("oidc: a scope is no scope token")
		}
		scopes = append(scopes, part)
	}
	return scopes, nil
}

// Scopes returns the scope list of a request: openid first, the extra scopes
// in order without repeats, and offline_access last when offline is asked and
// not already there. The caller sets offline from the re-check being on and
// the document allowing it (Discovery.OfflineAccess).
func Scopes(extra []string, offline bool) []string {
	out := []string{"openid"}
	for _, s := range extra {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if offline && !slices.Contains(out, "offline_access") {
		out = append(out, "offline_access")
	}
	return out
}

// ConsentPrompt reports whether the code flow adds prompt=consent: offline
// access is requested and the operator's parameters do not set prompt
// themselves (OpenID Connect Core section 11: without it an issuer may ignore
// offline_access).
func ConsentPrompt(offline bool, params url.Values) bool {
	if !offline {
		return false
	}
	for name := range params {
		if strings.EqualFold(name, "prompt") {
			return false
		}
	}
	return true
}
