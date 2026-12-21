package oauth

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// The error codes of the facade: RFC 6749 section 4.1.2.1 and 5.2, RFC 7591
// section 3.2.2, RFC 8707 section 2 and RFC 6750 section 3.1.
const (
	CodeInvalidRequest          = "invalid_request"
	CodeInvalidClient           = "invalid_client"
	CodeInvalidGrant            = "invalid_grant"
	CodeUnsupportedGrantType    = "unsupported_grant_type"
	CodeUnsupportedResponseType = "unsupported_response_type"
	CodeInvalidScope            = "invalid_scope"
	CodeInvalidTarget           = "invalid_target"
	CodeAccessDenied            = "access_denied"
	CodeServerError             = "server_error"
	CodeTemporarilyUnavailable  = "temporarily_unavailable"
	CodeInvalidRedirectURI      = "invalid_redirect_uri"
	CodeInvalidClientMetadata   = "invalid_client_metadata"
	CodeInvalidToken            = "invalid_token"
)

// Error is an OAuth error: the code, a fixed description and the HTTP status
// the endpoint that returns it answers with. A description is a fixed text
// and never repeats an input.
type Error struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`
}

// NewError returns the error with that code and description. The status is
// the usual one of the code: 401 for invalid_client, 429 for
// temporarily_unavailable, 500 for server_error, 403 for access_denied and
// 400 for every other code; an endpoint that answers otherwise (a 503) sets
// Status itself.
func NewError(code, description string) *Error {
	status := http.StatusBadRequest
	switch code {
	case CodeInvalidClient:
		status = http.StatusUnauthorized
	case CodeTemporarilyUnavailable:
		status = http.StatusTooManyRequests
	case CodeServerError:
		status = http.StatusInternalServerError
	case CodeAccessDenied:
		status = http.StatusForbidden
	}
	return &Error{Code: code, Description: description, Status: status}
}

// Error returns the code and the description.
func (e *Error) Error() string {
	if e.Description == "" {
		return "oauth: " + e.Code
	}
	return "oauth: " + e.Code + ": " + e.Description
}

// Values returns the parameters of an authorization error response (RFC 6749
// section 4.1.2.1 and RFC 9207): error, error_description, state when it is
// not empty, and iss when the issuer is not empty.
func (e *Error) Values(state, issuer string) url.Values {
	v := url.Values{ParamError: {e.Code}}
	if e.Description != "" {
		v.Set(ParamErrorDescription, e.Description)
	}
	if state != "" {
		v.Set(ParamState, state)
	}
	if issuer != "" {
		v.Set(ParamIssuer, issuer)
	}
	return v
}

// ValidDescription reports whether s is a valid error_description: printable
// ASCII without the double quote and the backslash (RFC 6749 section 5.2).
func ValidDescription(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// errBadURI is what AppendQuery returns for a URI it cannot take: a fixed
// text, because a parse error would quote the URI.
var errBadURI = errors.New("oauth: not an absolute URI without a fragment")

// AppendQuery returns the URI with the parameters added to its own query
// (RFC 6749 section 3.1.2): the registered query stays as it is, byte for
// byte, and the parameters follow it, encoded with url.Values. It never
// concatenates a raw value. A URI with a fragment, or that is not absolute,
// is an error.
func AppendQuery(uri string, params url.Values) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(uri, "#") {
		return "", errBadURI
	}
	add := params.Encode()
	switch {
	case add == "":
		return uri, nil
	case u.RawQuery == "" && !u.ForceQuery:
		return uri + "?" + add, nil
	case u.RawQuery == "":
		return uri + add, nil
	default:
		return uri + "&" + add, nil
	}
}
