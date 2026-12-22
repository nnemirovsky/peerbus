package oauth

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The bounds of the requests and of the values in them.
const (
	// ScopeBus is the one scope of the facade: everything the remote MCP offers.
	ScopeBus = "bus"
	// MaxScopeBytes is the longest scope parameter.
	MaxScopeBytes = 1024
	// MaxStateBytes is the longest state parameter.
	MaxStateBytes = 1024
	// MaxClientNameChars is the longest client name, in characters.
	MaxClientNameChars = 100
	// MaxRegistrationBytes is the largest body of a registration request.
	MaxRegistrationBytes = 16 << 10
)

// The grant types, the response type and mode and the client authentication
// method of the facade.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	ResponseTypeCode       = "code"
	ResponseModeQuery      = "query"
	// AuthMethodNone is the token_endpoint_auth_method of a public client,
	// the only kind the facade has.
	AuthMethodNone = "none"
)

// The error descriptions of a registration that name a bound, built from the
// bound.
var (
	descRedirectURIs = "redirect_uris must hold 1 to " + strconv.Itoa(MaxRedirectURIs) +
		" https or loopback http URIs of at most " + strconv.Itoa(MaxRedirectURIBytes) + " bytes"
	descClientName = "client_name must be 1 to " + strconv.Itoa(MaxClientNameChars) +
		" characters with no control or format character"
)

// ValidScope reports whether s is RFC 6749 scope syntax (section 3.3): scope
// tokens of %x21 / %x23-5B / %x5D-7E separated by single spaces, at most 1 KiB.
// The empty string is not a scope, and the parsers read an empty parameter as
// an absent one.
func ValidScope(s string) bool {
	if s == "" || len(s) > MaxScopeBytes {
		return false
	}
	prevSpace := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ':
			if prevSpace {
				return false
			}
			prevSpace = true
		case c == 0x21 || c >= 0x23 && c <= 0x5b || c >= 0x5d && c <= 0x7e:
			prevSpace = false
		default:
			return false
		}
	}
	return !prevSpace
}

// ValidClientName reports whether name may be shown as the name of a client:
// valid UTF-8 of 1 to 100 characters that is not only spaces, with no
// character of the categories Cc and Cf (controls and format characters:
// every line break but U+2028 and U+2029, the bidirectional controls U+200E,
// U+200F, U+202A to U+202E and U+2066 to U+2069, U+061C, the zero-width
// characters and the byte order mark), none of the categories Zl and Zp
// (U+2028 and U+2029, the line and the paragraph separator) and no U+FFFD,
// which a JSON decoder writes in place of what it could not read (an invalid
// byte, a lone surrogate escape): a name is refused, never shown rewritten.
func ValidClientName(name string) bool {
	if !utf8.ValidString(name) || strings.ContainsRune(name, utf8.RuneError) {
		return false
	}
	n := utf8.RuneCountInString(name)
	if n < 1 || n > MaxClientNameChars || strings.TrimSpace(name) == "" {
		return false
	}
	for _, r := range name {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// Registration is a parsed client registration request (RFC 7591).
type Registration struct {
	RedirectURIs []string
	// ClientName is empty when the request names none.
	ClientName string
	// ApplicationType is "native", "web" or "" when the request names none.
	ApplicationType string
}

// stringList reads a JSON array of strings. ok is false for anything else.
func stringList(raw json.RawMessage) ([]string, bool) {
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil || list == nil {
		return nil, false
	}
	return list, true
}

// ParseRegistration parses the body of a registration request. Only the
// members redirect_uris, client_name, grant_types, response_types,
// application_type and scope are read; token_endpoint_auth_method and every
// other member are ignored, so nothing the client chose beyond those is kept.
func ParseRegistration(body []byte) (Registration, *Error) {
	var reg Registration
	if len(body) > MaxRegistrationBytes {
		return reg, NewError(CodeInvalidClientMetadata, "the registration request is too large")
	}
	// encoding/json replaces invalid UTF-8 instead of refusing it, so the
	// bytes are checked first: nothing of the request is taken rewritten.
	var members map[string]json.RawMessage
	if !utf8.Valid(body) || json.Unmarshal(body, &members) != nil || members == nil {
		return reg, NewError(CodeInvalidClientMetadata, "the registration request is not a JSON object in UTF-8")
	}
	present := func(name string) (json.RawMessage, bool) {
		raw, ok := members[name]
		return raw, ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
	}
	raw, ok := present("redirect_uris")
	if !ok {
		return reg, NewError(CodeInvalidRedirectURI, "redirect_uris is required")
	}
	uris, ok := stringList(raw)
	if !ok || ValidateRedirectURIs(uris) != nil {
		return reg, NewError(CodeInvalidRedirectURI, descRedirectURIs)
	}
	reg.RedirectURIs = uris
	if raw, ok := present("client_name"); ok {
		var name string
		if err := json.Unmarshal(raw, &name); err != nil || !ValidClientName(name) {
			return reg, NewError(CodeInvalidClientMetadata, descClientName)
		}
		reg.ClientName = name
	}
	// grant_types is checked and not kept: every client gets both.
	if raw, ok := present("grant_types"); ok {
		list, ok := stringList(raw)
		if !ok || len(list) == 0 {
			return reg, NewError(CodeInvalidClientMetadata, "grant_types must be a list of authorization_code and refresh_token")
		}
		for _, g := range list {
			if g != GrantAuthorizationCode && g != GrantRefreshToken {
				return reg, NewError(CodeInvalidClientMetadata, "grant_types must be a list of authorization_code and refresh_token")
			}
		}
	}
	if raw, ok := present("response_types"); ok {
		list, ok := stringList(raw)
		if !ok || len(list) == 0 {
			return reg, NewError(CodeInvalidClientMetadata, "response_types must be a list of code")
		}
		for _, r := range list {
			if r != ResponseTypeCode {
				return reg, NewError(CodeInvalidClientMetadata, "response_types must be a list of code")
			}
		}
	}
	if raw, ok := present("application_type"); ok {
		var t string
		if err := json.Unmarshal(raw, &t); err != nil || (t != "native" && t != "web") {
			return reg, NewError(CodeInvalidClientMetadata, "application_type must be native or web")
		}
		reg.ApplicationType = t
	}
	if raw, ok := present("scope"); ok {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || (s != "" && !ValidScope(s)) {
			return reg, NewError(CodeInvalidClientMetadata, "scope is not a valid scope")
		}
	}
	return reg, nil
}

// The names of the parameters of the requests (authorization, token,
// revocation) and of the authorization response.
const (
	ParamResponseType        = "response_type"
	ParamClientID            = "client_id"
	ParamRedirectURI         = "redirect_uri"
	ParamState               = "state"
	ParamCodeChallenge       = "code_challenge"
	ParamCodeChallengeMethod = "code_challenge_method"
	ParamResource            = "resource"
	ParamScope               = "scope"
	ParamResponseMode        = "response_mode"

	ParamGrantType     = "grant_type"
	ParamCode          = "code"
	ParamCodeVerifier  = "code_verifier"
	ParamRefreshToken  = "refresh_token"
	ParamToken         = "token"
	ParamTokenTypeHint = "token_type_hint"

	ParamIssuer           = "iss"
	ParamError            = "error"
	ParamErrorDescription = "error_description"
	ParamErrorURI         = "error_uri"
)

var authorizeParams = []string{
	ParamResponseType, ParamClientID, ParamRedirectURI, ParamState, ParamCodeChallenge,
	ParamCodeChallengeMethod, ParamResource, ParamScope, ParamResponseMode,
}

// AuthorizeRequest holds the parameters of an authorization request as they
// were given (the first value of each). Nothing in it is checked yet: the
// broker looks at the client and the redirect URI first (IsDuplicated tells
// whether client_id or redirect_uri came twice), and Validate checks the
// rest.
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	RedirectURIGiven    bool
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	ResourceGiven       bool
	Scope               string
	ResponseMode        string

	duplicated map[string]bool
}

// ParseAuthorize reads the parameters of an authorization request. It fails
// on nothing: a parameter given more than once keeps its first value and is
// reported by IsDuplicated.
func ParseAuthorize(q url.Values) AuthorizeRequest {
	r := AuthorizeRequest{
		ResponseType:        q.Get(ParamResponseType),
		ClientID:            q.Get(ParamClientID),
		RedirectURI:         q.Get(ParamRedirectURI),
		RedirectURIGiven:    q.Has(ParamRedirectURI),
		State:               q.Get(ParamState),
		CodeChallenge:       q.Get(ParamCodeChallenge),
		CodeChallengeMethod: q.Get(ParamCodeChallengeMethod),
		Resource:            q.Get(ParamResource),
		ResourceGiven:       q.Has(ParamResource),
		Scope:               q.Get(ParamScope),
		ResponseMode:        q.Get(ParamResponseMode),
	}
	r.duplicated = repeated(q, authorizeParams)
	return r
}

// IsDuplicated reports whether the named parameter was given more than once.
func (r AuthorizeRequest) IsDuplicated(name string) bool { return r.duplicated[name] }

// Validate checks everything of an authorization request but the client and
// the redirect URI, in the order of the broker's check: a parameter given
// twice (invalid_request), response_type (unsupported_response_type),
// response_mode (invalid_request), the PKCE parameters (invalid_request),
// resource (invalid_target; resource is the one resource of the broker, the
// result of Resource), scope (invalid_scope) and state (invalid_request).
// The error is the one an authorization error response carries.
func (r AuthorizeRequest) Validate(resource string) *Error {
	if len(r.duplicated) > 0 {
		return NewError(CodeInvalidRequest, "a parameter was given more than once")
	}
	if r.ResponseType != ResponseTypeCode {
		return NewError(CodeUnsupportedResponseType, "only response_type code is supported")
	}
	if r.ResponseMode != "" && r.ResponseMode != ResponseModeQuery {
		return NewError(CodeInvalidRequest, "only response_mode query is supported")
	}
	if r.CodeChallengeMethod != MethodS256 {
		return NewError(CodeInvalidRequest, "code_challenge_method must be S256")
	}
	if !ValidPKCE(r.CodeChallenge) {
		return NewError(CodeInvalidRequest, "code_challenge must be 43 to 128 characters of A-Z a-z 0-9 - . _ ~")
	}
	if r.ResourceGiven {
		got, err := CanonicalResource(r.Resource)
		if err != nil || got != resource {
			return NewError(CodeInvalidTarget, "resource is not the MCP endpoint of this broker")
		}
	}
	if r.Scope != "" && !ValidScope(r.Scope) {
		return NewError(CodeInvalidScope, "scope is not a valid scope")
	}
	if len(r.State) > MaxStateBytes {
		return NewError(CodeInvalidRequest, "state is too long")
	}
	return nil
}

// TokenRequest is a parsed token request. For the authorization_code grant
// Code, CodeVerifier and ClientID are set; for refresh_token, RefreshToken
// and ClientID.
type TokenRequest struct {
	GrantType    string
	ClientID     string
	Code         string
	CodeVerifier string
	RefreshToken string
	// RedirectURI is the redirect_uri parameter, "" when it is absent.
	RedirectURI string
	// Resource is the canonical form of the resource parameter, "" when it is absent.
	Resource string
}

var (
	tokenParams = []string{
		ParamGrantType, ParamClientID, ParamCode, ParamCodeVerifier, ParamRefreshToken,
		ParamRedirectURI, ParamResource, ParamScope,
	}
	revokeParams = []string{ParamToken, ParamTokenTypeHint, ParamClientID}
)

// repeated returns the set of the named parameters q holds more than once,
// nil when there is none.
func repeated(q url.Values, names []string) map[string]bool {
	var set map[string]bool
	for _, name := range names {
		if len(q[name]) > 1 {
			if set == nil {
				set = map[string]bool{}
			}
			set[name] = true
		}
	}
	return set
}

// ParseTokenRequest parses the form of a token request: the grant type, the
// parameters it needs, and the optional redirect_uri, resource and scope
// (which is checked and otherwise ignored). A missing or repeated parameter
// is invalid_request, an unknown grant type unsupported_grant_type, a
// resource that is no resource invalid_target, a bad scope invalid_scope and
// a code verifier that cannot be one invalid_grant (RFC 7636 section 4.6).
// Whether the resource is this broker's, and every binding of the code or
// the grant, is for the broker to check.
func ParseTokenRequest(q url.Values) (TokenRequest, *Error) {
	var r TokenRequest
	if len(repeated(q, tokenParams)) > 0 {
		return TokenRequest{}, NewError(CodeInvalidRequest, "a parameter was given more than once")
	}
	r.GrantType = q.Get(ParamGrantType)
	r.ClientID = q.Get(ParamClientID)
	switch r.GrantType {
	case "":
		return TokenRequest{}, NewError(CodeInvalidRequest, "grant_type is required")
	case GrantAuthorizationCode:
		r.Code = q.Get(ParamCode)
		r.CodeVerifier = q.Get(ParamCodeVerifier)
		if r.Code == "" || r.ClientID == "" || r.CodeVerifier == "" {
			return TokenRequest{}, NewError(CodeInvalidRequest, "code, client_id and code_verifier are required")
		}
		if !ValidPKCE(r.CodeVerifier) {
			return TokenRequest{}, NewError(CodeInvalidGrant, "the code verifier does not match")
		}
	case GrantRefreshToken:
		r.RefreshToken = q.Get(ParamRefreshToken)
		if r.RefreshToken == "" || r.ClientID == "" {
			return TokenRequest{}, NewError(CodeInvalidRequest, "refresh_token and client_id are required")
		}
	default:
		return TokenRequest{}, NewError(CodeUnsupportedGrantType, "grant_type must be authorization_code or refresh_token")
	}
	r.RedirectURI = q.Get(ParamRedirectURI)
	if q.Has(ParamResource) {
		got, err := CanonicalResource(q.Get(ParamResource))
		if err != nil {
			return TokenRequest{}, NewError(CodeInvalidTarget, "resource is not the MCP endpoint of this broker")
		}
		r.Resource = got
	}
	if s := q.Get(ParamScope); s != "" && !ValidScope(s) {
		return TokenRequest{}, NewError(CodeInvalidScope, "scope is not a valid scope")
	}
	return r, nil
}

// RevokeRequest is a parsed revocation request (RFC 7009 section 2.1).
type RevokeRequest struct {
	Token    string
	ClientID string
}

// ParseRevoke parses the form of a revocation request: token and client_id
// are required, and neither they nor token_type_hint may repeat. The hint is
// not kept: the broker looks a token up among both kinds, as RFC 7009
// allows.
func ParseRevoke(q url.Values) (RevokeRequest, *Error) {
	if len(repeated(q, revokeParams)) > 0 {
		return RevokeRequest{}, NewError(CodeInvalidRequest, "a parameter was given more than once")
	}
	r := RevokeRequest{Token: q.Get(ParamToken), ClientID: q.Get(ParamClientID)}
	if r.Token == "" || r.ClientID == "" {
		return RevokeRequest{}, NewError(CodeInvalidRequest, "token and client_id are required")
	}
	return r, nil
}
