package oidc

import (
	"errors"
	"fmt"
	"slices"
)

// MaxDiscoveryBytes is the largest discovery document the broker reads.
const MaxDiscoveryBytes = 64 << 10

// The signing algorithms the broker accepts for an ID token and a JWK, and
// nothing else (RFC 8725): none, every HS* and every other algorithm are
// refused.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
)

// Algorithms returns the allowed signing algorithms, in the order of the
// preference of this package.
func Algorithms() []string { return []string{AlgES256, AlgEdDSA, AlgRS256} }

// AllowedAlg reports whether alg is one of the allowed signing algorithms.
func AllowedAlg(alg string) bool { return slices.Contains(Algorithms(), alg) }

// ClientAuth is how the broker authenticates itself at the token endpoint.
type ClientAuth int

// The client authentication methods (RFC 6749 section 2.3.1).
const (
	// AuthNone is a public client: the client id travels in the form.
	AuthNone ClientAuth = iota
	// AuthBasic is client_secret_basic.
	AuthBasic
	// AuthPost is client_secret_post.
	AuthPost
)

// Discovery is the part of a provider metadata document (OpenID Connect
// Discovery 1.0 section 3) that the broker reads, checked by ParseDiscovery.
// Nothing else of the document is used.
type Discovery struct {
	Issuer                      string
	AuthorizationEndpoint       string
	TokenEndpoint               string
	JWKSURI                     string
	DeviceAuthorizationEndpoint string
	UserinfoEndpoint            string
	// SigningAlgs is the intersection of the document's algorithms with the
	// allowlist, in the order of Algorithms.
	SigningAlgs []string

	scopes          []string
	scopesListed    bool
	methods         []string
	methodsListed   bool
	authMethods     []string
	authListed      bool
	issParameterSet bool
}

// DiscoveryError is a discovery document that cannot be used. Member names the
// member of the document that is missing or wrong ("" for the document as a
// whole); the error never quotes a value.
type DiscoveryError struct {
	Member string
	Reason string
}

// Error implements error.
func (e *DiscoveryError) Error() string {
	if e.Member == "" {
		return "oidc: discovery document: " + e.Reason
	}
	return fmt.Sprintf("oidc: discovery document: %s: %s", e.Member, e.Reason)
}

func discoveryErr(member, reason string) error {
	return &DiscoveryError{Member: member, Reason: reason}
}

// ParseDiscovery checks a provider metadata document (OpenID Connect
// Discovery 1.0 sections 3 and 4) fetched for issuer, which must have passed
// ValidIssuer. The document is a JSON object of valid UTF-8 with no repeated
// top-level member, its issuer is equal to the configured one byte for byte,
// authorization_endpoint, token_endpoint and jwks_uri are valid endpoints,
// response_types_supported holds "code", subject_types_supported is a list and
// id_token_signing_alg_values_supported meets the allowlist. The optional
// members the broker reads are checked when present.
func ParseDiscovery(body []byte, issuer string) (*Discovery, error) {
	if len(body) > MaxDiscoveryBytes {
		return nil, discoveryErr("", "too large")
	}
	obj, err := parseObject(body)
	if err != nil {
		return nil, discoveryErr("", "not a JSON object of valid UTF-8 without a repeated member")
	}
	d := &Discovery{}
	got, present, ok := obj.str("issuer")
	if !present || !ok || got != issuer {
		return nil, discoveryErr("issuer", "missing or not the configured issuer")
	}
	d.Issuer = got
	for _, e := range []struct {
		name     string
		dst      *string
		required bool
	}{
		{"authorization_endpoint", &d.AuthorizationEndpoint, true},
		{"token_endpoint", &d.TokenEndpoint, true},
		{"jwks_uri", &d.JWKSURI, true},
		{"device_authorization_endpoint", &d.DeviceAuthorizationEndpoint, false},
		{"userinfo_endpoint", &d.UserinfoEndpoint, false},
	} {
		v, present, ok := obj.str(e.name)
		switch {
		case !ok:
			return nil, discoveryErr(e.name, "not a string")
		case !present && e.required:
			return nil, discoveryErr(e.name, "missing")
		case !present:
			continue
		}
		if err := ValidEndpoint(v, issuer); err != nil {
			return nil, discoveryErr(e.name, "not a usable endpoint")
		}
		*e.dst = v
	}

	types, present, ok := obj.strs("response_types_supported", false)
	if !present || !ok || !slices.Contains(types, "code") {
		return nil, discoveryErr("response_types_supported", "missing or without code")
	}
	subjects, present, ok := obj.strs("subject_types_supported", false)
	if !present || !ok || len(subjects) == 0 {
		return nil, discoveryErr("subject_types_supported", "missing or empty")
	}
	algs, present, ok := obj.strs("id_token_signing_alg_values_supported", false)
	if !present || !ok {
		return nil, discoveryErr("id_token_signing_alg_values_supported", "missing")
	}
	for _, a := range Algorithms() {
		if slices.Contains(algs, a) {
			d.SigningAlgs = append(d.SigningAlgs, a)
		}
	}
	if len(d.SigningAlgs) == 0 {
		return nil, discoveryErr("id_token_signing_alg_values_supported", "no algorithm the broker accepts")
	}

	for _, e := range []struct {
		name   string
		dst    *[]string
		listed *bool
	}{
		{"scopes_supported", &d.scopes, &d.scopesListed},
		{"code_challenge_methods_supported", &d.methods, &d.methodsListed},
		{"token_endpoint_auth_methods_supported", &d.authMethods, &d.authListed},
	} {
		v, present, ok := obj.strs(e.name, false)
		if !ok {
			return nil, discoveryErr(e.name, "not a list of strings")
		}
		*e.dst, *e.listed = v, present
	}
	iss, _, ok := obj.boolean("authorization_response_iss_parameter_supported")
	if !ok {
		return nil, discoveryErr("authorization_response_iss_parameter_supported", "not a boolean")
	}
	d.issParameterSet = iss
	return d, nil
}

// DeviceFlow reports whether the issuer has a device authorization endpoint.
func (d *Discovery) DeviceFlow() bool { return d.DeviceAuthorizationEndpoint != "" }

// CodeFlowS256 reports whether the authorization code flow with PKCE S256 may
// be used: false only when the document lists code_challenge_methods_supported
// and S256 is not among them.
func (d *Discovery) CodeFlowS256() bool {
	return !d.methodsListed || slices.Contains(d.methods, "S256")
}

// IssParameter reports whether the issuer says it puts iss in the
// authorization response (RFC 9207). When it does, the callback requires it.
func (d *Discovery) IssParameter() bool { return d.issParameterSet }

// ScopesListed reports whether the document lists scopes_supported.
func (d *Discovery) ScopesListed() bool { return d.scopesListed }

// OfflineAccess reports whether offline_access may be requested: the document
// lists it, or lists no scopes at all.
func (d *Discovery) OfflineAccess() bool {
	return !d.scopesListed || slices.Contains(d.scopes, "offline_access")
}

// AuthMethod returns how the broker authenticates at the token endpoint. A
// public client (no secret) is AuthNone. A confidential one uses
// client_secret_basic, the default of the specification, unless the document
// lists methods and client_secret_basic is not among them while
// client_secret_post is.
func (d *Discovery) AuthMethod(confidential bool) ClientAuth {
	switch {
	case !confidential:
		return AuthNone
	case !d.authListed || slices.Contains(d.authMethods, "client_secret_basic"):
		return AuthBasic
	case slices.Contains(d.authMethods, "client_secret_post"):
		return AuthPost
	}
	return AuthBasic
}

var errNoKeys = errors.New("oidc: the key set holds no usable key")
