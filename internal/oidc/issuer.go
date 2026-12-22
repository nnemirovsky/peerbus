package oidc

import (
	"errors"
	"net/url"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/oauth"
)

// MaxIssuerLen is the longest issuer identifier the broker takes.
const MaxIssuerLen = 512

// maxEndpointLen is the longest endpoint URL a discovery document may carry.
const maxEndpointLen = 2048

var (
	errIssuer   = errors.New("oidc: the issuer must be an absolute https URL (or http on a loopback host) with no query, fragment or user info, no space or control byte, and at most 512 bytes")
	errEndpoint = errors.New("oidc: an endpoint must be an absolute https URL with no fragment or user info (http only on a loopback host, and only for a loopback issuer)")
)

// ValidIssuer checks an issuer identifier as the operator configured it:
// an absolute https URL, or an http URL with a loopback host (development and
// tests), with a host, no query, no fragment, no user info, no space or
// control byte and at most 512 bytes. The value is used verbatim and never
// rewritten: the discovery document's issuer must equal it byte for byte, a
// trailing slash included. The error never quotes the input.
func ValidIssuer(issuer string) error {
	if issuer == "" || len(issuer) > MaxIssuerLen || hasSpaceOrControl(issuer) ||
		strings.ContainsAny(issuer, "#?") {
		return errIssuer
	}
	u, err := url.Parse(issuer)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" ||
		strings.HasSuffix(u.Host, ":") || u.RawQuery != "" || u.Fragment != "" {
		return errIssuer
	}
	if p := u.Port(); p != "" && !oauth.ValidPort(p) {
		return errIssuer
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !oauth.IsLoopbackHost(strings.ToLower(u.Hostname())) {
			return errIssuer
		}
	default:
		return errIssuer
	}
	return nil
}

// DiscoveryURL returns the address of the discovery document of an issuer
// (OpenID Connect Discovery 1.0 section 4): the issuer with one trailing
// slash dropped, then /.well-known/openid-configuration appended. The issuer
// must have passed ValidIssuer.
func DiscoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// ValidEndpoint checks an endpoint URL of a discovery document: absolute, no
// fragment, no user info, no space or control byte, at most 2048 bytes, https,
// or http on a loopback host when the issuer itself is an http URL (a
// development issuer). Endpoints may sit on other hosts than the issuer.
func ValidEndpoint(endpoint, issuer string) error {
	if endpoint == "" || len(endpoint) > maxEndpointLen || hasSpaceOrControl(endpoint) ||
		strings.Contains(endpoint, "#") {
		return errEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" ||
		strings.HasSuffix(u.Host, ":") || u.Fragment != "" {
		return errEndpoint
	}
	if p := u.Port(); p != "" && !oauth.ValidPort(p) {
		return errEndpoint
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !strings.HasPrefix(issuer, "http://") || !oauth.IsLoopbackHost(strings.ToLower(u.Hostname())) {
			return errEndpoint
		}
	default:
		return errEndpoint
	}
	return nil
}

// hasControl reports whether s holds a C0 control or DEL.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// hasSpaceOrControl reports whether s holds a space, a C0 control or DEL.
func hasSpaceOrControl(s string) bool { return strings.IndexByte(s, ' ') >= 0 || hasControl(s) }
