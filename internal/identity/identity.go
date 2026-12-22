// Package identity decides who a caller is and whether the broker serves
// them.
//
// A broker runs exactly one Provider. The static provider (static.go) admits
// the logins of a fixed login:token list. The GitHub provider (github.go)
// signs users in through GitHub's OAuth device flow; a provider that does so
// also implements DeviceFlow. Policy (policy.go) is the allow and deny rule
// such a provider applies at login and on every request. The OIDC provider
// (oidc.go) signs users in at any OpenID Connect issuer, through the device
// flow or the authorization code flow (CodeFlow), admits them by claims
// (OIDCPolicy) and re-checks their accounts with the refresh token it keeps
// (RefreshChecker).
//
// The package holds no storage: the broker keeps identities and token hashes
// in its store and asks the provider whether an identity is still welcome.
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProviderStatic is the name of the static provider. It is also the provider
// the store records on the identity rows it creates from the static-token
// configuration.
const ProviderStatic = "static"

// ProviderOIDC is the name of the OpenID Connect provider.
const ProviderOIDC = "oidc"

// The values of Identity.Via: how a login was admitted. A login admitted
// through an org carries ViaOrg(org).
const (
	// ViaStatic marks a login of the static-token configuration.
	ViaStatic = "static"
	// ViaUser marks a login that is on the list of allowed users.
	ViaUser = "user"
)

// The prefixes of the Via of a login admitted through an org, an OIDC group
// or an OIDC email domain.
const (
	viaOrgPrefix    = "org:"
	viaGroupPrefix  = "group:"
	viaDomainPrefix = "domain:"
)

// ErrNotAllowed is returned when the access rules refuse a login: it is
// denied, or it is neither an allowed user nor admitted through an allowed
// org, or the static configuration does not name it.
var ErrNotAllowed = errors.New("identity: login not allowed")

// ErrForeign is returned by a provider's Allowed for an identity that another
// identity provider issued (another provider, or another issuer of the same
// provider): the operator changed the configuration, so the identity is
// refused on every use as "issued under another identity provider", and
// nothing is revoked. Unlike ErrNotAllowed it does not mean the access rules
// refuse the login.
var ErrForeign = errors.New("identity: issued under another identity provider")

// ErrNoRefreshToken is returned at an OIDC login for an issuer that sent no
// refresh token while the re-check is on: the account could not be checked
// again. It wraps ErrNotAllowed, and the user is told no more than that.
var ErrNoRefreshToken = fmt.Errorf("%w: the login cannot be re-checked", ErrNotAllowed)

// ErrUnknownHandle is returned by DeviceFlow.Poll for a handle that was
// never issued, has expired, was denied by the user, or was already used.
var ErrUnknownHandle = errors.New("identity: unknown device-flow handle")

// ErrUnsupported is returned for an operation the configured provider does
// not offer, such as a device-flow login on a static provider.
var ErrUnsupported = errors.New("identity: not supported by this provider")

// Identity is an authenticated login. Login is lowercase.
type Identity struct {
	Login string
	// Provider is the name of the provider that admitted the login.
	Provider string
	// Subject is the login's stable id at the provider. A login that comes
	// back with another subject belongs to someone else.
	Subject string
	// Via records how the login was admitted: ViaStatic, ViaUser,
	// ViaOrg(org), ViaGroup(group) or ViaDomain(domain).
	Via string
	// Upstream holds what the provider keeps of the login's session at the
	// identity provider (the refresh token of an OIDC login). It is nil for
	// the static and the GitHub provider. It prints as [redacted] and refuses
	// to marshal; the store never sees it.
	Upstream *Upstream
}

// ViaOrg returns the Via of a login admitted through org: "org:<name>".
func ViaOrg(org string) string { return viaOrgPrefix + org }

// OrgOf returns the org a Via names, and false when via does not record an
// admission through an org.
func OrgOf(via string) (org string, ok bool) {
	org, ok = strings.CutPrefix(via, viaOrgPrefix)
	if !ok || org == "" {
		return "", false
	}
	return org, true
}

// ViaGroup returns the Via of a login admitted through an OIDC group:
// "group:<name>".
func ViaGroup(group string) string { return viaGroupPrefix + group }

// GroupOf returns the group a Via names, and false when via does not record
// an admission through a group.
func GroupOf(via string) (group string, ok bool) {
	group, ok = strings.CutPrefix(via, viaGroupPrefix)
	if !ok || group == "" {
		return "", false
	}
	return group, true
}

// ViaDomain returns the Via of a login admitted through an email domain:
// "domain:<name>".
func ViaDomain(domain string) string { return viaDomainPrefix + domain }

// DomainOf returns the domain a Via names, and false when via does not record
// an admission through an email domain.
func DomainOf(via string) (domain string, ok bool) {
	domain, ok = strings.CutPrefix(via, viaDomainPrefix)
	if !ok || domain == "" {
		return "", false
	}
	return domain, true
}

// HashToken returns the lowercase hex SHA-256 of a login token. The broker
// stores and looks up tokens by this hash only, and this is the one
// definition of it.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Provider is the identity provider of a broker.
type Provider interface {
	// Name is the provider's name, recorded on every identity it admits.
	Name() string
	// Allowed is the request-time policy: it reports whether an identity
	// this provider admitted earlier is still served. A refusal wraps
	// ErrNotAllowed.
	Allowed(Identity) error
}

// DeviceStart is what a started device-flow login hands back to the client.
// The user opens VerificationURI and enters UserCode; the client polls with
// Handle no more often than Interval, for at most ExpiresIn.
type DeviceStart struct {
	Handle          string
	UserCode        string
	VerificationURI string
	Interval        time.Duration
	ExpiresIn       time.Duration
}

// DeviceFlow is implemented by a Provider that signs users in through a
// device flow. A provider without it answers a device-flow login with
// ErrUnsupported.
type DeviceFlow interface {
	// Start begins a login and returns the code the user has to enter.
	Start(ctx context.Context) (DeviceStart, error)
	// Poll asks whether the login behind handle is complete. While the user
	// has not approved it yet, pending is true and the identity is empty. A
	// login the access rules refuse fails with ErrNotAllowed, and a handle
	// that cannot complete any more with ErrUnknownHandle.
	Poll(ctx context.Context, handle string) (id Identity, pending bool, err error)
}
