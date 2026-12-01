// Package identity decides who a caller is and whether the broker serves
// them.
//
// A broker runs exactly one Provider. The static provider (static.go) admits
// the logins of a fixed login:token list. The GitHub provider (github.go)
// signs users in through GitHub's OAuth device flow; a provider that does so
// also implements DeviceFlow. Policy (policy.go) is the allow and deny rule
// such a provider applies at login and on every request.
//
// The package holds no storage: the broker keeps identities and token hashes
// in its store and asks the provider whether an identity is still welcome.
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ProviderStatic is the name of the static provider. It is also the provider
// the store records on the identity rows it creates from the static-token
// configuration.
const ProviderStatic = "static"

// The values of Identity.Via: how a login was admitted. A login admitted
// through an org carries ViaOrg(org).
const (
	// ViaStatic marks a login of the static-token configuration.
	ViaStatic = "static"
	// ViaUser marks a login that is on the list of allowed users.
	ViaUser = "user"
)

// viaOrgPrefix starts the Via of a login admitted through an org.
const viaOrgPrefix = "org:"

// ErrNotAllowed is returned when the access rules refuse a login: it is
// denied, or it is neither an allowed user nor admitted through an allowed
// org, or the static configuration does not name it.
var ErrNotAllowed = errors.New("identity: login not allowed")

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
	// Via records how the login was admitted: ViaStatic, ViaUser or
	// ViaOrg(org).
	Via string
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
