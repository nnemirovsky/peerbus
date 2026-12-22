package identity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// redacted is what an Upstream prints in place of its token.
const redacted = "[redacted]"

// Upstream is what a provider keeps of a login's session at the identity
// provider: the issuer's refresh token of an OIDC login. It lives in memory
// between the issuer's answer and the moment the broker seals it, and it
// prints as [redacted] in every formatting path (fmt with any verb, slog's
// text and JSON handlers) and refuses to marshal, so an Identity that holds
// one can be logged or encoded without leaking it.
type Upstream struct {
	RefreshToken string
}

// Format implements fmt.Formatter: every verb prints [redacted], %#v and %s
// included (fmt asks a Formatter before String or GoString).
func (Upstream) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer.
func (Upstream) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON always fails: the token has no encoded form.
func (Upstream) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identity: an upstream session does not marshal")
}

// MarshalText always fails, for the encoders that look for it before
// MarshalJSON.
func (Upstream) MarshalText() ([]byte, error) {
	return nil, errors.New("identity: an upstream session does not marshal")
}

// CodeRequest is what a provider needs to build the authorization request of
// the authorization code flow. The broker makes every value fresh for one
// sign-in.
type CodeRequest struct {
	// RedirectURI is the broker's callback.
	RedirectURI string
	// State, Nonce and CodeChallenge (S256 of the verifier, which the broker
	// keeps) are the sign-in's own values.
	State         string
	Nonce         string
	CodeChallenge string
}

// CodeExchange is what a provider needs to turn the callback's code into an
// identity.
type CodeExchange struct {
	Code        string
	RedirectURI string
	// Verifier is the PKCE verifier of the sign-in, and Nonce the nonce the
	// ID token must carry.
	Verifier string
	Nonce    string
}

// CodeFlow is implemented by a Provider that signs users in through the
// authorization code flow with PKCE. The authorization URL holds the state
// and the nonce: callers never log it.
type CodeFlow interface {
	// AuthURL returns the address the browser is sent to.
	AuthURL(CodeRequest) string
	// Exchange redeems the code and identifies the user. A login the access
	// rules refuse fails with ErrNotAllowed; any other error decided
	// nothing.
	Exchange(ctx context.Context, x CodeExchange) (Identity, error)
}

// RefreshVerdict is what a re-check decided about an identity.
type RefreshVerdict int

// The verdicts of a re-check. The zero value decides nothing.
const (
	// Undecided: the answer decided nothing, and nothing is revoked.
	Undecided RefreshVerdict = iota
	// Confirmed: the account still holds and the policy still admits it.
	Confirmed
	// Revoke: the access ends, for the Reason of the result.
	Revoke
)

// The reasons of a Revoke verdict.
const (
	// ReasonIssuerRefused: the issuer refused the refresh token
	// (invalid_grant).
	ReasonIssuerRefused = "issuer_refused"
	// ReasonAccountChanged: the issuer answers with another subject or
	// another login for the account.
	ReasonAccountChanged = "account_changed"
	// ReasonPolicyDenied: a present claim fails the policy or a pin.
	ReasonPolicyDenied = "policy_denied"
)

// RefreshResult is the outcome of CheckRefresh, and the verdict of
// OIDCPolicy.Recheck.
type RefreshResult struct {
	Verdict RefreshVerdict
	// Reason is the reason of a Revoke.
	Reason string
	// Via is the admission path of a Confirmed.
	Via string
	// Rotated is the refresh token of a 200 answer, when it carried one, with
	// any verdict and also when the answer is no usable grant: the old one
	// may be dead at the issuer already.
	Rotated *Upstream
	// NoAnswer is set when the request was sent and no answer came (a network
	// error or a timeout): the issuer may have rotated the token.
	NoAnswer bool
	// Answered is set when the answer is a 200 that is a JSON object, the
	// issuer's own answer, with any verdict: the refresh token it carried, or
	// the one presented when it carried none, is the live one, so an earlier
	// request that got no answer no longer matters.
	Answered bool
	// SentGroups is the name of the groups claim when the answer carried it
	// and the policy allows groups, with any verdict; empty otherwise.
	SentGroups string
	// LacksGroups is the name of the groups claim when the verdict is
	// Undecided for the want of that claim alone, in an answer that was read
	// in full and does not name the claim as a reference. An issuer may leave
	// the claim out of every refresh answer, or only for an account with no
	// group: the caller knows which, by whether an earlier answer about the
	// same login carried it (SentGroups).
	LacksGroups string
	// Err says why an Undecided decided nothing. It never quotes a reply.
	Err error
}

// RefreshChecker is implemented by a Provider that can ask its issuer
// whether an account still holds, with the refresh token it stored at login.
type RefreshChecker interface {
	// CheckRefresh refreshes at the issuer and decides. It holds no lock of
	// the caller's and never repeats a token.
	CheckRefresh(ctx context.Context, id Identity, refreshToken string) RefreshResult
}

// deviceEnabled and codeEnabled are the optional methods of a provider whose
// flows depend on the issuer: a provider that has them offers the flow only
// while they say so.
type (
	deviceEnabled interface{ DeviceEnabled() bool }
	codeEnabled   interface{ CodeEnabled() bool }
)

// DeviceFlowOf returns the device flow of p, and false when p offers none: it
// does not implement DeviceFlow, or its DeviceEnabled method says no.
func DeviceFlowOf(p Provider) (DeviceFlow, bool) {
	f, ok := p.(DeviceFlow)
	if !ok {
		return nil, false
	}
	if e, ok := p.(deviceEnabled); ok && !e.DeviceEnabled() {
		return nil, false
	}
	return f, true
}

// CodeFlowOf returns the authorization code flow of p, and false when p
// offers none: it does not implement CodeFlow, or its CodeEnabled method says
// no.
func CodeFlowOf(p Provider) (CodeFlow, bool) {
	f, ok := p.(CodeFlow)
	if !ok {
		return nil, false
	}
	if e, ok := p.(codeEnabled); ok && !e.CodeEnabled() {
		return nil, false
	}
	return f, true
}
