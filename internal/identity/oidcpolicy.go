package identity

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nnemirovsky/peerbus/internal/oidc"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The defaults of OIDCPolicy's claim names, and the login claim mode that
// takes the login from the email address.
const (
	// DefaultLoginClaim is the claim that names the login.
	DefaultLoginClaim = "preferred_username"
	// DefaultGroupsClaim is the claim that lists the groups.
	DefaultGroupsClaim = "groups"
	// LoginClaimEmailLocal is the mode of LoginClaim that takes the part of
	// a verified email before the @, in the one allowed domain.
	LoginClaimEmailLocal = "email-local"
)

// The longest group name, in bytes, and the longest domain, per RFC 1035.
const (
	maxGroupLen  = 256
	maxDomainLen = 253
	maxLabelLen  = 63
)

// The longest claim name and the longest pin value, in bytes.
const (
	maxClaimNameLen = 256
	maxPinValueLen  = 512
)

// LoginClaimError is the refusal of a login whose claim is absent or is no
// peer login. It wraps ErrNotAllowed. Its Error text names the claim and
// never the value: the value is the issuer's, and a caller that logs it does
// so through framing.Field.
type LoginClaimError struct {
	// Claim is the configured claim ("email" for the email-local mode).
	Claim string
	// Value is the claim's string value, "" when it is absent or no string.
	Value string
}

// Error implements error.
func (e *LoginClaimError) Error() string {
	return fmt.Sprintf("%v: the issuer's %s claim is no peer login: configure a login claim that is",
		ErrNotAllowed, e.Claim)
}

// Unwrap returns ErrNotAllowed.
func (e *LoginClaimError) Unwrap() error { return ErrNotAllowed }

// OIDCPolicy is the access rule of the OIDC provider, applied to the claims
// of an issuer:
//
//   - every pin in Required must hold (a string claim equal to the value);
//   - a login in DeniedUsers is refused;
//   - a login in AllowedUsers is admitted (ViaUser);
//   - otherwise the first group of AllowedGroups that the groups claim holds
//     admits it (ViaGroup);
//   - otherwise the first domain of AllowedDomains that is the domain of a
//     verified email admits it (ViaDomain).
//
// Check applies the same lists on every request, asking nobody.
type OIDCPolicy struct {
	AllowedUsers   []string
	DeniedUsers    []string
	AllowedGroups  []string
	AllowedDomains []string
	// Required pins claims: claim name to the string it must equal.
	Required map[string]string
	// LoginClaim names the claim that holds the login: DefaultLoginClaim when
	// empty, or LoginClaimEmailLocal.
	LoginClaim string
	// GroupsClaim names the claim that lists the groups: DefaultGroupsClaim
	// when empty.
	GroupsClaim string
}

func (p OIDCPolicy) loginClaim() string {
	if p.LoginClaim == "" {
		return DefaultLoginClaim
	}
	return p.LoginClaim
}

func (p OIDCPolicy) groupsClaim() string {
	if p.GroupsClaim == "" {
		return DefaultGroupsClaim
	}
	return p.GroupsClaim
}

// Validate reports a policy that cannot be used: one that allows nobody, or
// one that holds a value no login, group, domain or claim can have. No error
// repeats a value.
func (p OIDCPolicy) Validate() error {
	if len(p.AllowedUsers) == 0 && len(p.AllowedGroups) == 0 && len(p.AllowedDomains) == 0 {
		return errors.New("identity: the oidc policy allows nobody: name at least one allowed user, group or domain")
	}
	for _, list := range []struct {
		what  string
		names []string
	}{{"allowed user", p.AllowedUsers}, {"denied user", p.DeniedUsers}} {
		for _, name := range list.names {
			if wire.ValidateLogin(name) != nil {
				return fmt.Errorf("identity: oidc policy: a %s is no valid login", list.what)
			}
		}
	}
	for _, g := range p.AllowedGroups {
		if !validGroup(g) {
			return errors.New("identity: oidc policy: an allowed group is no valid group name" +
				" (1 to 256 bytes of UTF-8 with no control or format character)")
		}
	}
	for _, d := range p.AllowedDomains {
		if !validDomain(d) {
			return errors.New("identity: oidc policy: an allowed domain is no lowercase DNS name")
		}
	}
	for claim, value := range p.Required {
		if !validClaimName(claim) || value == "" || !validPinValue(value) {
			return errors.New("identity: oidc policy: a required claim is no valid claim=value pin")
		}
	}
	for _, claim := range []string{p.LoginClaim, p.GroupsClaim} {
		if claim != "" && !validClaimName(claim) {
			return errors.New("identity: oidc policy: a claim name is not valid")
		}
	}
	if p.LoginClaim == LoginClaimEmailLocal && len(p.AllowedDomains) != 1 {
		return errors.New("identity: oidc policy: the email-local login claim needs exactly one allowed domain")
	}
	return nil
}

// validGroup reports whether g can be a group name: 1 to 256 bytes of valid
// UTF-8 with no Cc or Cf rune (a bidi override would make a name read as
// another).
func validGroup(g string) bool {
	if len(g) < 1 || len(g) > maxGroupLen || !utf8.ValidString(g) {
		return false
	}
	for _, r := range g {
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			return false
		}
	}
	return true
}

// validDomain reports whether d is a lowercase ASCII DNS name: labels of
// letters, digits and hyphens, none empty or longer than 63, none starting
// or ending with a hyphen.
func validDomain(d string) bool {
	if len(d) < 1 || len(d) > maxDomainLen {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) < 1 || len(label) > maxLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// validClaimName reports whether name can be a claim name: non-empty, at most
// maxClaimNameLen bytes of valid UTF-8 with no control character and no space.
func validClaimName(name string) bool {
	if len(name) < 1 || len(name) > maxClaimNameLen || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// validPinValue reports whether v can be the value of a pin: at most
// maxPinValueLen bytes of valid UTF-8 with no control character.
func validPinValue(v string) bool {
	if len(v) > maxPinValueLen || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Login returns the login the claims name, lowercased. A claim that is
// absent, no string or no valid peer login (never rewritten) is refused with
// a *LoginClaimError.
//
// With the login claim LoginClaimEmailLocal the login is the part of the
// email claim before the @, taken only when email_verified is true and the
// domain is an allowed one, and it must pass the login rule as it is.
func (p OIDCPolicy) Login(claims oidc.Claims) (string, error) {
	if p.LoginClaim == LoginClaimEmailLocal {
		local, ok := p.emailLocal(claims)
		if !ok {
			return "", &LoginClaimError{Claim: oidc.ClaimEmail}
		}
		if wire.ValidateLogin(local) != nil {
			return "", &LoginClaimError{Claim: oidc.ClaimEmail, Value: local}
		}
		return wire.NormalizeLogin(local), nil
	}
	claim := p.loginClaim()
	value, present, ok := claims.String(claim)
	if !present || !ok {
		return "", &LoginClaimError{Claim: claim}
	}
	if wire.ValidateLogin(value) != nil {
		return "", &LoginClaimError{Claim: claim, Value: value}
	}
	return wire.NormalizeLogin(value), nil
}

// emailLocal returns the local part of a verified email in an allowed
// domain.
func (p OIDCPolicy) emailLocal(claims oidc.Claims) (local string, ok bool) {
	local, domain, ok := verifiedEmail(claims)
	if !ok || !contains(p.AllowedDomains, domain) {
		return "", false
	}
	return local, true
}

// verifiedEmail splits the email claim when email_verified is the JSON true.
// The address must have exactly one @ with something on both sides, and the
// domain is lowercased.
func verifiedEmail(claims oidc.Claims) (local, domain string, ok bool) {
	email, present, isString := claims.String(oidc.ClaimEmail)
	if !present || !isString {
		return "", "", false
	}
	if verified, present, isBool := claims.Bool(oidc.ClaimEmailVerified); !present || !isBool || !verified {
		return "", "", false
	}
	if strings.Count(email, "@") != 1 {
		return "", "", false
	}
	local, domain, _ = strings.Cut(email, "@")
	if local == "" || domain == "" {
		return "", "", false
	}
	return local, strings.ToLower(domain), true
}

// pinState is how a pinned claim stands.
type pinState int

const (
	pinHolds pinState = iota
	// pinFails: the claim is present and is no string equal to the pin.
	pinFails
	// pinAbsent: the claim is not there.
	pinAbsent
)

// pins checks every pin. A failing pin wins over an absent one.
func (p OIDCPolicy) pins(claims oidc.Claims) pinState {
	state := pinHolds
	for claim, want := range p.Required {
		value, present, ok := claims.String(claim)
		switch {
		case !present:
			state = pinAbsent
		case !ok || value != want:
			return pinFails
		}
	}
	return state
}

// groupVia returns the Via of the first allowed group that the groups claim
// holds. present says whether the claim is there at all.
func (p OIDCPolicy) groupVia(claims oidc.Claims) (via string, present bool) {
	groups, present, ok := claims.Strings(p.groupsClaim())
	if !present {
		return "", false
	}
	if !ok {
		// A claim of another shape (numbers) holds no group.
		return "", true
	}
	for _, g := range p.AllowedGroups {
		for _, held := range groups {
			if held == g {
				return ViaGroup(g), true
			}
		}
	}
	return "", true
}

// domainVia returns the Via of the first allowed domain that is the domain of
// a verified email. decided is false when the claims that rule needs are not
// all there (no email, or no email_verified).
func (p OIDCPolicy) domainVia(claims oidc.Claims) (via string, decided bool) {
	_, present, _ := claims.String(oidc.ClaimEmail)
	_, verifiedPresent, _ := claims.Bool(oidc.ClaimEmailVerified)
	if !present || !verifiedPresent {
		return "", false
	}
	_, domain, ok := verifiedEmail(claims)
	if !ok {
		return "", true
	}
	for _, d := range p.AllowedDomains {
		if d == domain {
			return ViaDomain(d), true
		}
	}
	return "", true
}

// notAllowedf returns an error that wraps ErrNotAllowed with a formatted
// reason.
func notAllowedf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrNotAllowed}, args...)...)
}

// Admit decides, at login, whether login (as Login returned it) may sign in
// with these claims, and returns how it was admitted. The order is: the pins,
// the deny list, the allowed users, the allowed groups in the policy's order,
// the allowed domains in the policy's order. A refusal wraps ErrNotAllowed.
func (p OIDCPolicy) Admit(login string, claims oidc.Claims) (via string, err error) {
	if p.pins(claims) != pinHolds {
		return "", notAllowedf("a pinned claim does not hold for %q", login)
	}
	if contains(p.DeniedUsers, login) {
		return "", notAllowedf("%q is a denied user", login)
	}
	if contains(p.AllowedUsers, login) {
		return ViaUser, nil
	}
	if via, _ := p.groupVia(claims); via != "" {
		return via, nil
	}
	if via, _ := p.domainVia(claims); via != "" {
		return via, nil
	}
	return "", notAllowedf("%q is not an allowed user and holds no allowed group or domain", login)
}

// Check decides whether an identity admitted earlier is still served. It asks
// nobody: a denied user is refused (for as long as the list says so, which is
// no revocation), an allowed user passes, and any other login passes while
// the group or domain recorded in its Via is still allowed. A refusal wraps
// ErrNotAllowed. The issuer of the identity's subject is checked before this,
// by the provider, which knows the issuer.
func (p OIDCPolicy) Check(id Identity) error {
	if contains(p.DeniedUsers, id.Login) {
		return notAllowedf("%q is a denied user", id.Login)
	}
	if contains(p.AllowedUsers, id.Login) {
		return nil
	}
	if g, ok := GroupOf(id.Via); ok && slices.Contains(p.AllowedGroups, g) {
		return nil
	}
	if d, ok := DomainOf(id.Via); ok && slices.Contains(p.AllowedDomains, d) {
		return nil
	}
	return notAllowedf("%q is not an allowed user and was not admitted through an allowed group or domain", id.Login)
}

// Recheck decides what fresh claims of the account behind id (the same
// subject, which the caller checked) say about its access. It is Admit
// without the deny list, because a deny is a refusal that lifts with the list
// and never a revocation, and with the rule that an absent claim decides
// nothing:
//
//   - the login claim names another valid login: Revoke, ReasonAccountChanged
//     (any other state of that claim decides nothing here);
//   - a pinned claim that is present and different: Revoke,
//     ReasonPolicyDenied; one that is absent: Undecided;
//   - an allowed user is Confirmed (ViaUser), then the first allowed group
//     the groups claim holds, then the first allowed domain of a verified
//     email, each as Confirmed with its new Via (a login can move from one
//     allowed group to another);
//   - when no path admits it: Undecided if a claim a path needs is absent
//     (the groups claim while groups are allowed, email or email_verified
//     while domains are), otherwise Revoke, ReasonPolicyDenied.
//
// SentGroups and LacksGroups of the result say whether the groups claim was
// there and whether its absence is all that kept the policy from refusing.
func (p OIDCPolicy) Recheck(id Identity, claims oidc.Claims) RefreshResult {
	result := p.recheck(id, claims)
	if len(p.AllowedGroups) > 0 && claims.Has(p.groupsClaim()) {
		result.SentGroups = p.groupsClaim()
	}
	return result
}

func (p OIDCPolicy) recheck(id Identity, claims oidc.Claims) RefreshResult {
	if login, err := p.Login(claims); err == nil && login != id.Login {
		return RefreshResult{Verdict: Revoke, Reason: ReasonAccountChanged}
	}
	pins := p.pins(claims)
	if pins == pinFails {
		return RefreshResult{Verdict: Revoke, Reason: ReasonPolicyDenied}
	}
	if pins == pinAbsent {
		return RefreshResult{Err: errors.New("identity: oidc re-check: a pinned claim is absent")}
	}
	if contains(p.AllowedUsers, id.Login) {
		return RefreshResult{Verdict: Confirmed, Via: ViaUser}
	}
	undecided, noGroups := false, false
	if len(p.AllowedGroups) > 0 {
		via, present := p.groupVia(claims)
		if via != "" {
			return RefreshResult{Verdict: Confirmed, Via: via}
		}
		noGroups = !present
	}
	if len(p.AllowedDomains) > 0 {
		via, decided := p.domainVia(claims)
		if via != "" {
			return RefreshResult{Verdict: Confirmed, Via: via}
		}
		undecided = undecided || !decided
	}
	if undecided || noGroups {
		result := RefreshResult{Err: errors.New("identity: oidc re-check: a claim the policy needs is absent")}
		if !undecided && !claims.References(p.groupsClaim()) {
			result.LacksGroups = p.groupsClaim()
		}
		return result
	}
	return RefreshResult{Verdict: Revoke, Reason: ReasonPolicyDenied}
}
