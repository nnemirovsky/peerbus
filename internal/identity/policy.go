package identity

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Policy is the access rule of a provider that admits logins from outside.
// It is evaluated at login (Admit) and again on every request and on every
// stream keep-alive (Check):
//
//   - a login in DeniedUsers is refused, whatever else holds;
//   - a login in AllowedUsers is accepted;
//   - any other login is accepted only through an org in AllowedOrgs.
//
// Logins and org names are compared without regard to case, so the lists may
// be written in any spelling.
type Policy struct {
	AllowedOrgs  []string
	AllowedUsers []string
	DeniedUsers  []string
}

// Validate reports a policy that cannot be used: one that allows nobody, or
// one that holds a name no login or org can have. An org name follows the
// rule of a login.
func (p Policy) Validate() error {
	if len(p.AllowedOrgs) == 0 && len(p.AllowedUsers) == 0 {
		return errors.New("identity: the policy allows nobody: name at least one allowed user or org")
	}
	lists := []struct {
		what  string
		names []string
	}{
		{"allowed org", p.AllowedOrgs},
		{"allowed user", p.AllowedUsers},
		{"denied user", p.DeniedUsers},
	}
	for _, list := range lists {
		for _, name := range list.names {
			if err := wire.ValidateLogin(name); err != nil {
				return fmt.Errorf("identity: %s: %w", list.what, err)
			}
		}
	}
	return nil
}

// Admit decides whether login may sign in and returns how it was admitted:
// ViaUser for an allowed user, ViaOrg(org) for a member of an allowed org,
// with the org spelled as the policy spells it. A refusal wraps
// ErrNotAllowed.
//
// memberOf reports whether the login is a member of an org. It is asked
// only when the login is neither denied nor an allowed user, once per
// allowed org in the order of AllowedOrgs, until one admits the login. Its
// error ends the decision and is returned wrapped: a membership that could
// not be checked is neither an admission nor a refusal.
func (p Policy) Admit(login string, memberOf func(org string) (bool, error)) (via string, err error) {
	if contains(p.DeniedUsers, login) {
		return "", fmt.Errorf("%w: %q is a denied user", ErrNotAllowed, login)
	}
	if contains(p.AllowedUsers, login) {
		return ViaUser, nil
	}
	if memberOf != nil {
		for _, org := range p.AllowedOrgs {
			member, err := memberOf(org)
			if err != nil {
				return "", fmt.Errorf("identity: membership of %q in org %q: %w", login, org, err)
			}
			if member {
				return ViaOrg(org), nil
			}
		}
	}
	return "", fmt.Errorf("%w: %q is not an allowed user and not a member of an allowed org", ErrNotAllowed, login)
}

// Check decides whether an identity admitted earlier is still served. It
// asks nobody: an identity that is not an allowed user is served as long as
// the org recorded in its Via is still an allowed org. A refusal wraps
// ErrNotAllowed.
func (p Policy) Check(id Identity) error {
	if contains(p.DeniedUsers, id.Login) {
		return fmt.Errorf("%w: %q is a denied user", ErrNotAllowed, id.Login)
	}
	if contains(p.AllowedUsers, id.Login) {
		return nil
	}
	if org, ok := OrgOf(id.Via); ok && contains(p.AllowedOrgs, org) {
		return nil
	}
	return fmt.Errorf("%w: %q is not an allowed user and was not admitted through an allowed org",
		ErrNotAllowed, id.Login)
}

// contains reports whether names holds name, compared without regard to
// case. An empty name is never held.
func contains(names []string, name string) bool {
	if name == "" {
		return false
	}
	for _, n := range names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}
