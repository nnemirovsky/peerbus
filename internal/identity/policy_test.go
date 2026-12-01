package identity

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// errMembership stands for a membership lookup that failed.
var errMembership = errors.New("membership lookup failed")

// members returns a memberOf function for a login that belongs to the given
// orgs, and a pointer to the list of orgs it was asked about.
func members(orgs ...string) (func(string) (bool, error), *[]string) {
	var asked []string
	return func(org string) (bool, error) {
		asked = append(asked, org)
		for _, o := range orgs {
			if o == org {
				return true, nil
			}
		}
		return false, nil
	}, &asked
}

func TestPolicyValidate(t *testing.T) {
	cases := []struct {
		name    string
		policy  Policy
		wantErr string // substring; empty means valid
		invalid bool   // the error wraps wire.ErrInvalidName
	}{
		{"one allowed user", Policy{AllowedUsers: []string{"alice"}}, "", false},
		{"one allowed org", Policy{AllowedOrgs: []string{"example-org"}}, "", false},
		{
			"everything set, mixed case",
			Policy{AllowedOrgs: []string{"Example-Org"}, AllowedUsers: []string{"Alice"}, DeniedUsers: []string{"BOB"}},
			"", false,
		},
		{"nobody allowed", Policy{}, "allows nobody", false},
		{"only a denied user", Policy{DeniedUsers: []string{"bob"}}, "allows nobody", false},
		{"empty allowed user", Policy{AllowedUsers: []string{""}}, "allowed user", true},
		{"allowed user with a space", Policy{AllowedUsers: []string{"alice smith"}}, "allowed user", true},
		{"allowed org with a slash", Policy{AllowedOrgs: []string{"example-org/team"}}, "allowed org", true},
		{
			"denied user too long",
			Policy{AllowedUsers: []string{"alice"}, DeniedUsers: []string{strings.Repeat("b", wire.MaxLoginLen+1)}},
			"denied user", true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.wantErr)
			}
			if got := errors.Is(err, wire.ErrInvalidName); got != tc.invalid {
				t.Fatalf("errors.Is(err, wire.ErrInvalidName) = %v, want %v (err: %v)", got, tc.invalid, err)
			}
		})
	}
}

func TestPolicyAdmit(t *testing.T) {
	cases := []struct {
		name      string
		policy    Policy
		login     string
		memberOf  []string // orgs the login belongs to
		wantVia   string
		wantErr   error    // nil means admitted
		wantAsked []string // orgs memberOf was asked about, in order
	}{
		{
			name:    "allowed user",
			policy:  Policy{AllowedUsers: []string{"alice"}},
			login:   "alice",
			wantVia: ViaUser,
		},
		{
			name:     "allowed user is not asked about orgs",
			policy:   Policy{AllowedUsers: []string{"alice"}, AllowedOrgs: []string{"example-org"}},
			login:    "alice",
			memberOf: []string{"example-org"},
			wantVia:  ViaUser,
		},
		{
			name:      "org member",
			policy:    Policy{AllowedOrgs: []string{"example-org"}},
			login:     "bob",
			memberOf:  []string{"example-org"},
			wantVia:   "org:example-org",
			wantAsked: []string{"example-org"},
		},
		{
			name:      "member of the second allowed org",
			policy:    Policy{AllowedOrgs: []string{"example-org", "other-org"}},
			login:     "bob",
			memberOf:  []string{"other-org"},
			wantVia:   "org:other-org",
			wantAsked: []string{"example-org", "other-org"},
		},
		{
			name:      "member of both: the first allowed org wins",
			policy:    Policy{AllowedOrgs: []string{"example-org", "other-org"}},
			login:     "bob",
			memberOf:  []string{"example-org", "other-org"},
			wantVia:   "org:example-org",
			wantAsked: []string{"example-org"},
		},
		{
			name:      "member of an org that is not allowed",
			policy:    Policy{AllowedOrgs: []string{"example-org"}},
			login:     "bob",
			memberOf:  []string{"other-org"},
			wantErr:   ErrNotAllowed,
			wantAsked: []string{"example-org"},
		},
		{
			name:    "not on the user list, no orgs configured",
			policy:  Policy{AllowedUsers: []string{"alice"}},
			login:   "bob",
			wantErr: ErrNotAllowed,
		},
		{
			name:    "denied beats allowed user",
			policy:  Policy{AllowedUsers: []string{"alice"}, DeniedUsers: []string{"alice"}},
			login:   "alice",
			wantErr: ErrNotAllowed,
		},
		{
			name:     "denied beats org membership, without asking",
			policy:   Policy{AllowedOrgs: []string{"example-org"}, DeniedUsers: []string{"bob"}},
			login:    "bob",
			memberOf: []string{"example-org"},
			wantErr:  ErrNotAllowed,
		},
		{
			name:     "nobody allowed",
			policy:   Policy{},
			login:    "alice",
			memberOf: []string{"example-org"},
			wantErr:  ErrNotAllowed,
		},
		{
			name:    "allowed user in another case",
			policy:  Policy{AllowedUsers: []string{"Alice"}},
			login:   "alice",
			wantVia: ViaUser,
		},
		{
			name:    "login in another case than the list",
			policy:  Policy{AllowedUsers: []string{"alice"}},
			login:   "ALICE",
			wantVia: ViaUser,
		},
		{
			name:     "denied user in another case",
			policy:   Policy{AllowedOrgs: []string{"example-org"}, DeniedUsers: []string{"BOB"}},
			login:    "bob",
			memberOf: []string{"example-org"},
			wantErr:  ErrNotAllowed,
		},
		{
			name:      "the org keeps the spelling of the policy",
			policy:    Policy{AllowedOrgs: []string{"Example-Org"}},
			login:     "bob",
			memberOf:  []string{"Example-Org"},
			wantVia:   "org:Example-Org",
			wantAsked: []string{"Example-Org"},
		},
		{
			name:    "empty login",
			policy:  Policy{AllowedUsers: []string{""}},
			login:   "",
			wantErr: ErrNotAllowed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			memberOf, asked := members(tc.memberOf...)
			via, err := tc.policy.Admit(tc.login, memberOf)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Admit error = %v, want %v", err, tc.wantErr)
				}
				if via != "" {
					t.Fatalf("Admit refused with via %q, want it empty", via)
				}
			} else {
				if err != nil {
					t.Fatalf("Admit: %v", err)
				}
				if via != tc.wantVia {
					t.Fatalf("Admit via = %q, want %q", via, tc.wantVia)
				}
			}
			if !reflect.DeepEqual(*asked, tc.wantAsked) {
				t.Fatalf("memberOf was asked about %v, want %v", *asked, tc.wantAsked)
			}
		})
	}
}

// TestPolicyAdmitMembershipError checks that a membership that could not be
// checked is reported as that failure: it is not an admission, and it is not
// the refusal a login outside the allowlist gets.
func TestPolicyAdmitMembershipError(t *testing.T) {
	policy := Policy{AllowedOrgs: []string{"example-org", "other-org"}}
	var asked []string
	via, err := policy.Admit("bob", func(org string) (bool, error) {
		asked = append(asked, org)
		return false, errMembership
	})
	if !errors.Is(err, errMembership) {
		t.Fatalf("Admit error = %v, want it to wrap %v", err, errMembership)
	}
	if errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Admit error = %v, must not be ErrNotAllowed", err)
	}
	if via != "" {
		t.Fatalf("Admit via = %q, want it empty", via)
	}
	if want := []string{"example-org"}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("memberOf was asked about %v, want %v", asked, want)
	}
}

// TestPolicyAdmitWithoutMembership checks a caller that has no way to ask
// about orgs: user rules still apply and nobody is admitted through an org.
func TestPolicyAdmitWithoutMembership(t *testing.T) {
	policy := Policy{AllowedUsers: []string{"alice"}, AllowedOrgs: []string{"example-org"}}
	if via, err := policy.Admit("alice", nil); err != nil || via != ViaUser {
		t.Fatalf("Admit(alice, nil) = %q, %v, want %q", via, err, ViaUser)
	}
	if _, err := policy.Admit("bob", nil); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Admit(bob, nil) error = %v, want ErrNotAllowed", err)
	}
}

func TestPolicyCheck(t *testing.T) {
	cases := []struct {
		name    string
		policy  Policy
		id      Identity
		allowed bool
	}{
		{
			"allowed user",
			Policy{AllowedUsers: []string{"alice"}},
			Identity{Login: "alice", Via: ViaUser},
			true,
		},
		{
			"admitted through an org that is still allowed",
			Policy{AllowedOrgs: []string{"example-org"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			true,
		},
		{
			"org removed from the configuration after admission",
			Policy{AllowedOrgs: []string{"other-org"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			false,
		},
		{
			"last org removed, only users left",
			Policy{AllowedUsers: []string{"alice"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			false,
		},
		{
			"org member who became an allowed user after the org was removed",
			Policy{AllowedUsers: []string{"bob"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			true,
		},
		{
			"user removed from the allowed users",
			Policy{AllowedOrgs: []string{"example-org"}},
			Identity{Login: "alice", Via: ViaUser},
			false,
		},
		{
			"denied beats allowed user",
			Policy{AllowedUsers: []string{"alice"}, DeniedUsers: []string{"alice"}},
			Identity{Login: "alice", Via: ViaUser},
			false,
		},
		{
			"denied beats an allowed org",
			Policy{AllowedOrgs: []string{"example-org"}, DeniedUsers: []string{"bob"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			false,
		},
		{
			"nobody allowed",
			Policy{},
			Identity{Login: "alice", Via: ViaUser},
			false,
		},
		{
			"allowed user in another case",
			Policy{AllowedUsers: []string{"Alice"}},
			Identity{Login: "alice", Via: ViaUser},
			true,
		},
		{
			"denied user in another case",
			Policy{AllowedUsers: []string{"bob"}, DeniedUsers: []string{"Bob"}},
			Identity{Login: "bob", Via: ViaUser},
			false,
		},
		{
			"org respelled in the configuration",
			Policy{AllowedOrgs: []string{"Example-Org"}},
			Identity{Login: "bob", Via: ViaOrg("example-org")},
			true,
		},
		{
			"a static identity is not served by a policy",
			Policy{AllowedOrgs: []string{"static"}},
			Identity{Login: "carol", Provider: ProviderStatic, Via: ViaStatic},
			false,
		},
		{
			"via without an org name",
			Policy{AllowedOrgs: []string{"example-org"}},
			Identity{Login: "bob", Via: "org:"},
			false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Check(tc.id)
			if tc.allowed {
				if err != nil {
					t.Fatalf("Check: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("Check error = %v, want ErrNotAllowed", err)
			}
		})
	}
}

// TestPolicyAdmitThenCheck walks one identity through its life: admitted
// through an org, served while the org stays allowed, refused once it is
// denied or the org leaves the configuration.
func TestPolicyAdmitThenCheck(t *testing.T) {
	policy := Policy{AllowedOrgs: []string{"example-org"}}
	memberOf, _ := members("example-org")
	via, err := policy.Admit("bob", memberOf)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	id := Identity{Login: "bob", Provider: "github", Subject: "1002", Via: via}
	if err := policy.Check(id); err != nil {
		t.Fatalf("Check right after Admit: %v", err)
	}

	denied := policy
	denied.DeniedUsers = []string{"bob"}
	if err := denied.Check(id); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Check after the login was denied = %v, want ErrNotAllowed", err)
	}

	moved := Policy{AllowedOrgs: []string{"other-org"}}
	if err := moved.Check(id); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("Check after the org left the configuration = %v, want ErrNotAllowed", err)
	}
}
