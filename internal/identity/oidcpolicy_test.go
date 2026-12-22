package identity

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/oidc"
)

// claimsOf builds a claim set from a JSON-shaped map.
func claimsOf(t *testing.T, m map[string]any) oidc.Claims {
	t.Helper()
	if m == nil {
		m = map[string]any{}
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	c, err := oidc.ParseClaims(body)
	if err != nil {
		t.Fatalf("ParseClaims: %v", err)
	}
	return c
}

func TestOIDCPolicy_Validate(t *testing.T) {
	base := OIDCPolicy{AllowedUsers: []string{"alice"}}
	tests := []struct {
		name   string
		mutate func(*OIDCPolicy)
		ok     bool
	}{
		{"users only", func(*OIDCPolicy) {}, true},
		{"groups only", func(p *OIDCPolicy) { *p = OIDCPolicy{AllowedGroups: []string{"Eng Team"}} }, true},
		{"domains only", func(p *OIDCPolicy) { *p = OIDCPolicy{AllowedDomains: []string{"example.org"}} }, true},
		{"empty", func(p *OIDCPolicy) { *p = OIDCPolicy{} }, false},
		{"only a deny list", func(p *OIDCPolicy) { *p = OIDCPolicy{DeniedUsers: []string{"mallory"}} }, false},
		{"bad allowed user", func(p *OIDCPolicy) { p.AllowedUsers = []string{"alice smith"} }, false},
		{"bad denied user", func(p *OIDCPolicy) { p.DeniedUsers = []string{"a@b"} }, false},
		{"group with a newline", func(p *OIDCPolicy) { p.AllowedGroups = []string{"eng\nops"} }, false},
		{"group with U+202E", func(p *OIDCPolicy) { p.AllowedGroups = []string{"eng" + string(rune(0x202e)) + "ops"} }, false},
		{"empty group", func(p *OIDCPolicy) { p.AllowedGroups = []string{""} }, false},
		{"long group", func(p *OIDCPolicy) { p.AllowedGroups = []string{strings.Repeat("g", 257)} }, false},
		{"longest group", func(p *OIDCPolicy) { p.AllowedGroups = []string{strings.Repeat("g", 256)} }, true},
		{"invalid utf-8 group", func(p *OIDCPolicy) { p.AllowedGroups = []string{"eng\xff"} }, false},
		{"upper-case domain", func(p *OIDCPolicy) { p.AllowedDomains = []string{"Example.org"} }, false},
		{"wildcard domain", func(p *OIDCPolicy) { p.AllowedDomains = []string{"*.example.org"} }, false},
		{"domain with an at", func(p *OIDCPolicy) { p.AllowedDomains = []string{"a@example.org"} }, false},
		{"domain with an empty label", func(p *OIDCPolicy) { p.AllowedDomains = []string{"example..org"} }, false},
		{"domain with a leading hyphen", func(p *OIDCPolicy) { p.AllowedDomains = []string{"-example.org"} }, false},
		{"punycode domain", func(p *OIDCPolicy) { p.AllowedDomains = []string{"xn--bcher-kva.example"} }, true},
		{"non-ascii domain", func(p *OIDCPolicy) { p.AllowedDomains = []string{"bücher.example"} }, false},
		{"pin", func(p *OIDCPolicy) { p.Required = map[string]string{"tid": "tenant-1"} }, true},
		{"pin with an empty value", func(p *OIDCPolicy) { p.Required = map[string]string{"tid": ""} }, false},
		{"pin with no name", func(p *OIDCPolicy) { p.Required = map[string]string{"": "x"} }, false},
		{"pin name with a space", func(p *OIDCPolicy) { p.Required = map[string]string{"a b": "x"} }, false},
		{"login claim with a control byte", func(p *OIDCPolicy) { p.LoginClaim = "a\x00b" }, false},
		{"email-local with one domain", func(p *OIDCPolicy) {
			p.LoginClaim, p.AllowedDomains = LoginClaimEmailLocal, []string{"example.org"}
		}, true},
		{"email-local with no domain", func(p *OIDCPolicy) { p.LoginClaim = LoginClaimEmailLocal }, false},
		{"email-local with two domains", func(p *OIDCPolicy) {
			p.LoginClaim, p.AllowedDomains = LoginClaimEmailLocal, []string{"example.org", "example.net"}
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mutate(&p)
			err := p.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("Validate = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && (strings.Contains(err.Error(), "alice smith") || strings.Contains(err.Error(), "tenant")) {
				t.Errorf("the error repeats a value: %v", err)
			}
		})
	}
}

func TestOIDCPolicy_Login(t *testing.T) {
	p := OIDCPolicy{AllowedUsers: []string{"alice"}}
	tests := []struct {
		name   string
		claims map[string]any
		want   string
		claim  string
		value  string
	}{
		{"valid", map[string]any{"preferred_username": "alice"}, "alice", "", ""},
		{"lowercased", map[string]any{"preferred_username": "Alice"}, "alice", "", ""},
		{"39 characters", map[string]any{"preferred_username": strings.Repeat("a", 39)}, strings.Repeat("a", 39), "", ""},
		{"an email", map[string]any{"preferred_username": "alice@example.org"}, "", "preferred_username", "alice@example.org"},
		{"a dot", map[string]any{"preferred_username": "Alice.Smith"}, "alice.smith", "", ""},
		{"a leading dot", map[string]any{"preferred_username": ".alice"}, "", "preferred_username", ".alice"},
		{"40 characters", map[string]any{"preferred_username": strings.Repeat("a", 40)}, "", "preferred_username", strings.Repeat("a", 40)},
		{"empty", map[string]any{"preferred_username": ""}, "", "preferred_username", ""},
		{"a number", map[string]any{"preferred_username": 42}, "", "preferred_username", ""},
		{"absent", map[string]any{"sub": "1"}, "", "preferred_username", ""},
		{"null", map[string]any{"preferred_username": nil}, "", "preferred_username", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Login(claimsOf(t, tc.claims))
			if tc.claim == "" {
				if err != nil || got != tc.want {
					t.Fatalf("Login = %q, %v, want %q", got, err, tc.want)
				}
				return
			}
			var lce *LoginClaimError
			if !errors.As(err, &lce) || !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("Login error = %v, want a *LoginClaimError wrapping ErrNotAllowed", err)
			}
			if lce.Claim != tc.claim || lce.Value != tc.value {
				t.Errorf("error = %+v, want claim %q value %q", lce, tc.claim, tc.value)
			}
			if tc.value != "" && strings.Contains(err.Error(), tc.value) {
				t.Errorf("Error() holds the value: %v", err)
			}
			if !strings.Contains(err.Error(), tc.claim) {
				t.Errorf("Error() does not name the claim: %v", err)
			}
		})
	}

	t.Run("another claim", func(t *testing.T) {
		q := OIDCPolicy{LoginClaim: "nickname"}
		got, err := q.Login(claimsOf(t, map[string]any{"nickname": "Bob", "preferred_username": "alice"}))
		if err != nil || got != "bob" {
			t.Fatalf("Login = %q, %v", got, err)
		}
	})
}

func TestOIDCPolicy_LoginEmailLocal(t *testing.T) {
	p := OIDCPolicy{LoginClaim: LoginClaimEmailLocal, AllowedDomains: []string{"example.org"}}
	tests := []struct {
		name   string
		claims map[string]any
		want   string
	}{
		{"verified", map[string]any{"email": "alice@example.org", "email_verified": true}, "alice"},
		{"upper-case address", map[string]any{"email": "Alice@EXAMPLE.org", "email_verified": true}, "alice"},
		{"not verified", map[string]any{"email": "alice@example.org", "email_verified": false}, ""},
		{"verified as a string", map[string]any{"email": "alice@example.org", "email_verified": "true"}, ""},
		{"verification absent", map[string]any{"email": "alice@example.org"}, ""},
		{"another domain", map[string]any{"email": "alice@example.net", "email_verified": true}, ""},
		{"a subdomain", map[string]any{"email": "alice@sub.example.org", "email_verified": true}, ""},
		{"a dot in the local part", map[string]any{"email": "alice.smith@example.org", "email_verified": true}, "alice.smith"},
		{"a plus in the local part", map[string]any{"email": "alice+bus@example.org", "email_verified": true}, ""},
		{"two at signs", map[string]any{"email": "alice@evil.example@example.org", "email_verified": true}, ""},
		{"no email", map[string]any{"email_verified": true}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Login(claimsOf(t, tc.claims))
			if tc.want == "" {
				var lce *LoginClaimError
				if !errors.As(err, &lce) || lce.Claim != "email" {
					t.Fatalf("Login = %q, %v, want a refusal naming email", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Login = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestOIDCPolicy_Admit(t *testing.T) {
	full := OIDCPolicy{
		AllowedUsers:   []string{"alice", "dave"},
		DeniedUsers:    []string{"mallory", "dave"},
		AllowedGroups:  []string{"ops", "eng"},
		AllowedDomains: []string{"example.org", "example.net"},
	}
	tests := []struct {
		name   string
		policy OIDCPolicy
		login  string
		claims map[string]any
		via    string
	}{
		{"allowed user", full, "alice", nil, ViaUser},
		{"allowed user beats a group", full, "alice", map[string]any{"groups": []string{"eng"}}, ViaUser},
		{"denied beats allowed", full, "dave", nil, ""},
		{"denied beats a group", full, "mallory", map[string]any{"groups": []string{"eng"}}, ""},
		{"a group", full, "carol", map[string]any{"groups": []string{"eng"}}, "group:eng"},
		{"the policy's group order wins", full, "carol", map[string]any{"groups": []string{"eng", "ops"}}, "group:ops"},
		{"a group is case sensitive", full, "carol", map[string]any{"groups": []string{"ENG"}}, ""},
		{"one group as a string", full, "carol", map[string]any{"groups": "eng"}, "group:eng"},
		{"groups absent", full, "carol", map[string]any{}, ""},
		{"groups of numbers", full, "carol", map[string]any{"groups": []int{1, 2}}, ""},
		{"groups a number", full, "carol", map[string]any{"groups": 7}, ""},
		{"group beats domain", full, "carol", map[string]any{
			"groups": []string{"eng"}, "email": "carol@example.org", "email_verified": true,
		}, "group:eng"},
		{"a verified domain", full, "carol", map[string]any{"email": "carol@example.net", "email_verified": true}, "domain:example.net"},
		{"upper-case email", full, "carol", map[string]any{"email": "Carol@EXAMPLE.ORG", "email_verified": true}, "domain:example.org"},
		{"email not verified", full, "carol", map[string]any{"email": "carol@example.org", "email_verified": false}, ""},
		{"email_verified as a string", full, "carol", map[string]any{"email": "carol@example.org", "email_verified": "true"}, ""},
		{"email_verified absent", full, "carol", map[string]any{"email": "carol@example.org"}, ""},
		{"email absent", full, "carol", map[string]any{"email_verified": true}, ""},
		{"a subdomain", full, "carol", map[string]any{"email": "carol@sub.example.org", "email_verified": true}, ""},
		{"a suffix lookalike", full, "carol", map[string]any{"email": "carol@evilexample.org", "email_verified": true}, ""},
		{"two at signs", full, "carol", map[string]any{"email": "carol@evil.example@example.org", "email_verified": true}, ""},
		{"nothing", full, "carol", map[string]any{"sub": "1"}, ""},
		{
			"another groups claim",
			OIDCPolicy{AllowedGroups: []string{"eng"}, GroupsClaim: "roles"},
			"carol",
			map[string]any{"roles": []string{"eng"}, "groups": []string{"x"}},
			"group:eng",
		},
		{
			"the default groups claim is not read when another is set",
			OIDCPolicy{AllowedGroups: []string{"eng"}, GroupsClaim: "roles"},
			"carol",
			map[string]any{"groups": []string{"eng"}},
			"",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			via, err := tc.policy.Admit(tc.login, claimsOf(t, tc.claims))
			if tc.via == "" {
				if !errors.Is(err, ErrNotAllowed) {
					t.Fatalf("Admit = %q, %v, want ErrNotAllowed", via, err)
				}
				return
			}
			if err != nil || via != tc.via {
				t.Fatalf("Admit = %q, %v, want %q", via, err, tc.via)
			}
		})
	}
}

func TestOIDCPolicy_AdmitPins(t *testing.T) {
	p := OIDCPolicy{AllowedUsers: []string{"alice"}, Required: map[string]string{"tid": "tenant-1", "hd": "example.org"}}
	tests := []struct {
		name   string
		claims map[string]any
		ok     bool
	}{
		{"both equal", map[string]any{"tid": "tenant-1", "hd": "example.org"}, true},
		{"one different", map[string]any{"tid": "tenant-2", "hd": "example.org"}, false},
		{"one absent", map[string]any{"tid": "tenant-1"}, false},
		{"both absent", map[string]any{}, false},
		{"not a string", map[string]any{"tid": 1, "hd": "example.org"}, false},
		{"a prefix", map[string]any{"tid": "tenant-10", "hd": "example.org"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Admit("alice", claimsOf(t, tc.claims))
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrNotAllowed)) {
				t.Fatalf("Admit = %v, want ok=%v", err, tc.ok)
			}
		})
	}
	t.Run("a pin guards a domain admission too", func(t *testing.T) {
		q := OIDCPolicy{AllowedDomains: []string{"example.org"}, Required: map[string]string{"tid": "tenant-1"}}
		claims := map[string]any{"email": "carol@example.org", "email_verified": true, "tid": "tenant-2"}
		if _, err := q.Admit("carol", claimsOf(t, claims)); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("Admit = %v", err)
		}
		claims["tid"] = "tenant-1"
		if via, err := q.Admit("carol", claimsOf(t, claims)); err != nil || via != "domain:example.org" {
			t.Fatalf("Admit = %q, %v", via, err)
		}
	})
}

func TestOIDCPolicy_Check(t *testing.T) {
	p := OIDCPolicy{
		AllowedUsers:   []string{"alice"},
		DeniedUsers:    []string{"mallory"},
		AllowedGroups:  []string{"eng"},
		AllowedDomains: []string{"example.org"},
	}
	tests := []struct {
		name string
		id   Identity
		ok   bool
	}{
		{"allowed user", Identity{Login: "alice", Via: ViaUser}, true},
		{"allowed user whose via is stale", Identity{Login: "alice", Via: "group:gone"}, true},
		{"denied beats the via", Identity{Login: "mallory", Via: "group:eng"}, false},
		{"allowed group", Identity{Login: "carol", Via: "group:eng"}, true},
		{"group no longer allowed", Identity{Login: "carol", Via: "group:ops"}, false},
		{"group is case sensitive", Identity{Login: "carol", Via: "group:ENG"}, false},
		{"allowed domain", Identity{Login: "carol", Via: "domain:example.org"}, true},
		{"domain no longer allowed", Identity{Login: "carol", Via: "domain:example.net"}, false},
		{"org via", Identity{Login: "carol", Via: "org:eng"}, false},
		{"user via but no longer allowed", Identity{Login: "carol", Via: ViaUser}, false},
		{"empty via", Identity{Login: "carol"}, false},
		{"empty group", Identity{Login: "carol", Via: "group:"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Check(tc.id)
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrNotAllowed)) {
				t.Fatalf("Check = %v, want ok=%v", err, tc.ok)
			}
		})
	}

	t.Run("after the lists change", func(t *testing.T) {
		id := Identity{Login: "carol", Via: "group:eng"}
		if err := p.Check(id); err != nil {
			t.Fatal(err)
		}
		changed := p
		changed.AllowedGroups = []string{"ops"}
		if err := changed.Check(id); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Check after the group was removed = %v", err)
		}
		changed = p
		changed.DeniedUsers = []string{"carol"}
		if err := changed.Check(id); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Check after a deny = %v", err)
		}
		changed.DeniedUsers = nil
		if err := changed.Check(id); err != nil {
			t.Errorf("Check after the deny lifted = %v", err)
		}
	})
}

// TestOIDCPolicy_RecheckGroupsClaim: the result says whether the groups claim
// was there, and whether its absence alone keeps the policy from refusing.
func TestOIDCPolicy_RecheckGroupsClaim(t *testing.T) {
	groups := OIDCPolicy{AllowedGroups: []string{"eng"}, GroupsClaim: "roles"}
	both := OIDCPolicy{AllowedUsers: []string{"alice"}, AllowedGroups: []string{"eng"}, AllowedDomains: []string{"example.org"}}
	pinned := OIDCPolicy{AllowedGroups: []string{"eng"}, Required: map[string]string{"tid": "1"}}
	domains := OIDCPolicy{AllowedDomains: []string{"example.org"}}
	for _, tc := range []struct {
		name        string
		policy      OIDCPolicy
		login       string
		claims      map[string]any
		want        RefreshVerdict
		sent, lacks string
	}{
		{"held", groups, "carol", map[string]any{"roles": []string{"eng"}}, Confirmed, "roles", ""},
		{"empty", groups, "carol", map[string]any{"roles": []string{}}, Revoke, "roles", ""},
		{"absent", groups, "carol", map[string]any{"groups": []string{"eng"}}, Undecided, "", "roles"},
		{"null", groups, "carol", map[string]any{"roles": nil}, Undecided, "", "roles"},
		{"a reference", groups, "carol", map[string]any{"_claim_names": map[string]any{"roles": "s"}}, Undecided, "", ""},
		{"a reference to another claim", groups, "carol", map[string]any{"_claim_names": map[string]any{"x": "s"}}, Undecided, "", "roles"},
		{"references of no known shape", groups, "carol", map[string]any{"_claim_names": "roles"}, Undecided, "", ""},
		{"an allowed user", both, "alice", map[string]any{"groups": []string{"eng"}}, Confirmed, "groups", ""},
		{"absent, and the email too", both, "carol", map[string]any{}, Undecided, "", ""},
		{
			"absent, the email of another domain", both, "carol",
			map[string]any{"email": "carol@example.net", "email_verified": true},
			Undecided, "", "groups",
		},
		{"absent, and a pin too", pinned, "carol", map[string]any{}, Undecided, "", ""},
		{"no groups allowed", domains, "carol", map[string]any{"groups": []string{"eng"}}, Undecided, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := tc.policy.Recheck(Identity{Login: tc.login}, claimsOf(t, tc.claims))
			if res.Verdict != tc.want || res.SentGroups != tc.sent || res.LacksGroups != tc.lacks {
				t.Errorf("result %+v, want verdict %v, sent %q, lacks %q", res, tc.want, tc.sent, tc.lacks)
			}
		})
	}
}

func TestOIDCPolicy_Recheck(t *testing.T) {
	p := OIDCPolicy{
		AllowedUsers:   []string{"alice"},
		DeniedUsers:    []string{"dave"},
		AllowedGroups:  []string{"ops", "eng"},
		AllowedDomains: []string{"example.org"},
		Required:       map[string]string{"tid": "tenant-1"},
	}
	// groupsOnly allows no domain, so absent email claims matter nothing.
	groupsOnly := OIDCPolicy{AllowedGroups: []string{"ops", "eng"}, Required: map[string]string{"tid": "tenant-1"}}
	// emailLocal takes the login from the verified email; carol was admitted
	// by her domain, and alice is also an allowed user.
	emailLocal := OIDCPolicy{AllowedUsers: []string{"alice"}, AllowedDomains: []string{"example.org"}, LoginClaim: LoginClaimEmailLocal}
	byDomain := Identity{Login: "carol", Via: "domain:example.org"}
	email := func(address string, verified any) map[string]any {
		m := map[string]any{"email": address}
		if verified != nil {
			m["email_verified"] = verified
		}
		return m
	}
	group := func(g ...string) map[string]any {
		if g == nil {
			g = []string{}
		}
		return map[string]any{"preferred_username": "carol", "tid": "tenant-1", "groups": g}
	}
	tests := []struct {
		name    string
		policy  OIDCPolicy
		id      Identity
		claims  map[string]any
		want    RefreshVerdict
		reason  string
		wantVia string
	}{
		{"still in the group", p, Identity{Login: "carol", Via: "group:eng"}, group("eng"), Confirmed, "", "group:eng"},
		{"moved between allowed groups", p, Identity{Login: "carol", Via: "group:eng"}, group("ops"), Confirmed, "", "group:ops"},
		{"left every group", groupsOnly, Identity{Login: "carol", Via: "group:eng"}, group("sales"), Revoke, ReasonPolicyDenied, ""},
		{"groups empty", groupsOnly, Identity{Login: "carol", Via: "group:eng"}, group(), Revoke, ReasonPolicyDenied, ""},
		{
			"groups absent decides nothing", groupsOnly,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "carol", "tid": "tenant-1"},
			Undecided, "", "",
		},
		{
			"groups of numbers hold nothing", groupsOnly,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "carol", "tid": "tenant-1", "groups": []int{1}},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"another login", p,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "erin", "tid": "tenant-1", "groups": []string{"eng"}},
			Revoke, ReasonAccountChanged, "",
		},
		{
			"login claim absent decides nothing about the name", p,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"tid": "tenant-1", "groups": []string{"eng"}},
			Confirmed, "", "group:eng",
		},
		{
			"login claim no valid login decides nothing about the name", p,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "a@b", "tid": "tenant-1", "groups": []string{"eng"}},
			Confirmed, "", "group:eng",
		},
		{
			"pin different", p,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "carol", "tid": "tenant-2", "groups": []string{"eng"}},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"pin absent", p,
			Identity{Login: "carol", Via: "group:eng"},
			map[string]any{"preferred_username": "carol", "groups": []string{"eng"}},
			Undecided, "", "",
		},
		{
			"pin different beats pin absent",
			OIDCPolicy{AllowedUsers: []string{"alice"}, Required: map[string]string{"a": "1", "b": "2"}},
			Identity{Login: "alice", Via: ViaUser},
			map[string]any{"a": "9"},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"allowed user needs no claim but the pins", p,
			Identity{Login: "alice", Via: ViaUser},
			map[string]any{"tid": "tenant-1"},
			Confirmed, "", ViaUser,
		},
		{
			"denied user is not revoked", p,
			Identity{Login: "dave", Via: "group:eng"},
			map[string]any{"preferred_username": "dave", "tid": "tenant-1", "groups": []string{"eng"}},
			Confirmed, "", "group:eng",
		},
		{
			"domain still verified", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			map[string]any{"tid": "tenant-1", "groups": []string{}, "email": "carol@example.org", "email_verified": true},
			Confirmed, "", "domain:example.org",
		},
		{
			"domain no longer verified", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			map[string]any{"tid": "tenant-1", "groups": []string{}, "email": "carol@example.org", "email_verified": false},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"email moved to another domain", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			map[string]any{"tid": "tenant-1", "groups": []string{}, "email": "carol@example.net", "email_verified": true},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"email absent decides nothing", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			map[string]any{"tid": "tenant-1", "groups": []string{}},
			Undecided, "", "",
		},
		{
			"verification absent decides nothing", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			map[string]any{"tid": "tenant-1", "groups": []string{}, "email": "carol@example.org"},
			Undecided, "", "",
		},
		{
			"a group admits though the email is absent", p,
			Identity{Login: "carol", Via: "domain:example.org"},
			group("eng"), Confirmed, "", "group:eng",
		},
		{
			"only users allowed and absent claims",
			OIDCPolicy{AllowedUsers: []string{"alice"}},
			Identity{Login: "carol", Via: ViaUser},
			map[string]any{},
			Revoke, ReasonPolicyDenied, "",
		},
		{
			"email-local: the same local part", emailLocal, byDomain,
			email("carol@example.org", true), Confirmed, "", "domain:example.org",
		},
		{
			"email-local: the case of the local part is no change", emailLocal, byDomain,
			email("Carol@EXAMPLE.org", true), Confirmed, "", "domain:example.org",
		},
		{
			"email-local: another local part", emailLocal, byDomain,
			email("erin@example.org", true), Revoke, ReasonAccountChanged, "",
		},
		{
			"email-local: another local part of an allowed user", emailLocal,
			Identity{Login: "alice", Via: ViaUser},
			email("erin@example.org", true), Revoke, ReasonAccountChanged, "",
		},
		// An unverified address names no login, so it is no rename; the
		// domain rule then decides on its own.
		{
			"email-local: not verified", emailLocal, byDomain,
			email("carol@example.org", false), Revoke, ReasonPolicyDenied, "",
		},
		{
			"email-local: another local part, not verified", emailLocal, byDomain,
			email("erin@example.org", false), Revoke, ReasonPolicyDenied, "",
		},
		{
			"email-local: verified as a string", emailLocal, byDomain,
			email("carol@example.org", "true"), Revoke, ReasonPolicyDenied, "",
		},
		{
			"email-local: verification absent decides nothing", emailLocal, byDomain,
			email("carol@example.org", nil), Undecided, "", "",
		},
		{
			"email-local: email absent decides nothing", emailLocal, byDomain,
			map[string]any{"email_verified": true},
			Undecided, "", "",
		},
		{
			"email-local: no email claim at all decides nothing", emailLocal, byDomain,
			map[string]any{},
			Undecided, "", "",
		},
		{
			"email-local: moved to another domain", emailLocal, byDomain,
			email("carol@example.net", true), Revoke, ReasonPolicyDenied, "",
		},
		// An allowed user needs no domain: an address that names no login
		// leaves the account confirmed.
		{
			"email-local: an allowed user whose address is not verified", emailLocal,
			Identity{Login: "alice", Via: ViaUser},
			email("alice@example.org", false), Confirmed, "", ViaUser,
		},
		{
			"email-local: an allowed user moved to another domain", emailLocal,
			Identity{Login: "alice", Via: ViaUser},
			email("alice@example.net", true), Confirmed, "", ViaUser,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.policy.Recheck(tc.id, claimsOf(t, tc.claims))
			if got.Verdict != tc.want || got.Reason != tc.reason || got.Via != tc.wantVia {
				t.Fatalf("Recheck = %+v, want verdict %v reason %q via %q", got, tc.want, tc.reason, tc.wantVia)
			}
			if got.Verdict == Undecided && got.Err == nil {
				t.Error("an undecided result carries no reason")
			}
		})
	}
}
