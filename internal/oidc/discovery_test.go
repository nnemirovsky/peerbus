package oidc

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func readTestdata(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func parseDisc(t *testing.T, doc map[string]any, issuer string) (*Discovery, error) {
	t.Helper()
	return ParseDiscovery(mustJSON(t, doc), issuer)
}

func TestParseDiscoveryFull(t *testing.T) {
	d, err := parseDisc(t, readTestdata(t, "discovery-full.json"), testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if d.TokenEndpoint != "https://idp.example/token" || d.JWKSURI != "https://idp.example/keys" ||
		d.AuthorizationEndpoint != "https://idp.example/authorize" ||
		d.UserinfoEndpoint != "https://idp.example/userinfo" {
		t.Errorf("endpoints: %+v", d)
	}
	if !d.DeviceFlow() || !d.CodeFlowS256() || !d.IssParameter() || !d.OfflineAccess() || !d.ScopesListed() {
		t.Errorf("flags: device=%v s256=%v iss=%v offline=%v", d.DeviceFlow(), d.CodeFlowS256(), d.IssParameter(), d.OfflineAccess())
	}
	if got := strings.Join(d.SigningAlgs, ","); got != "ES256,RS256" {
		t.Errorf("SigningAlgs = %s, want the allowlist intersection ES256,RS256", got)
	}
	if got := d.AuthMethod(true); got != AuthBasic {
		t.Errorf("AuthMethod(true) = %v, want basic when both are listed", got)
	}
	if got := d.AuthMethod(false); got != AuthNone {
		t.Errorf("AuthMethod(false) = %v, want none", got)
	}
}

func TestParseDiscoveryMinimal(t *testing.T) {
	d, err := parseDisc(t, readTestdata(t, "discovery-minimal.json"), testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	if d.DeviceFlow() || !d.CodeFlowS256() || d.IssParameter() || !d.OfflineAccess() || d.ScopesListed() {
		t.Errorf("flags: device=%v s256=%v iss=%v offline=%v", d.DeviceFlow(), d.CodeFlowS256(), d.IssParameter(), d.OfflineAccess())
	}
	if d.AuthMethod(true) != AuthBasic {
		t.Error("an unlisted method is client_secret_basic")
	}
}

func TestParseDiscoveryIssuerForms(t *testing.T) {
	for _, issuer := range []string{
		"https://idp.example/realms/main",
		"https://idp.example/",
		"https://idp.example:8443/tenant/v2.0",
	} {
		doc := merge(readTestdata(t, "discovery-minimal.json"), map[string]any{"issuer": issuer})
		d, err := parseDisc(t, doc, issuer)
		if err != nil {
			t.Errorf("issuer %q: %v", issuer, err)
			continue
		}
		if d.Issuer != issuer {
			t.Errorf("Issuer = %q, want %q", d.Issuer, issuer)
		}
	}
}

func TestParseDiscoveryRefusals(t *testing.T) {
	base := readTestdata(t, "discovery-minimal.json")
	tests := []struct {
		name   string
		over   map[string]any
		member string
	}{
		{"issuer off by one byte", map[string]any{"issuer": testIssuer + "/"}, "issuer"},
		{"issuer case", map[string]any{"issuer": "https://IDP.example"}, "issuer"},
		{"issuer missing", map[string]any{"issuer": nil}, "issuer"},
		{"issuer not a string", map[string]any{"issuer": 7}, "issuer"},
		{"authorization_endpoint missing", map[string]any{"authorization_endpoint": nil}, "authorization_endpoint"},
		{"token_endpoint missing", map[string]any{"token_endpoint": nil}, "token_endpoint"},
		{"jwks_uri missing", map[string]any{"jwks_uri": nil}, "jwks_uri"},
		{"response_types_supported missing", map[string]any{"response_types_supported": nil}, "response_types_supported"},
		{"response_types_supported without code", map[string]any{"response_types_supported": []string{"id_token", "code id_token"}}, "response_types_supported"},
		{"subject_types_supported missing", map[string]any{"subject_types_supported": nil}, "subject_types_supported"},
		{"subject_types_supported empty", map[string]any{"subject_types_supported": []string{}}, "subject_types_supported"},
		{"algs missing", map[string]any{"id_token_signing_alg_values_supported": nil}, "id_token_signing_alg_values_supported"},
		{"no allowed algorithm", map[string]any{"id_token_signing_alg_values_supported": []string{"HS256", "RS384", "PS256", "none"}}, "id_token_signing_alg_values_supported"},
		{"http endpoint with an https issuer", map[string]any{"token_endpoint": "http://idp.example/token"}, "token_endpoint"},
		{"http loopback endpoint with an https issuer", map[string]any{"jwks_uri": "http://127.0.0.1/keys"}, "jwks_uri"},
		{"endpoint with a fragment", map[string]any{"authorization_endpoint": "https://idp.example/a#x"}, "authorization_endpoint"},
		{"endpoint with user info", map[string]any{"jwks_uri": "https://a@idp.example/keys"}, "jwks_uri"},
		{"endpoint not a string", map[string]any{"token_endpoint": []string{"x"}}, "token_endpoint"},
		{"device endpoint off https", map[string]any{"device_authorization_endpoint": "http://idp.example/d"}, "device_authorization_endpoint"},
		{"userinfo endpoint relative", map[string]any{"userinfo_endpoint": "/userinfo"}, "userinfo_endpoint"},
		{"scopes_supported not a list", map[string]any{"scopes_supported": "openid"}, "scopes_supported"},
		{"code_challenge_methods_supported with a number", map[string]any{"code_challenge_methods_supported": []any{"S256", 1}}, "code_challenge_methods_supported"},
		{"auth methods not a list", map[string]any{"token_endpoint_auth_methods_supported": 1}, "token_endpoint_auth_methods_supported"},
		{"iss parameter as a string", map[string]any{"authorization_response_iss_parameter_supported": "true"}, "authorization_response_iss_parameter_supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseDisc(t, merge(base, tt.over), testIssuer)
			var de *DiscoveryError
			if !asDiscoveryError(err, &de) {
				t.Fatalf("err = %v, want a *DiscoveryError", err)
			}
			if de.Member != tt.member {
				t.Errorf("Member = %q, want %q", de.Member, tt.member)
			}
			for _, v := range tt.over {
				if s, ok := v.(string); ok && s != "" && strings.Contains(err.Error(), s) {
					t.Errorf("the error quotes a value: %v", err)
				}
			}
		})
	}
}

func asDiscoveryError(err error, target **DiscoveryError) bool {
	return errors.As(err, target)
}

func TestParseDiscoveryHTTPLoopbackIssuer(t *testing.T) {
	issuer := "http://127.0.0.1:9000/idp"
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/auth",
		"token_endpoint":                        "http://127.0.0.1:9000/idp/token",
		"jwks_uri":                              "https://keys.example/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"EdDSA"},
	}
	d, err := parseDisc(t, doc, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.SigningAlgs) != 1 || d.SigningAlgs[0] != "EdDSA" {
		t.Errorf("SigningAlgs = %v", d.SigningAlgs)
	}
}

func TestParseDiscoveryBodies(t *testing.T) {
	valid := string(mustJSON(t, readTestdata(t, "discovery-minimal.json")))
	tests := map[string]string{
		"not json":         "{",
		"array":            "[]",
		"empty":            "",
		"repeated member":  strings.Replace(valid, `"issuer":"https://idp.example"`, `"issuer":"https://idp.example","issuer":"https://idp.example"`, 1),
		"invalid utf8":     strings.Replace(valid, `"public"`, "\"pub\xfflic\"", 1),
		"trailing data":    valid + "{}",
		"trailing garbage": valid + " x",
		"too large":        `{"x":"` + strings.Repeat("a", MaxDiscoveryBytes) + `"}`,
		"null":             "null",
	}
	if !strings.Contains(tests["repeated member"], `"issuer":"https://idp.example","issuer"`) {
		t.Fatal("test document did not take the repeated member")
	}
	for name, body := range tests {
		if _, err := ParseDiscovery([]byte(body), testIssuer); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseDiscovery([]byte(valid), testIssuer); err != nil {
		t.Errorf("the valid body: %v", err)
	}
}

func TestDiscoveryFlags(t *testing.T) {
	base := readTestdata(t, "discovery-minimal.json")
	tests := []struct {
		name      string
		over      map[string]any
		s256      bool
		offline   bool
		listed    bool
		authBasic ClientAuth
	}{
		{"methods without S256", map[string]any{"code_challenge_methods_supported": []string{"plain"}}, false, true, false, AuthBasic},
		{"methods empty", map[string]any{"code_challenge_methods_supported": []string{}}, false, true, false, AuthBasic},
		{"methods with S256", map[string]any{"code_challenge_methods_supported": []string{"S256"}}, true, true, false, AuthBasic},
		{"scopes without offline_access", map[string]any{"scopes_supported": []string{"openid", "profile"}}, true, false, true, AuthBasic},
		{"scopes empty", map[string]any{"scopes_supported": []string{}}, true, false, true, AuthBasic},
		{"post only", map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_post"}}, true, true, false, AuthPost},
		{"basic only", map[string]any{"token_endpoint_auth_methods_supported": []string{"client_secret_basic"}}, true, true, false, AuthBasic},
		{"neither", map[string]any{"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}}, true, true, false, AuthBasic},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := parseDisc(t, merge(base, tt.over), testIssuer)
			if err != nil {
				t.Fatal(err)
			}
			if d.CodeFlowS256() != tt.s256 || d.OfflineAccess() != tt.offline || d.ScopesListed() != tt.listed ||
				d.AuthMethod(true) != tt.authBasic {
				t.Errorf("s256=%v offline=%v listed=%v auth=%v", d.CodeFlowS256(), d.OfflineAccess(), d.ScopesListed(), d.AuthMethod(true))
			}
		})
	}
}
