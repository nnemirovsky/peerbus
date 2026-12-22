package oidc

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestParseAuthParams(t *testing.T) {
	got, err := ParseAuthParams("access_type=offline&hd=example.org&resource=a&resource=b&flag=")
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{"access_type": {"offline"}, "hd": {"example.org"}, "resource": {"a", "b"}, "flag": {""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if v, err := ParseAuthParams(""); v != nil || err != nil {
		t.Errorf("empty = %v, %v", v, err)
	}
}

func TestParseAuthParamsRefusals(t *testing.T) {
	const marker = "SECRETVALUE"
	for name, in := range map[string]string{
		"response_type":    "response_type=token",
		"client_id":        "client_id=x",
		"redirect_uri":     "redirect_uri=https://a.example",
		"scope":            "scope=admin",
		"state":            "state=" + marker,
		"nonce":            "nonce=" + marker,
		"code_challenge":   "code_challenge=" + marker,
		"challenge method": "code_challenge_method=plain",
		"response_mode":    "response_mode=form_post",
		"request":          "request=" + marker,
		"request_uri":      "request_uri=https://a.example",
		"upper case":       "State=" + marker,
		"mixed with ok":    "hd=example.org&state=" + marker,
		"semicolon":        "a=b;c=d",
		"bad escape":       "a=%zz" + marker,
		"empty name":       "=" + marker,
		"only separators":  "&&",
		"control in name":  "a%01b=" + marker,
		"invalid utf-8":    "a=\xff" + marker,
		"too long":         "a=" + strings.Repeat("b", MaxAuthParamsBytes),
	} {
		_, err := ParseAuthParams(in)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "%zz") {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
	if _, err := ParseAuthParams("State=x"); err == nil || !strings.Contains(err.Error(), "state") {
		t.Errorf("the error should name the reserved parameter in its own spelling: %v", err)
	}
}

func TestScopes(t *testing.T) {
	for _, tt := range []struct {
		name    string
		extra   []string
		offline bool
		want    string
	}{
		{"none", nil, false, "openid"},
		{"defaults", []string{"profile", "email"}, false, "openid profile email"},
		{"offline", []string{"profile", "email"}, true, "openid profile email offline_access"},
		{"openid repeated", []string{"openid", "profile"}, false, "openid profile"},
		{"offline already there", []string{"offline_access", "email"}, true, "openid offline_access email"},
		{"offline in the list but not asked", []string{"offline_access"}, false, "openid offline_access"},
		{"repeats", []string{"email", "email"}, false, "openid email"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(Scopes(tt.extra, tt.offline), " "); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseScopes(t *testing.T) {
	got, err := ParseScopes(" profile, email ,,groups:read")
	if err != nil || !reflect.DeepEqual(got, []string{"profile", "email", "groups:read"}) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := ParseScopes(""); err != nil || got != nil {
		t.Errorf("empty = %v, %v", got, err)
	}
	for _, bad := range []string{"a b", "a\"b", `a\b`, "café", "a\x01", strings.Repeat("a", MaxScopeLen+1)} {
		if _, err := ParseScopes(bad); err == nil {
			t.Errorf("ParseScopes(%q) = nil", bad)
		}
	}
	if !ValidScopeToken(strings.Repeat("a", MaxScopeLen)) {
		t.Error("a scope of the longest length is refused")
	}
}

func TestConsentPrompt(t *testing.T) {
	for _, tt := range []struct {
		name    string
		offline bool
		params  url.Values
		want    bool
	}{
		{"offline, no params", true, nil, true},
		{"offline, other params", true, url.Values{"hd": {"example.org"}}, true},
		{"offline, prompt set", true, url.Values{"prompt": {"login"}}, false},
		{"offline, prompt set empty", true, url.Values{"prompt": {""}}, false},
		{"offline, Prompt set", true, url.Values{"Prompt": {"none"}}, false},
		{"not offline", false, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ConsentPrompt(tt.offline, tt.params); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
