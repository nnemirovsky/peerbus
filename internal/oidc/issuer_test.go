package oidc

import (
	"strings"
	"testing"
)

func TestValidIssuer(t *testing.T) {
	good := []string{
		"https://idp.example",
		"https://idp.example/",
		"https://idp.example/realms/main",
		"https://idp.example:8443/tenant/v2.0",
		"http://127.0.0.1:9000",
		"http://localhost:9000/dex",
		"http://[::1]:9000",
	}
	for _, in := range good {
		if err := ValidIssuer(in); err != nil {
			t.Errorf("ValidIssuer(%q) = %v, want nil", in, err)
		}
	}
	bad := map[string]string{
		"empty":         "",
		"relative":      "idp.example",
		"ftp":           "ftp://idp.example",
		"http remote":   "http://idp.example",
		"query":         "https://idp.example/?a=b",
		"empty query":   "https://idp.example/?",
		"fragment":      "https://idp.example/#a",
		"user info":     "https://alice@idp.example",
		"space":         "https://idp.example/a b",
		"control":       "https://idp.example/a\x01b",
		"del":           "https://idp.example/a\x7fb",
		"no host":       "https:///path",
		"empty port":    "https://idp.example:",
		"port zero":     "https://idp.example:0",
		"port too big":  "https://idp.example:99999",
		"too long":      "https://idp.example/" + strings.Repeat("a", MaxIssuerLen),
		"opaque":        "https:idp.example",
		"mixed host":    "http://127.0.0.1.example",
		"bad escape":    "https://idp.example/%zz",
		"newline":       "https://idp.example\n",
		"scheme upcase": "HTTP://idp.example",
	}
	for name, in := range bad {
		err := ValidIssuer(in)
		if err == nil {
			t.Errorf("%s: ValidIssuer(%q) = nil, want error", name, in)
			continue
		}
		if in != "" && strings.Contains(err.Error(), in) {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
}

func TestDiscoveryURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://idp.example":              "https://idp.example/.well-known/openid-configuration",
		"https://idp.example/":             "https://idp.example/.well-known/openid-configuration",
		"https://idp.example/realms/main":  "https://idp.example/realms/main/.well-known/openid-configuration",
		"https://idp.example/realms/main/": "https://idp.example/realms/main/.well-known/openid-configuration",
	} {
		if got := DiscoveryURL(in); got != want {
			t.Errorf("DiscoveryURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		issuer   string
		ok       bool
	}{
		{"https", "https://idp.example/authorize", testIssuer, true},
		{"https with query", "https://idp.example/authorize?tenant=a", testIssuer, true},
		{"other host", "https://login.other.example/token", testIssuer, true},
		{"http for an https issuer", "http://127.0.0.1:9000/token", testIssuer, false},
		{"http remote for an http issuer", "http://idp.example/token", "http://127.0.0.1:9000", false},
		{"http loopback for an http issuer", "http://127.0.0.1:9000/token", "http://127.0.0.1:9000", true},
		{"https for an http issuer", "https://idp.example/token", "http://127.0.0.1:9000", true},
		{"fragment", "https://idp.example/token#x", testIssuer, false},
		{"user info", "https://a:b@idp.example/token", testIssuer, false},
		{"relative", "/token", testIssuer, false},
		{"empty", "", testIssuer, false},
		{"space", "https://idp.example/to ken", testIssuer, false},
		{"javascript", "javascript:alert(1)", testIssuer, false},
		{"too long", "https://idp.example/" + strings.Repeat("a", 2048), testIssuer, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidEndpoint(tt.endpoint, tt.issuer)
			if (err == nil) != tt.ok {
				t.Errorf("ValidEndpoint(%q, %q) = %v, want ok=%v", tt.endpoint, tt.issuer, err, tt.ok)
			}
		})
	}
}
