package oauth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidCIMDClientID(t *testing.T) {
	cases := []struct {
		id string
		ok bool
	}{
		{"https://client.example/oauth/metadata.json", true},
		{"https://client.example/client.json", true},
		{"https://client.example/", true},
		{"https://client.example/a:b@c", true},
		{"https://@client.example/a", false},
		{"https://client.example?a=1", false},
		{"https://client.example#/a", false},
		{"https://client.example:443/client.json", false},
		{"https://client.example:8443/client.json", false},
		{"https://client.example:/client.json", false},
		{"https://client.example", false},
		{"https://client.example/a/../b", false},
		{"https://client.example/a/./b", false},
		{"https://client.example/./x", false},
		{"https://client.example/a/..", false},
		{"https://client.example/a/%2e%2e/b", false},
		{"https://client.example/a/%2E/b", false},
		{"https://client.example/a/.%2e/b", false},
		{"https://client.example/a?x=1", false},
		{"https://client.example/a?", false},
		{"https://client.example/a#f", false},
		{"https://user@client.example/a", false},
		{"https://user:pw@client.example/a", false},
		{"http://client.example/a", false},
		{"HTTPS://client.example/a", false},
		{"https:///a", false},
		{"https://[::1]/a", false},
		{"https://client.example/a b", false},
		{"https://client.example/a'b", false},
		{"https://client.example/é", false},
		{"https://client.example/" + strings.Repeat("a", MaxClientIDBytes-len("https://client.example/")), true},
		{"https://client.example/" + strings.Repeat("a", MaxClientIDBytes-len("https://client.example/")+1), false},
		{"pbcl_abc", false},
		{"", false},
	}
	for _, c := range cases {
		if got := ValidCIMDClientID(c.id); got != c.ok {
			t.Errorf("ValidCIMDClientID(%q) = %v, want %v", c.id, got, c.ok)
		}
	}
}

func TestParseClientDocument(t *testing.T) {
	const id = "https://client.example/meta.json"
	const good = `"client_name":"Example Client","redirect_uris":["http://localhost:8080/cb","https://client.example/cb"]`
	cases := []struct {
		name, body string
		err        error
	}{
		{"minimal", `{"client_id":"` + id + `",` + good + `}`, nil},
		{"with the auth method none", `{"client_id":"` + id + `",` + good + `,"token_endpoint_auth_method":"none","grant_types":["authorization_code"],"extra":{"a":1}}`, nil},
		{"a null auth method", `{"client_id":"` + id + `",` + good + `,"token_endpoint_auth_method":null}`, nil},
		{"client_id differs by one byte", `{"client_id":"` + id + `x",` + good + `}`, ErrDocumentClientID},
		{"client_id differs in case", `{"client_id":"https://Client.example/meta.json",` + good + `}`, ErrDocumentClientID},
		{"client_id missing", `{` + good + `}`, ErrDocumentClientID},
		{"client_id a number", `{"client_id":1,` + good + `}`, ErrDocumentClientID},
		{"client_name missing", `{"client_id":"` + id + `","redirect_uris":["https://client.example/cb"]}`, ErrDocumentName},
		{"client_name empty", `{"client_id":"` + id + `","client_name":"","redirect_uris":["https://client.example/cb"]}`, ErrDocumentName},
		{"client_name with an invalid byte", `{"client_id":"` + id + `","client_name":"a` + "\xff" + `b","redirect_uris":["https://client.example/cb"]}`, ErrDocumentSyntax},
		{"client_name with a lone surrogate escape", `{"client_id":"` + id + `","client_name":"a\udc00b","redirect_uris":["https://client.example/cb"]}`, ErrDocumentName},
		{"client_name with U+202E", `{"client_id":"` + id + `","client_name":"a\u202eb","redirect_uris":["https://client.example/cb"]}`, ErrDocumentName},
		{"client_name too long", `{"client_id":"` + id + `","client_name":"` + strings.Repeat("a", 101) + `","redirect_uris":["https://client.example/cb"]}`, ErrDocumentName},
		{"private_key_jwt", `{"client_id":"` + id + `",` + good + `,"token_endpoint_auth_method":"private_key_jwt"}`, ErrDocumentAuthMethod},
		{"client_secret_basic", `{"client_id":"` + id + `",` + good + `,"token_endpoint_auth_method":"client_secret_basic"}`, ErrDocumentAuthMethod},
		{"an auth method that is no string", `{"client_id":"` + id + `",` + good + `,"token_endpoint_auth_method":1}`, ErrDocumentAuthMethod},
		{"no redirect_uris", `{"client_id":"` + id + `","client_name":"x"}`, ErrDocumentRedirects},
		{"empty redirect_uris", `{"client_id":"` + id + `","client_name":"x","redirect_uris":[]}`, ErrDocumentRedirects},
		{"a bad redirect", `{"client_id":"` + id + `","client_name":"x","redirect_uris":["javascript:alert(1)"]}`, ErrDocumentRedirects},
		{"a http non-loopback redirect", `{"client_id":"` + id + `","client_name":"x","redirect_uris":["http://client.example/cb"]}`, ErrDocumentRedirects},
		{"a reserved query", `{"client_id":"` + id + `","client_name":"x","redirect_uris":["https://client.example/cb?state=1"]}`, ErrDocumentRedirects},
		{"redirect_uris a string", `{"client_id":"` + id + `","client_name":"x","redirect_uris":"https://client.example/cb"}`, ErrDocumentRedirects},
		{"an array", `[]`, ErrDocumentSyntax},
		{"null", `null`, ErrDocumentSyntax},
		{"a string", `"x"`, ErrDocumentSyntax},
		{"not JSON", `<html>`, ErrDocumentSyntax},
		{"trailing data", `{"client_id":"` + id + `",` + good + `}{}`, ErrDocumentSyntax},
		{"empty", ``, ErrDocumentSyntax},
		{"too large", `{"client_id":"` + id + `",` + good + `,"x":"` + strings.Repeat("a", MaxDocumentBytes) + `"}`, ErrDocumentSize},
	}
	for _, c := range cases {
		doc, err := ParseClientDocument(id, []byte(c.body))
		if !errors.Is(err, c.err) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.err)
			continue
		}
		if err != nil && doc.ClientID != "" {
			t.Errorf("%s: a refused document returned %+v", c.name, doc)
		}
	}
	doc, err := ParseClientDocument(id, []byte(`{"client_id":"`+id+`",`+good+`}`))
	if err != nil || doc.ClientID != id || doc.ClientName != "Example Client" ||
		len(doc.RedirectURIs) != 2 || doc.RedirectURIs[0] != "http://localhost:8080/cb" || doc.RedirectURIs[1] != "https://client.example/cb" {
		t.Errorf("ParseClientDocument = %+v, %v", doc, err)
	}
	// A document of exactly 16 KiB is read.
	pad := MaxDocumentBytes - len(`{"client_id":"`+id+`",`+good+`,"x":""}`)
	if _, err := ParseClientDocument(id, []byte(`{"client_id":"`+id+`",`+good+`,"x":"`+strings.Repeat("a", pad)+`"}`)); err != nil {
		t.Errorf("a document of 16 KiB: %v", err)
	}
}

func TestCacheLifetime(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"", time.Hour},
		{"public", time.Hour},
		{"max-age=600", 10 * time.Minute},
		{"public, max-age=7200", 2 * time.Hour},
		{"MAX-AGE=7200", 2 * time.Hour},
		{"max-age = 7200", 2 * time.Hour},
		{`max-age="7200"`, 2 * time.Hour},
		{"max-age=0", 5 * time.Minute},
		{"max-age=299", 5 * time.Minute},
		{"max-age=300", 5 * time.Minute},
		{"max-age=301", 301 * time.Second},
		{"max-age=86400", 24 * time.Hour},
		{"max-age=86401", 24 * time.Hour},
		{"max-age=99999999999999999999", time.Hour},
		{"max-age=9223372036854775807", 24 * time.Hour},
		{"max-age=-5", time.Hour},
		{"max-age=abc", time.Hour},
		{"max-age=", time.Hour},
		{"no-store", 5 * time.Minute},
		{"no-store, max-age=86400", 5 * time.Minute},
		{"max-age=86400, no-store", 5 * time.Minute},
		{"no-cache", 5 * time.Minute},
		{"s-maxage=60, max-age=1800", 30 * time.Minute},
	}
	for _, c := range cases {
		if got := CacheLifetime(c.header); got != c.want {
			t.Errorf("CacheLifetime(%q) = %v, want %v", c.header, got, c.want)
		}
	}
}
