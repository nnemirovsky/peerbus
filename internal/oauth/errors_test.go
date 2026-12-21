package oauth

import (
	"net/http"
	"net/url"
	"testing"
)

func TestNewErrorStatus(t *testing.T) {
	cases := map[string]int{
		CodeInvalidRequest:         http.StatusBadRequest,
		CodeInvalidGrant:           http.StatusBadRequest,
		CodeInvalidTarget:          http.StatusBadRequest,
		CodeInvalidClient:          http.StatusUnauthorized,
		CodeTemporarilyUnavailable: http.StatusTooManyRequests,
		CodeServerError:            http.StatusInternalServerError,
		CodeAccessDenied:           http.StatusForbidden,
	}
	for code, want := range cases {
		if got := NewError(code, "text").Status; got != want {
			t.Errorf("status of %s = %d, want %d", code, got, want)
		}
	}
}

func TestErrorTextAndValues(t *testing.T) {
	e := NewError(CodeInvalidScope, "scope is not a valid scope")
	if got := e.Error(); got != "oauth: invalid_scope: scope is not a valid scope" {
		t.Errorf("Error() = %q", got)
	}
	if got := NewError(CodeServerError, "").Error(); got != "oauth: server_error" {
		t.Errorf("Error() without a description = %q", got)
	}
	v := e.Values("a b&c", "https://broker.example")
	want := url.Values{
		"error":             {"invalid_scope"},
		"error_description": {"scope is not a valid scope"},
		"state":             {"a b&c"},
		"iss":               {"https://broker.example"},
	}
	if v.Encode() != want.Encode() {
		t.Errorf("Values = %v, want %v", v, want)
	}
	bare := NewError(CodeServerError, "").Values("", "")
	if len(bare) != 1 || bare.Get("error") != "server_error" {
		t.Errorf("Values without state, issuer and description = %v", bare)
	}
}

func TestValidDescription(t *testing.T) {
	for s, ok := range map[string]bool{
		"a fixed text.": true, "": true, `has "quote"`: false, `back\slash`: false, "tab\t": false, "é": false, "del\x7f": false,
	} {
		if got := ValidDescription(s); got != ok {
			t.Errorf("ValidDescription(%q) = %v, want %v", s, got, ok)
		}
	}
}

func TestAppendQuery(t *testing.T) {
	cases := []struct {
		name, uri string
		params    url.Values
		want      string
	}{
		{"no query", "https://client.example/cb", url.Values{"code": {"c1"}, "state": {"s"}}, "https://client.example/cb?code=c1&state=s"},
		{"a registered query stays first", "https://client.example/cb?tenant=a%20b&x=1", url.Values{"code": {"c1"}}, "https://client.example/cb?tenant=a%20b&x=1&code=c1"},
		{"state is escaped", "http://localhost:8080/cb", url.Values{"state": {"a b&c=d#e/f%"}}, "http://localhost:8080/cb?state=a+b%26c%3Dd%23e%2Ff%25"},
		{"an empty query", "https://client.example/cb?", url.Values{"code": {"c1"}}, "https://client.example/cb?code=c1"},
		{"no parameters", "https://client.example/cb?x=1", nil, "https://client.example/cb?x=1"},
		{"private-use scheme", "app.example:/cb", url.Values{"code": {"c1"}}, "app.example:/cb?code=c1"},
	}
	for _, c := range cases {
		got, err := AppendQuery(c.uri, c.params)
		if err != nil || got != c.want {
			t.Errorf("%s: AppendQuery = %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	// A value that no registered URI can hold: the error never quotes it.
	for _, bad := range []string{"relative/path", "https://client.example/cb#frag", "https://client.example/cb#", "%zz://x"} {
		if got, err := AppendQuery(bad, url.Values{"code": {"c1"}}); err == nil || got != "" {
			t.Errorf("AppendQuery(%q) = %q, %v; want an error", bad, got, err)
		} else if msg := err.Error(); len(msg) > 80 || msg != errBadURI.Error() {
			t.Errorf("error for %q is not the fixed text: %q", bad, msg)
		}
	}
}
