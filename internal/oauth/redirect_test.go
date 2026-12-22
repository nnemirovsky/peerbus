package oauth

import (
	"strings"
	"testing"
)

func TestValidateRedirectURI(t *testing.T) {
	long := "https://client.example/" + strings.Repeat("a", MaxRedirectURIBytes-len("https://client.example/"))
	cases := []struct {
		name, uri string
		ok        bool
	}{
		{"https any host", "https://client.example/cb", true},
		{"https with a port and a query", "https://client.example:8443/cb?tenant=a%20b", true},
		{"https upper-case host", "https://Client.Example/cb", true},
		{"http 127.0.0.1", "http://127.0.0.1:53682/callback", true},
		{"http ::1", "http://[::1]:53682/callback", true},
		{"http localhost", "http://localhost:53682/callback", true},
		{"http loopback without a port", "http://localhost/callback", true},
		{"http loopback without a path", "http://127.0.0.1:8080", true},
		{"exactly 512 bytes", long, true},
		{"513 bytes", long + "a", false},
		{"http other host", "http://client.example/cb", false},
		{"http private address", "http://10.0.0.1/cb", false},
		{"http 127.0.0.2", "http://127.0.0.2/cb", false},
		{"http upper-case LOCALHOST", "http://LOCALHOST/cb", false},
		{"private-use scheme", "com.example.app:/oauth2redirect", false},
		{"private-use scheme with authority", "com.example.app://cb", false},
		{"javascript", "javascript:alert(1)", false},
		{"data", "data:text/html,x", false},
		{"relative", "/cb", false},
		{"no scheme", "client.example/cb", false},
		{"empty", "", false},
		{"fragment", "https://client.example/cb#x", false},
		{"empty fragment", "https://client.example/cb#", false},
		{"user info", "https://user@client.example/cb", false},
		{"user info with a password", "https://user:pw@client.example/cb", false},
		{"no host", "https:///cb", false},
		{"no host with a port", "https://:8443/cb", false},
		{"empty port", "http://localhost:/cb", false},
		{"port zero", "http://localhost:0/cb", false},
		{"port too large", "http://localhost:65536/cb", false},
		{"port with a sign", "http://localhost:+80/cb", false},
		{"a space", "https://client.example/a b", false},
		{"an apostrophe", "https://client.example/a'b", false},
		{"a double quote", "https://client.example/a\"b", false},
		{"angle brackets", "https://client.example/<a>", false},
		{"a backslash", "https://client.example/a\\b", false},
		{"a caret, a backtick, braces and a bar", "https://client.example/^`{|}", false},
		{"raw non-ASCII", "https://client.example/é", false},
		{"a control character", "https://client.example/a\x01", false},
		{"a bad percent escape", "https://client.example/%zz", false},
		{"a truncated percent escape", "https://client.example/%4", false},
		{"percent-encoded octets", "https://client.example/a%20b%2Fc", true},
		{"registered query: state", "https://client.example/cb?state=x", false},
		{"registered query: code", "https://client.example/cb?a=1&code=x", false},
		{"registered query: iss", "https://client.example/cb?iss", false},
		{"registered query: error", "https://client.example/cb?error=x", false},
		{"registered query: error_description", "https://client.example/cb?error_description=x", false},
		{"registered query: error_uri", "https://client.example/cb?error_uri=x", false},
		{"registered query: an escaped name", "https://client.example/cb?%73tate=x", false},
		{"registered query: a semicolon separator", "https://client.example/cb?a=1;state=x", false},
		{"registered query: a harmless name", "https://client.example/cb?statement=x&codex=1", true},
	}
	for _, c := range cases {
		err := ValidateRedirectURI(c.uri)
		if (err == nil) != c.ok {
			t.Errorf("%s: ValidateRedirectURI(%q) = %v, want ok=%v", c.name, c.uri, err, c.ok)
		}
		if err != nil && strings.Contains(err.Error(), "client.example") {
			t.Errorf("%s: the error repeats the URI: %v", c.name, err)
		}
	}
}

func TestValidateRedirectURIs(t *testing.T) {
	uri := func(i int) string { return "https://client.example/cb" + strings.Repeat("a", i) }
	var sixteen, seventeen []string
	for i := 0; i < MaxRedirectURIs; i++ {
		sixteen = append(sixteen, uri(i))
	}
	seventeen = append(append(seventeen, sixteen...), uri(99))
	cases := []struct {
		name string
		uris []string
		ok   bool
	}{
		{"one", []string{uri(0)}, true},
		{"sixteen", sixteen, true},
		{"seventeen", seventeen, false},
		{"none", nil, false},
		{"an empty list", []string{}, false},
		{"one bad among good", []string{uri(0), "javascript:alert(1)"}, false},
	}
	for _, c := range cases {
		if err := ValidateRedirectURIs(c.uris); (err == nil) != c.ok {
			t.Errorf("%s: ValidateRedirectURIs = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestMatchRedirect(t *testing.T) {
	cases := []struct {
		name       string
		registered []string
		requested  string
		ok         bool
	}{
		{"exact https", []string{"https://client.example/cb"}, "https://client.example/cb", true},
		{"exact among several", []string{"https://a.example/cb", "https://client.example/cb"}, "https://client.example/cb", true},
		{"exact loopback with its port", []string{"http://localhost:8080/cb"}, "http://localhost:8080/cb", true},
		{"a port added to a portless localhost", []string{"http://localhost/cb"}, "http://localhost:53682/cb", true},
		{"a port added to a portless 127.0.0.1", []string{"http://127.0.0.1/cb"}, "http://127.0.0.1:53682/cb", true},
		{"a port added to a portless ::1", []string{"http://[::1]/cb"}, "http://[::1]:53682/cb", true},
		{"a port changed on localhost", []string{"http://localhost:8080/cb"}, "http://localhost:53682/cb", true},
		{"a port changed on 127.0.0.1", []string{"http://127.0.0.1:8080/cb"}, "http://127.0.0.1:53682/cb", true},
		{"a port changed on ::1", []string{"http://[::1]:8080/cb"}, "http://[::1]:53682/cb", true},
		{"the port dropped from a ported registration", []string{"http://localhost:8080/cb"}, "http://localhost/cb", true},
		{"the query kept", []string{"http://localhost:8080/cb?a=1"}, "http://localhost:9090/cb?a=1", true},
		{"localhost against 127.0.0.1", []string{"http://127.0.0.1:8080/cb"}, "http://localhost:8080/cb", false},
		{"127.0.0.1 against localhost", []string{"http://localhost:8080/cb"}, "http://127.0.0.1:8080/cb", false},
		{"::1 against 127.0.0.1", []string{"http://127.0.0.1/cb"}, "http://[::1]:8080/cb", false},
		{"a trailing slash", []string{"https://client.example/cb"}, "https://client.example/cb/", false},
		{"a trailing slash on loopback", []string{"http://localhost:8080/cb"}, "http://localhost:9090/cb/", false},
		{"the case of the path", []string{"https://client.example/cb"}, "https://client.example/CB", false},
		{"the case of the path on loopback", []string{"http://localhost:8080/cb"}, "http://localhost:9090/CB", false},
		{"the case of the host", []string{"https://client.example/cb"}, "https://Client.example/cb", false},
		{"the query differs", []string{"https://client.example/cb?a=1"}, "https://client.example/cb?a=2", false},
		{"the query is missing", []string{"https://client.example/cb?a=1"}, "https://client.example/cb", false},
		{"the query differs on loopback", []string{"http://localhost:8080/cb?a=1"}, "http://localhost:9090/cb?a=2", false},
		{"https never relaxes the port", []string{"https://client.example/cb"}, "https://client.example:8443/cb", false},
		{"https with another port registered", []string{"https://client.example:8443/cb"}, "https://client.example:9443/cb", false},
		{"https against http", []string{"https://localhost/cb"}, "http://localhost:8080/cb", false},
		{"http against https", []string{"http://localhost/cb"}, "https://localhost:8080/cb", false},
		{"percent-encoding differs", []string{"https://client.example/a%2Fb"}, "https://client.example/a/b", false},
		{"percent-encoding case differs", []string{"https://client.example/a%2fb"}, "https://client.example/a%2Fb", false},
		{"percent-encoding differs on loopback", []string{"http://localhost:8080/a%2Fb"}, "http://localhost:9090/a/b", false},
		{"an empty requested port", []string{"http://localhost/cb"}, "http://localhost:/cb", false},
		{"a non-numeric requested port", []string{"http://localhost/cb"}, "http://localhost:abc/cb", false},
		{"a requested port out of range", []string{"http://localhost/cb"}, "http://localhost:70000/cb", false},
		{"user info in the requested URI", []string{"http://localhost/cb"}, "http://a@localhost:8080/cb", false},
		{"nothing registered", nil, "https://client.example/cb", false},
		{"nothing requested", []string{"https://client.example/cb"}, "", false},
		{"another host", []string{"http://localhost:8080/cb"}, "http://client.example:8080/cb", false},
		{"localhost in brackets", []string{"http://localhost/cb"}, "http://[localhost]:5/cb", false},
		{"127.0.0.1 in brackets", []string{"http://127.0.0.1/cb"}, "http://[127.0.0.1]:5/cb", false},
		{"a registered host in brackets", []string{"http://[localhost]/cb"}, "http://localhost:5/cb", false},
		{"::1 with no brackets", []string{"http://[::1]/cb"}, "http://::1:5/cb", false},
		{"an unclosed bracket", []string{"http://[::1]/cb"}, "http://[::1:5/cb", false},
		{"a private-use scheme, equal", []string{"app.example:/cb"}, "app.example:/cb", true},
		{"a private-use scheme, changed", []string{"app.example:/cb"}, "app.example:/cb2", false},
	}
	for _, c := range cases {
		got, ok := MatchRedirect(c.registered, c.requested)
		if ok != c.ok {
			t.Errorf("%s: MatchRedirect(%v, %q) ok = %v, want %v", c.name, c.registered, c.requested, ok, c.ok)
		}
		// The value returned is the requested URI, with its port.
		if ok && got != c.requested {
			t.Errorf("%s: MatchRedirect returned %q, want the requested %q", c.name, got, c.requested)
		}
		if !ok && got != "" {
			t.Errorf("%s: MatchRedirect returned %q with no match", c.name, got)
		}
	}
}

// TestLoopbackURI checks that loopbackURI puts back together what
// loopbackParts took apart, byte for byte: MatchRedirect builds the URI it
// returns that way, from the registered URI and the requested port.
func TestLoopbackURI(t *testing.T) {
	for _, uri := range []string{
		"http://localhost/cb",
		"http://localhost:53682/cb",
		"http://127.0.0.1:1/cb?a=1&b=%2F",
		"http://[::1]/cb",
		"http://[::1]:65535/",
		"http://localhost",
		"http://localhost:8080?a=1",
	} {
		host, port, rest, ok := loopbackParts(uri)
		if !ok {
			t.Errorf("loopbackParts(%q) refused it", uri)
			continue
		}
		if got := loopbackURI(host, port, rest); got != uri {
			t.Errorf("loopbackURI(loopbackParts(%q)) = %q", uri, got)
		}
	}
}

func TestValidPort(t *testing.T) {
	for p, want := range map[string]bool{
		"1": true, "443": true, "65535": true,
		"": false, "0": false, "65536": false, "08": false, "+8": false, "-1": false, "8a": false,
	} {
		if got := ValidPort(p); got != want {
			t.Errorf("ValidPort(%q) = %v, want %v", p, got, want)
		}
	}
}
