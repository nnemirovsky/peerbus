package oauth

import "testing"

func TestValidPublicURL(t *testing.T) {
	cases := []struct {
		raw, want string
		ok        bool
	}{
		{"https://broker.example", "https://broker.example", true},
		{"https://broker.example/", "https://broker.example", true},
		{"https://Broker.Example:443", "https://broker.example", true},
		{"https://broker.example:8443/", "https://broker.example:8443", true},
		{"https://broker.example/peerbus/", "https://broker.example/peerbus", true},
		{"https://broker.example/a/b", "https://broker.example/a/b", true},
		{"http://127.0.0.1:47821", "http://127.0.0.1:47821", true},
		{"http://127.0.0.1:80/", "http://127.0.0.1", true},
		{"http://localhost", "http://localhost", true},
		{"http://[::1]:8080/", "http://[::1]:8080", true},
		{"HTTP://LOCALHOST:9", "http://localhost:9", true},
		{"http://broker.example", "", false},
		{"http://10.0.0.1", "", false},
		{"https://broker.example?x=1", "", false},
		{"https://broker.example/?", "", false},
		{"https://broker.example/#f", "", false},
		{"https://broker.example#", "", false},
		{"https://user@broker.example", "", false},
		{"https://user:pw@broker.example", "", false},
		{"https://broker.example//", "", false},
		{"https://broker.example/a//b", "", false},
		{"https://broker.example/a/../b", "", false},
		{"https://broker.example/./a", "", false},
		{"https://broker.example/a%2Fb", "", false},
		{"https://broker.example/a b", "", false},
		{"https://broker.example/a;b", "", false},
		{"https://broker.example/a;", "", false},
		{"https://broker.example:0", "", false},
		{"https://broker.example:99999", "", false},
		{"https://broker.example:", "", false},
		{"https://", "", false},
		{"ftp://broker.example", "", false},
		{"broker.example", "", false},
		{"/mcp", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, err := ValidPublicURL(c.raw)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("ValidPublicURL(%q) = %q, %v; want %q ok=%v", c.raw, got, err, c.want, c.ok)
		}
	}
}

func TestCanonicalResource(t *testing.T) {
	cases := []struct {
		raw, want string
		ok        bool
	}{
		{"https://broker.example/mcp", "https://broker.example/mcp", true},
		{"HTTPS://Broker.Example/mcp", "https://broker.example/mcp", true},
		{"https://broker.example:443/mcp", "https://broker.example/mcp", true},
		{"http://127.0.0.1:80/mcp", "http://127.0.0.1/mcp", true},
		{"http://127.0.0.1:47821/mcp", "http://127.0.0.1:47821/mcp", true},
		{"http://[::1]:8080/mcp", "http://[::1]:8080/mcp", true},
		{"https://broker.example/peerbus/mcp", "https://broker.example/peerbus/mcp", true},
		// The path is not normalized: the caller's comparison refuses these.
		{"https://broker.example/mcp/", "https://broker.example/mcp/", true},
		{"https://broker.example/MCP", "https://broker.example/MCP", true},
		{"https://broker.example/other", "https://broker.example/other", true},
		{"https://other.example/mcp", "https://other.example/mcp", true},
		{"https://broker.example/mcp#frag", "", false},
		{"https://broker.example/mcp#", "", false},
		{"https://broker.example/mcp?session=laptop", "", false},
		{"https://broker.example/mcp?", "", false},
		{"https://user@broker.example/mcp", "", false},
		{"https://broker.example:0/mcp", "", false},
		{"ftp://broker.example/mcp", "", false},
		{"urn:example:mcp", "", false},
		{"/mcp", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, err := CanonicalResource(c.raw)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("CanonicalResource(%q) = %q, %v; want %q ok=%v", c.raw, got, err, c.want, c.ok)
		}
	}
}

func TestResourceComparison(t *testing.T) {
	want := Resource("https://broker.example")
	if want != "https://broker.example/mcp" {
		t.Fatalf("Resource = %q", want)
	}
	for raw, ok := range map[string]bool{
		"https://broker.example/mcp":     true,
		"https://BROKER.example:443/mcp": true,
		"https://broker.example/mcp/":    false,
		"https://broker.example":         false,
		"https://other.example/mcp":      false,
	} {
		got, err := CanonicalResource(raw)
		if err != nil || (got == want) != ok {
			t.Errorf("%q: canonical %q, %v; matches=%v, want %v", raw, got, err, got == want, ok)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, ok := range map[string]bool{
		"127.0.0.1": true, "::1": true, "localhost": true,
		"LOCALHOST": false, "127.0.0.2": false, "[::1]": false, "0.0.0.0": false, "broker.example": false, "": false,
	} {
		if got := IsLoopbackHost(host); got != ok {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, ok)
		}
	}
}
