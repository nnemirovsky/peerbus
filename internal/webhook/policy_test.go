package webhook

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func mustPolicy(t *testing.T, list string) *Policy {
	t.Helper()
	p, err := ParsePolicy(list)
	if err != nil {
		t.Fatalf("ParsePolicy(%q): %v", list, err)
	}
	return p
}

func TestParsePolicyErrorsNameThePosition(t *testing.T) {
	tests := []struct {
		list string
		want string
	}{
		{"hooks.example,,b.example", "entry 2 is empty"},
		{"hooks.example,10.0.0.0/33", "entry 2 is not a valid CIDR"},
		{"hooks.example,192.0.2.7", "entry 2 is a literal address"},
		{"a.example,b.example,bad host", "entry 3 is not a valid host name"},
		{"*.", "entry 1 is not a valid host name"},
		{"-x.example", "entry 1 is not a valid host name"},
	}
	for _, tc := range tests {
		_, err := ParsePolicy(tc.list)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParsePolicy(%q) = %v, want %q", tc.list, err, tc.want)
			continue
		}
		if strings.Contains(err.Error(), "bad host") || strings.Contains(err.Error(), "192.0.2.7") {
			t.Errorf("error quotes the entry: %v", err)
		}
	}
	if p, err := ParsePolicy("  "); err != nil || p.AllowURL(mustURL(t, "https://hooks.example/")) == nil {
		t.Errorf("empty list: want an empty policy that allows nothing, got %v", err)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestAllowURL(t *testing.T) {
	p := mustPolicy(t, "hooks.example, *.Bots.Example ,10.0.0.0/8,2001:db8:1::/48,::ffff:192.0.2.0/120")
	tests := []struct {
		url string
		ok  bool
	}{
		{"https://hooks.example/path", true},
		{"https://HOOKS.EXAMPLE/path", true},
		{"https://hooks.example./path", true},
		{"http://hooks.example:8080/x?y=1", true},
		{"https://a.bots.example/", true},
		{"https://a.b.bots.example/", true},
		{"https://bots.example/", false},
		{"https://evilbots.example/", false},
		{"https://other.example/", false},
		{"https://hooks.example.evil.test/", false},
		{"ftp://hooks.example/", false},
		{"//hooks.example/", false},
		{"https://user:pw@hooks.example/", false},
		{"https://user@hooks.example/", false},
		{"https://hooks.example/#frag", false},
		{"https:///path", false},
		{"http://10.1.2.3/hook", true},
		{"http://11.0.0.1/hook", false},
		{"http://[2001:db8:1::5]/hook", true},
		{"http://[2001:db8:2::5]/hook", false},
		{"http://192.0.2.9/hook", true},
		{"http://[::ffff:10.1.2.3]/hook", true},
		{"http://[fe80::1%25eth0]/hook", false},
	}
	for _, tc := range tests {
		err := p.AllowURL(mustURL(t, tc.url))
		if (err == nil) != tc.ok {
			t.Errorf("AllowURL(%q) = %v, want ok=%v", tc.url, err, tc.ok)
		}
		if err != nil && (strings.Contains(err.Error(), "hooks.example") || strings.Contains(err.Error(), "pw")) {
			t.Errorf("AllowURL(%q) error quotes the url: %v", tc.url, err)
		}
	}
	if err := p.AllowURL(nil); err == nil {
		t.Error("AllowURL(nil) = nil")
	}
}

func TestLiteralNeedsACIDRNotAName(t *testing.T) {
	// A name pattern never matches a literal address, even a lookalike.
	p := mustPolicy(t, "*.0.0.1,example")
	if err := p.AllowURL(mustURL(t, "http://127.0.0.1/")); !errors.Is(err, ErrDestinationNotAllowed) {
		t.Errorf("literal through a name pattern = %v", err)
	}
	p = mustPolicy(t, "127.0.0.0/8")
	if err := p.AllowURL(mustURL(t, "http://127.0.0.1/")); err != nil {
		t.Errorf("literal inside a CIDR = %v", err)
	}
	if err := p.AllowURL(mustURL(t, "http://localhost/")); err == nil {
		t.Error("a name needs a name pattern")
	}
}

func TestAllowAddr(t *testing.T) {
	refused := []string{
		"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "fd00:ec2::254",
		"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"100.64.0.1", "100.127.255.255", "fc00::1", "fdff::1",
		"0.0.0.0", "0.1.2.3", "::", "198.18.0.1", "198.19.255.255",
		"64:ff9b::808:808", "64:ff9b:1::1",
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"224.0.0.1", "ff02::1", "255.255.255.255", "240.0.0.1",
		"192.0.0.5", "192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1",
		// IPv6 forms that embed or route to non-public IPv4, and the
		// deprecated or discard ranges.
		"::7f00:1", "::a00:1", "2002:7f00:1::1", "2002:a00:1::1", "2001:0:4136:e378::1",
		"fec0::1", "100::1",
	}
	byNameOnly := mustPolicy(t, "hooks.example")
	for _, s := range refused {
		a := netip.MustParseAddr(s)
		if err := byNameOnly.AllowAddr(a, true); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("AllowAddr(%s, byName) = %v, want refused", s, err)
		}
	}
	for _, s := range []string{"8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8", "172.32.0.1", "100.128.0.1"} {
		a := netip.MustParseAddr(s)
		if err := byNameOnly.AllowAddr(a, true); err != nil {
			t.Errorf("AllowAddr(%s, byName) = %v, want allowed", s, err)
		}
		if err := byNameOnly.AllowAddr(a, false); err == nil {
			t.Errorf("AllowAddr(%s, literal) allowed with no CIDR", s)
		}
	}
	if err := byNameOnly.AllowAddr(netip.Addr{}, true); err == nil {
		t.Error("the zero address is allowed")
	}
	covered := mustPolicy(t, "hooks.example,10.0.0.0/8,127.0.0.0/8,fc00::/7")
	for _, s := range []string{"10.1.1.1", "::ffff:10.1.1.1", "127.0.0.1", "fd00::1"} {
		a := netip.MustParseAddr(s)
		for _, byName := range []bool{true, false} {
			if err := covered.AllowAddr(a, byName); err != nil {
				t.Errorf("AllowAddr(%s, %v) inside a CIDR = %v", s, byName, err)
			}
		}
	}
	if err := covered.AllowAddr(netip.MustParseAddr("192.168.1.1"), true); err == nil {
		t.Error("an address outside every CIDR is allowed by name")
	}
}

func TestPolicyEmpty(t *testing.T) {
	for list, want := range map[string]bool{
		"":                          true,
		"  ":                        true,
		"hooks.example":             false,
		"*.example":                 false,
		"203.0.113.0/24":            false,
		"hooks.example, 10.0.0.0/8": false,
	} {
		p, err := ParsePolicy(list)
		if err != nil {
			t.Fatalf("ParsePolicy(%q): %v", list, err)
		}
		if got := p.Empty(); got != want {
			t.Errorf("ParsePolicy(%q).Empty() = %v, want %v", list, got, want)
		}
	}
}

func TestPublicOnly(t *testing.T) {
	p := PublicOnly()
	if p.Empty() {
		t.Error("PublicOnly().Empty() = true")
	}
	for _, raw := range []string{"https://client.example/id", "https://a.b.c.example/x", "http://localhost/x"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.AllowURL(u); err != nil {
			t.Errorf("AllowURL(%s) = %v, want a host name allowed", raw, err)
		}
	}
	for _, raw := range []string{"https://203.0.113.5/x", "https://8.8.8.8/x", "https://[2606:4700::1]/x", "ftp://client.example/x", "https://u@client.example/x", "https://client.example/x#f"} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.AllowURL(u); err == nil {
			t.Errorf("AllowURL(%s) = nil, want a refusal", raw)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1"} {
		if err := p.AllowAddr(netip.MustParseAddr(s), true); err != nil {
			t.Errorf("AllowAddr(%s, byName) = %v, want a public address allowed", s, err)
		}
	}
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "203.0.113.5", "224.0.0.1"} {
		if err := p.AllowAddr(netip.MustParseAddr(s), true); err == nil {
			t.Errorf("AllowAddr(%s, byName) = nil, want a refusal", s)
		}
	}
	if err := p.AllowAddr(netip.MustParseAddr("8.8.8.8"), false); err == nil {
		t.Error("a literal address is allowed")
	}
}
