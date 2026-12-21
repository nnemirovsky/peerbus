package webhook

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// ErrDestinationNotAllowed is the error of every destination the policy
// refuses. It never carries the URL or the address.
var ErrDestinationNotAllowed = errors.New("webhook destination not allowed")

// Policy is the operator's list of webhook destinations: exact host names,
// "*.domain" suffix patterns and CIDRs. The zero value allows nothing.
type Policy struct {
	names    map[string]struct{}
	suffixes []string
	nets     []netip.Prefix
	// anyName allows every host name, whose address is still checked when it
	// is dialed: see PublicOnly.
	anyName bool
}

// PublicOnly returns the policy of a fetch of a URL that anybody chose: any
// host name is allowed, and the address the connection goes to must be public
// global unicast, with no exception. A literal address in the URL is refused.
func PublicOnly() *Policy {
	return &Policy{names: map[string]struct{}{}, anyName: true}
}

// Empty reports whether the policy lists nothing, so it allows nothing.
func (p *Policy) Empty() bool {
	return !p.anyName && len(p.names) == 0 && len(p.suffixes) == 0 && len(p.nets) == 0
}

// notPublic holds the ranges a host allowed only by name may not reach, on top
// of what netip.Addr.IsGlobalUnicast already refuses (loopback, link-local,
// multicast, unspecified). The IPv6 part also holds the forms that embed an
// IPv4 address or route to one (IPv4-compatible ::/96, NAT64, Teredo
// 2001::/32, 6to4 2002::/16), the deprecated site-local fec0::/10 and the
// discard prefix 100::/64.
var notPublic = mustPrefixes(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"::/96",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2001:db8::/32",
	"2002::/16",
	"fc00::/7",
	"fe80::/10",
	"fec0::/10",
)

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// ParsePolicy reads a comma list of exact host names, "*.domain" patterns and
// CIDRs. An empty list is a policy that allows nothing. An error names the
// entry by its position (from 1), never by its text.
func ParsePolicy(list string) (*Policy, error) {
	p := &Policy{names: map[string]struct{}{}}
	if strings.TrimSpace(list) == "" {
		return p, nil
	}
	for i, raw := range strings.Split(list, ",") {
		entry := strings.TrimSpace(raw)
		pos := i + 1
		switch {
		case entry == "":
			return nil, fmt.Errorf("webhook allowlist entry %d is empty", pos)
		case strings.Contains(entry, "/"):
			pfx, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("webhook allowlist entry %d is not a valid CIDR", pos)
			}
			p.nets = append(p.nets, netip.PrefixFrom(pfx.Addr().Unmap(), unmapBits(pfx)).Masked())
		default:
			if _, err := netip.ParseAddr(entry); err == nil {
				return nil, fmt.Errorf("webhook allowlist entry %d is a literal address: give it as a CIDR (/32 or /128)", pos)
			}
			name, suffix := entry, false
			if rest, ok := strings.CutPrefix(entry, "*."); ok {
				name, suffix = rest, true
			}
			name = normalizeHost(name)
			if !validHostName(name) {
				return nil, fmt.Errorf("webhook allowlist entry %d is not a valid host name or pattern", pos)
			}
			if suffix {
				p.suffixes = append(p.suffixes, name)
			} else {
				p.names[name] = struct{}{}
			}
		}
	}
	return p, nil
}

// unmapBits returns the prefix length of pfx for its unmapped address: an
// IPv4-mapped IPv6 prefix of /96+n is the IPv4 prefix /n.
func unmapBits(pfx netip.Prefix) int {
	if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
		return pfx.Bits() - 96
	}
	return pfx.Bits()
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func validHostName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// AllowURL reports whether u may be a webhook URL: scheme http or https, a
// host, no userinfo, no fragment, and a host that a name pattern matches or a
// literal address inside a CIDR. A destination the list does not allow is
// ErrDestinationNotAllowed; any other error states the rule the URL breaks
// without naming the field, which the caller adds. Its errors never quote the
// URL.
func (p *Policy) AllowURL(u *url.URL) error {
	if u == nil {
		return errors.New("is missing")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme must be http or https")
	}
	if u.User != nil {
		return errors.New("must not carry userinfo")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("must not have a fragment")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("has no host")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() == "" && p.inNets(a.Unmap()) {
			return nil
		}
		return ErrDestinationNotAllowed
	}
	if p.matchesName(normalizeHost(host)) {
		return nil
	}
	return ErrDestinationNotAllowed
}

func (p *Policy) matchesName(host string) bool {
	if p.anyName {
		return true
	}
	if _, ok := p.names[host]; ok {
		return true
	}
	for _, s := range p.suffixes {
		if strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

func (p *Policy) inNets(a netip.Addr) bool {
	for _, n := range p.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// AllowAddr reports whether the address a connection actually goes to is
// allowed. An address inside a CIDR of the list is. Any other is allowed only
// when the host was allowed by name (byName) and the address is public global
// unicast.
func (p *Policy) AllowAddr(a netip.Addr, byName bool) error {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return ErrDestinationNotAllowed
	}
	if p.inNets(a) {
		return nil
	}
	if !byName || !a.IsGlobalUnicast() {
		return ErrDestinationNotAllowed
	}
	for _, n := range notPublic {
		if n.Contains(a) {
			return ErrDestinationNotAllowed
		}
	}
	return nil
}
