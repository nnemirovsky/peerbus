package oauth

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// The bounds of the redirect URIs of one client.
const (
	MaxRedirectURIs     = 16
	MaxRedirectURIBytes = 512
)

var (
	errRedirectCount = errors.New("oauth: a client has 1 to " + strconv.Itoa(MaxRedirectURIs) + " redirect URIs")
	errRedirectURI   = errors.New("oauth: not a redirect URI the broker takes")
)

// reservedQueryNames are the parameters the broker appends to a redirect.
var reservedQueryNames = map[string]bool{
	ParamCode: true, ParamState: true, ParamIssuer: true,
	ParamError: true, ParamErrorDescription: true, ParamErrorURI: true,
}

// uriChars reports whether s holds only RFC 3986 characters: the unreserved
// and reserved sets and percent-encoded octets. A space, a raw non-ASCII
// byte, a control character and the characters of the excluded set
// (" < > \ ^ ` { | }) are not. The apostrophe is left out as well: it would
// end a quoted meta refresh target of a page.
func uriChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("-._~:/?#[]@!$&()*+,;=", c) >= 0:
		case c == '%':
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ValidateRedirectURI checks one redirect URI of a client: at most 512
// bytes, an absolute URI of RFC 3986 characters only (no apostrophe), with no
// fragment and no user info, either https with any host, or http with the
// host 127.0.0.1, [::1] or localhost (RFC 8252 section 7.3) in lower case.
// Another scheme (a private-use one, javascript: and data: among them) is
// refused. A query may be there, but none of its names may be one the broker
// appends to a redirect (code, state, iss, error, error_description,
// error_uri). The error never repeats the URI.
func ValidateRedirectURI(raw string) error {
	if raw == "" || len(raw) > MaxRedirectURIBytes || !uriChars(raw) || strings.Contains(raw, "#") {
		return errRedirectURI
	}
	var rest string
	switch {
	case strings.HasPrefix(raw, "https://"):
		rest = raw[len("https://"):]
	case strings.HasPrefix(raw, "http://"):
		rest = raw[len("http://"):]
	default:
		return errRedirectURI
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || strings.HasSuffix(u.Host, ":") || strings.ContainsAny(rest[:authorityEnd(rest)], "@") {
		return errRedirectURI
	}
	if p := u.Port(); p != "" && !ValidPort(p) {
		return errRedirectURI
	}
	if u.Scheme == "http" && !IsLoopbackHost(u.Hostname()) {
		return errRedirectURI
	}
	if u.Hostname() == "" {
		return errRedirectURI
	}
	for _, pair := range strings.FieldsFunc(u.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		name, _, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if err != nil || reservedQueryNames[name] {
			return errRedirectURI
		}
	}
	return nil
}

// ValidateRedirectURIs checks the redirect URIs of a client: 1 to 16, each
// one valid.
func ValidateRedirectURIs(uris []string) error {
	if len(uris) < 1 || len(uris) > MaxRedirectURIs {
		return errRedirectCount
	}
	for _, uri := range uris {
		if err := ValidateRedirectURI(uri); err != nil {
			return err
		}
	}
	return nil
}

// authorityEnd returns the length of the authority part of the text after
// "scheme://": up to the first of "/", "?" and "#".
func authorityEnd(rest string) int {
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		return i
	}
	return len(rest)
}

// loopbackParts splits an http URI of a loopback host into the host, the
// port (0 when it names none) and what follows the authority. ok is false
// for anything else: another scheme, another host, an empty or non-numeric
// port, user info, and brackets around anything but the IPv6 address ::1.
func loopbackParts(uri string) (host string, port int, rest string, ok bool) {
	after, found := strings.CutPrefix(uri, "http://")
	if !found {
		return "", 0, "", false
	}
	end := authorityEnd(after)
	auth, rest := after[:end], after[end:]
	if i := strings.LastIndexByte(auth, ':'); i >= 0 && !strings.HasSuffix(auth, "]") {
		if !ValidPort(auth[i+1:]) {
			return "", 0, "", false
		}
		port, _ = strconv.Atoi(auth[i+1:])
		host = auth[:i]
	} else {
		host = auth
	}
	if inner, bracketed := strings.CutPrefix(host, "["); bracketed {
		// Brackets hold an IPv6 address, and the only loopback one is ::1:
		// [localhost] or [127.0.0.1] is no address at all.
		if inner != "::1]" {
			return "", 0, "", false
		}
		host = "::1"
	} else if strings.Contains(host, ":") {
		return "", 0, "", false
	}
	if !IsLoopbackHost(host) {
		return "", 0, "", false
	}
	return host, port, rest, true
}

// loopbackURI is the inverse of loopbackParts: the http URI of a loopback
// host, with the port when it is not 0.
func loopbackURI(host string, port int, rest string) string {
	if host == "::1" {
		host = "[::1]"
	}
	if port != 0 {
		host += ":" + strconv.Itoa(port)
	}
	return "http://" + host + rest
}

// ValidPort reports whether p is a port as a URL writes it: a number from 1
// to 65535 with no sign and no leading zero.
func ValidPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// MatchRedirect matches the redirect URI of an authorization request against
// the registered ones and returns the URI to use: the requested one. A
// requested URI matches a registered one when the strings are equal, or, for
// an http loopback URI, when they are equal once the port is taken out of
// both (RFC 8252 section 7.3: the port is chosen at request time, whether or
// not the registered URI names one). The host is compared as written, so
// localhost does not match 127.0.0.1. Nothing else is relaxed: the case of
// the path, a trailing slash, percent-encoding and the query must be
// identical, and an https URI never has its port relaxed. The returned URI
// is the requested one, with its port, built from the registered URI it
// matched and the port number of the request: no other byte of the request
// reaches it.
func MatchRedirect(registered []string, requested string) (string, bool) {
	for _, r := range registered {
		if r == requested {
			return r, true
		}
	}
	host, port, rest, ok := loopbackParts(requested)
	if !ok {
		return "", false
	}
	for _, r := range registered {
		h, _, restR, ok := loopbackParts(r)
		if ok && h == host && restR == rest {
			return loopbackURI(h, port, restR), true
		}
	}
	return "", false
}
