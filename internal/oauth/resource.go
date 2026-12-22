package oauth

import (
	"errors"
	"net/url"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

var (
	errPublicURL = errors.New("oauth: the public URL must be an absolute https URL, or an http URL with a loopback host, with no query, fragment or user info")
	errResource  = errors.New("oauth: the resource must be an absolute http or https URL with no query, fragment or user info")
)

// Resource returns the resource of the remote MCP endpoint of a broker whose
// public URL is publicURL (as ValidPublicURL returns it): the public URL and
// wire.PathMCP.
func Resource(publicURL string) string { return publicURL + wire.PathMCP }

// IsLoopbackHost reports whether host, as written in a URL and without a
// port, is one of the three loopback names the facade takes (RFC 8252
// section 7.3, and localhost because Claude Code registers it): 127.0.0.1,
// [::1] written as ::1, and localhost.
func IsLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// authority returns scheme://host[:port] of a parsed URL with the scheme and
// the host lowercased and the default port of the scheme dropped. ok is false
// when the host is empty or the port is not a number from 1 to 65535.
func authority(u *url.URL) (string, bool) {
	scheme := u.Scheme
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	port := u.Port()
	if port != "" {
		if !ValidPort(port) {
			return "", false
		}
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			port = ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, true
}

// parseAbsolute parses raw as an http or https URL with a host and with no
// query, fragment or user info. A parse error is dropped: it would quote raw.
func parseAbsolute(raw string) (*url.URL, bool) {
	if strings.ContainsAny(raw, "#?") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return nil, false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, false
	}
	return u, true
}

// ValidPublicURL checks the public URL of a broker, which is its OAuth
// issuer, and returns it in its one form: an absolute https URL, or an http
// URL with a loopback host (for development); no query, no fragment, no user
// info; a trailing slash dropped; the scheme and the host lowercased and a
// default port dropped. A path (a proxy that strips a prefix) may stay.
func ValidPublicURL(raw string) (string, error) {
	u, ok := parseAbsolute(raw)
	if !ok {
		return "", errPublicURL
	}
	base, ok := authority(u)
	if !ok {
		return "", errPublicURL
	}
	if u.Scheme == "http" && !IsLoopbackHost(strings.ToLower(u.Hostname())) {
		return "", errPublicURL
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path != "" {
		if !cleanPath(path) {
			return "", errPublicURL
		}
	}
	return base + path, nil
}

// cleanPath reports whether every segment of an absolute path is plain: no
// "." or ".." segment, no empty one, no control, space, non-ASCII byte or
// percent sign, and no ";", which net/http drops from the Path of a cookie
// (the sign-in cookie is set for a path under the public URL, and a cookie
// with another path would never come back).
func cleanPath(path string) bool {
	for _, seg := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c <= 0x20 || c >= 0x7f || c == '%' || c == ';' {
				return false
			}
		}
	}
	return true
}

// CanonicalResource returns the canonical form of a resource indicator (RFC
// 8707 and the MCP authorization pages): the scheme and the host lowercased
// and a default port dropped. A fragment, a query, user info, a relative URL
// and any scheme but http and https are errors. The path stays as written, so
// a trailing slash is a different resource. The caller compares the result
// with Resource(publicURL).
func CanonicalResource(raw string) (string, error) {
	u, ok := parseAbsolute(raw)
	if !ok {
		return "", errResource
	}
	base, ok := authority(u)
	if !ok {
		return "", errResource
	}
	return base + u.EscapedPath(), nil
}
