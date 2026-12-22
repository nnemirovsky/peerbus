package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The bounds of a client ID metadata document.
const (
	// MaxClientIDBytes is the longest client id that is a URL.
	MaxClientIDBytes = 512
	// MaxDocumentBytes is the largest document the broker reads.
	MaxDocumentBytes = 16 << 10
	// MinDocumentFresh, DefaultDocumentFresh and MaxDocumentFresh bound how
	// long a fetched document is used before it is fetched again.
	MinDocumentFresh     = 5 * time.Minute
	DefaultDocumentFresh = time.Hour
	MaxDocumentFresh     = 24 * time.Hour
)

// The reasons a client metadata document cannot be used. They are fixed
// texts that a page may show: none holds anything of the document.
var (
	ErrDocumentSize       = errors.New("the document is too large")
	ErrDocumentSyntax     = errors.New("the document is not a JSON object in UTF-8")
	ErrDocumentClientID   = errors.New("the document's client_id is not the address it was fetched from")
	ErrDocumentName       = errors.New("the document has no valid client_name")
	ErrDocumentRedirects  = errors.New("the document has no valid redirect_uris")
	ErrDocumentAuthMethod = errors.New("the document asks for client authentication: the broker takes public clients only")
)

// cimdClientIDShape is the outline of a client id that names a metadata
// document: https, an authority with no user info and no port, then a path,
// and no query or fragment. ValidCIMDClientID checks the parts in detail. The
// broker fetches this address, so its form is checked by a pattern before
// anything else: a match on the address is what code scanning takes as the
// check of a fetched URL.
var cimdClientIDShape = regexp.MustCompile(`^https://[^/?#@:]+/[^?#]*$`)

// ValidCIMDClientID reports whether id is a client id that names a metadata
// document: an https URL of at most 512 bytes with a path, no explicit port,
// no dot segment in the path, no query, no fragment and no user info, and
// nothing but RFC 3986 characters.
func ValidCIMDClientID(id string) bool {
	if len(id) > MaxClientIDBytes || !cimdClientIDShape.MatchString(id) || !uriChars(id) {
		return false
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.Port() != "" || strings.HasSuffix(u.Host, ":") || strings.Contains(strings.TrimPrefix(strings.TrimSuffix(u.Host, "]"), "["), ":") {
		return false
	}
	if u.Path == "" {
		return false
	}
	for _, seg := range strings.Split(strings.ToLower(u.EscapedPath()), "/") {
		switch seg {
		case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
			return false
		}
	}
	return true
}

// ClientDocument is the part of a client ID metadata document the broker
// uses.
type ClientDocument struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
}

// ParseClientDocument checks a document fetched from the address clientID
// (which ValidCIMDClientID accepted) and returns what the broker uses of it:
// at most 16 KiB, a JSON object whose client_id equals clientID byte for
// byte, a client_name that ValidClientName accepts, redirect_uris that
// ValidateRedirectURIs accepts, and a token_endpoint_auth_method that is
// absent or none. The errors are the Err variables, fixed texts.
func ParseClientDocument(clientID string, body []byte) (ClientDocument, error) {
	if len(body) > MaxDocumentBytes {
		return ClientDocument{}, ErrDocumentSize
	}
	// encoding/json replaces invalid UTF-8 instead of refusing it, so the
	// bytes are checked first: nothing of the document is taken rewritten.
	var members map[string]json.RawMessage
	if !utf8.Valid(body) || json.Unmarshal(body, &members) != nil || members == nil {
		return ClientDocument{}, ErrDocumentSyntax
	}
	var id string
	if err := json.Unmarshal(members["client_id"], &id); err != nil || id != clientID {
		return ClientDocument{}, ErrDocumentClientID
	}
	var name string
	if err := json.Unmarshal(members["client_name"], &name); err != nil || !ValidClientName(name) {
		return ClientDocument{}, ErrDocumentName
	}
	if raw, ok := members["token_endpoint_auth_method"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		var method string
		if err := json.Unmarshal(raw, &method); err != nil || method != AuthMethodNone {
			return ClientDocument{}, ErrDocumentAuthMethod
		}
	}
	uris, ok := stringList(members["redirect_uris"])
	if !ok || ValidateRedirectURIs(uris) != nil {
		return ClientDocument{}, ErrDocumentRedirects
	}
	return ClientDocument{ClientID: id, ClientName: name, RedirectURIs: uris}, nil
}

// CacheLifetime returns how long a document fetched with that Cache-Control
// header (several headers joined with ", ") is used before it is fetched
// again: max-age clamped to 5 minutes to 24 hours, one hour without a usable
// max-age, and 5 minutes for no-store and no-cache.
func CacheLifetime(cacheControl string) time.Duration {
	maxAge := DefaultDocumentFresh
	for _, directive := range strings.Split(cacheControl, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "no-store", "no-cache":
			return MinDocumentFresh
		case "max-age":
			secs, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
			if err == nil && secs >= 0 {
				if secs > int64(MaxDocumentFresh/time.Second) {
					secs = int64(MaxDocumentFresh / time.Second)
				}
				maxAge = time.Duration(secs) * time.Second
			}
		}
	}
	return min(max(maxAge, MinDocumentFresh), MaxDocumentFresh)
}
