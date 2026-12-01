package identity

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// MinStaticTokenLen is the minimum length of a token in the static-token
// configuration.
const MinStaticTokenLen = 32

// ParseStaticTokens parses the static-token configuration, a comma-separated
// list of login:token entries, into a map from login to token.
//
// Whitespace around an entry and empty entries are ignored. A login follows
// the login rule and is lowercased; the token is everything after the first
// colon, at least MinStaticTokenLen characters of printable ASCII without
// spaces (anything else could not travel in an Authorization header). Two
// entries may share neither a login nor a token.
//
// An error names an entry by its position and never repeats any part of it,
// because a mistyped entry may hold a token where the login belongs.
func ParseStaticTokens(s string) (map[string]string, error) {
	tokens := make(map[string]string)
	loginEntry := make(map[string]int)
	tokenEntry := make(map[string]int)
	n := 0
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		n++
		login, token, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("static tokens: entry %d: want login:token", n)
		}
		if wire.ValidateLogin(login) != nil {
			return nil, fmt.Errorf("static tokens: entry %d: the login must match [A-Za-z0-9-]{1,%d}",
				n, wire.MaxLoginLen)
		}
		login = wire.NormalizeLogin(login)
		if len(token) < MinStaticTokenLen {
			return nil, fmt.Errorf("static tokens: entry %d: the token is shorter than %d characters",
				n, MinStaticTokenLen)
		}
		if !printable(token) {
			return nil, fmt.Errorf("static tokens: entry %d: the token must be printable ASCII without spaces", n)
		}
		if first, dup := loginEntry[login]; dup {
			return nil, fmt.Errorf("static tokens: entries %d and %d name the same login", first, n)
		}
		if first, dup := tokenEntry[token]; dup {
			return nil, fmt.Errorf("static tokens: entries %d and %d share one token", first, n)
		}
		loginEntry[login] = n
		tokenEntry[token] = n
		tokens[login] = token
	}
	if n == 0 {
		return nil, errors.New("static tokens: no login:token entry")
	}
	return tokens, nil
}

// printable reports whether s holds only visible ASCII characters.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}

// Static is the provider behind a fixed list of logins and tokens. It keeps
// the hashes of the tokens, never the tokens.
type Static struct {
	hashes map[string]string // login → token hash
}

var _ Provider = (*Static)(nil)

// NewStatic returns the static provider for tokens, a map from login to
// token as ParseStaticTokens returns it. Logins are lowercased.
func NewStatic(tokens map[string]string) *Static {
	hashes := make(map[string]string, len(tokens))
	for login, token := range tokens {
		hashes[wire.NormalizeLogin(login)] = HashToken(token)
	}
	return &Static{hashes: hashes}
}

// Name returns ProviderStatic.
func (s *Static) Name() string { return ProviderStatic }

// Allowed accepts exactly the configured logins; any other is refused with
// ErrNotAllowed. A login that was removed from the configuration is
// therefore refused even while a row of it is still stored.
func (s *Static) Allowed(id Identity) error {
	if _, ok := s.hashes[wire.NormalizeLogin(id.Login)]; !ok {
		return fmt.Errorf("%w: %q is not in the static-token configuration", ErrNotAllowed, id.Login)
	}
	return nil
}

// Hashes returns a copy of the configuration as a map from login to token
// hash, the form the store's SyncStaticTokens takes.
func (s *Static) Hashes() map[string]string {
	return maps.Clone(s.hashes)
}
