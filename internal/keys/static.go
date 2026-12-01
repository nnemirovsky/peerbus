package keys

import (
	"context"
	"fmt"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Static is a Resolver over a fixed list of keys per login: the
// PEERBUS_STATIC_KEYS configuration of a static-provider broker.
type Static struct {
	byLogin map[string][]ssh.PublicKey
}

// ParseStatic parses the value of PEERBUS_STATIC_KEYS:
//
//	login=<type> <base64> [comment];login=<type> <base64> [comment]
//
// An entry splits on the first "=", so a comment may contain "=" but not
// ";". Logins are normalised, a login may have several entries, key options
// are refused and every key is validated. An empty spec is an empty Static.
//
// An error names an entry by its position (counting the entries that are not
// empty, from 1) and never repeats any part of it: an operator who swaps this
// list with the static-token list puts tokens where the logins belong.
func ParseStatic(spec string) (*Static, error) {
	s := &Static{byLogin: make(map[string][]ssh.PublicKey)}
	n := 0
	for _, entry := range strings.Split(spec, ";") {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		n++
		login, line, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("static keys: entry %d: want login=<type> <base64> [comment]", n)
		}
		login = wire.NormalizeLogin(strings.TrimSpace(login))
		if wire.ValidateLogin(login) != nil {
			return nil, fmt.Errorf("static keys: entry %d: the login must match [A-Za-z0-9-]{1,%d}", n, wire.MaxLoginLen)
		}
		key, _, err := parseKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("static keys: entry %d: the key: %w", n, err)
		}
		fp := ssh.FingerprintSHA256(key)
		if !hasKey(s.byLogin[login], fp) {
			s.byLogin[login] = append(s.byLogin[login], key)
		}
	}
	return s, nil
}

// Logins returns the logins that have at least one key, in no order.
func (s *Static) Logins() []string {
	out := make([]string, 0, len(s.byLogin))
	for login := range s.byLogin {
		out = append(out, login)
	}
	return out
}

// Keys implements Resolver. A login without a configured key gets an empty
// Set: the configuration answers that it has none.
func (s *Static) Keys(_ context.Context, login, _ string) (Set, error) {
	var set Set
	for _, k := range s.byLogin[wire.NormalizeLogin(login)] {
		set.Add(k, SourceStatic)
	}
	return set, nil
}

// WouldFetch implements Prober: the configuration answers every lookup, so
// none makes a request.
func (s *Static) WouldFetch(string, string) bool { return false }

// hasKey reports whether keys holds a key with the fingerprint fp.
func hasKey(keys []ssh.PublicKey, fp string) bool {
	for _, k := range keys {
		if ssh.FingerprintSHA256(k) == fp {
			return true
		}
	}
	return false
}
