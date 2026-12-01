package keys

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Pins is the data of pins.json: the keys a receiver pinned, per broker and
// per login. It does no file I/O. The broker is named by whatever string the
// caller uses to tell brokers apart; a pin of one broker is never visible for
// another.
//
// The zero value is an empty set of pins.
type Pins struct {
	brokers map[string]map[string][]string
}

// ParsePins parses the JSON form {"<broker>": {"<login>": ["<key line>"]}}.
// Every line is validated; empty data is an empty Pins.
func ParsePins(data []byte) (*Pins, error) {
	p := &Pins{}
	if len(data) == 0 {
		return p, nil
	}
	var raw map[string]map[string][]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("pins: %w", err)
	}
	for broker, logins := range raw {
		for login, lines := range logins {
			for _, line := range lines {
				if _, err := p.Add(broker, login, line); err != nil {
					return nil, fmt.Errorf("pins: %s for %s: %w", broker, login, err)
				}
			}
		}
	}
	return p, nil
}

// Marshal renders the pins as JSON. The output is stable: the same pins give
// the same bytes.
func (p *Pins) Marshal() ([]byte, error) {
	out := p.brokers
	if out == nil {
		out = map[string]map[string][]string{}
	}
	return json.MarshalIndent(out, "", "  ")
}

// Add pins the key line for login on broker and returns the key. A key that
// is already pinned (by fingerprint) is left as it is. The login is
// normalised and the line validated.
func (p *Pins) Add(broker, login, line string) (ssh.PublicKey, error) {
	if broker == "" {
		return nil, errors.New("no broker to pin the key for")
	}
	login = wire.NormalizeLogin(login)
	if err := wire.ValidateLogin(login); err != nil {
		return nil, err
	}
	key, comment, err := parseKeyLine(line)
	if err != nil {
		return nil, err
	}
	if p.brokers == nil {
		p.brokers = make(map[string]map[string][]string)
	}
	logins := p.brokers[broker]
	if logins == nil {
		logins = make(map[string][]string)
		p.brokers[broker] = logins
	}
	fp := ssh.FingerprintSHA256(key)
	for _, existing := range logins[login] {
		if k, _, err := parseKeyLine(existing); err == nil && ssh.FingerprintSHA256(k) == fp {
			return key, nil
		}
	}
	logins[login] = append(logins[login], formatKeyLine(key, comment))
	return key, nil
}

// Remove unpins the key of login on broker with the fingerprint fp, or every
// key of the login when fp is empty. It returns how many keys it removed.
func (p *Pins) Remove(broker, login, fp string) int {
	login = wire.NormalizeLogin(login)
	logins := p.brokers[broker]
	lines := logins[login]
	var kept []string
	for _, line := range lines {
		k, _, err := parseKeyLine(line)
		if fp == "" || (err == nil && ssh.FingerprintSHA256(k) == fp) {
			continue
		}
		kept = append(kept, line)
	}
	removed := len(lines) - len(kept)
	switch {
	case len(kept) > 0:
		logins[login] = kept
	case logins != nil:
		delete(logins, login)
		if len(logins) == 0 {
			delete(p.brokers, broker)
		}
	}
	return removed
}

// Keys returns the keys pinned for login on broker, in the order they were
// pinned.
func (p *Pins) Keys(broker, login string) []ssh.PublicKey {
	var out []ssh.PublicKey
	for _, line := range p.brokers[broker][wire.NormalizeLogin(login)] {
		if k, _, err := parseKeyLine(line); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// Lines returns the stored key lines (with their comments) pinned for login
// on broker.
func (p *Pins) Lines(broker, login string) []string {
	return append([]string(nil), p.brokers[broker][wire.NormalizeLogin(login)]...)
}

// Logins returns the logins that have a pin on broker, sorted.
func (p *Pins) Logins(broker string) []string {
	out := make([]string, 0, len(p.brokers[broker]))
	for login := range p.brokers[broker] {
		out = append(out, login)
	}
	sort.Strings(out)
	return out
}
