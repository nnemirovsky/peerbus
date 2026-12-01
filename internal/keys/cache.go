package keys

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// The default lifetimes of a Cache. A client uses DefaultTTL, the broker a
// shorter positive TTL.
const (
	// DefaultTTL is how long an answer with keys is served without asking
	// the source again.
	DefaultTTL = time.Hour
	// DefaultNegativeTTL is how long an answer of "no keys" is served.
	DefaultNegativeTTL = 10 * time.Minute
	// DefaultStaleTTL is how long an entry may be served when the source
	// fails.
	DefaultStaleTTL = 24 * time.Hour
	// DefaultMissRefresh is how old an entry must be before a key miss asks
	// the source again, and the shortest time between two such refreshes for
	// one key of one login.
	DefaultMissRefresh = time.Minute
	// DefaultFetchTimeout bounds one request to the source, which runs apart
	// from the context of any one caller.
	DefaultFetchTimeout = 30 * time.Second
)

// ErrKeyUnconfirmed reports that a lookup could not say whether a key
// belongs to a login: the source could not be reached, or a refresh for that
// key was tried less than MissRefresh ago and did not answer. It is not
// final, and it is never "not known".
var ErrKeyUnconfirmed = errors.New("keys: the key could not be confirmed")

// CacheConfig configures a Cache. Zero lifetimes take the defaults.
type CacheConfig struct {
	// Source is the resolver the cache wraps. Required.
	Source Resolver
	// ID names the source in the cache (the API URL of a GitHub resolver),
	// so two sources never share an entry. Empty uses Source's ID method
	// when it has one.
	ID string
	// TTL is how long an answer with keys is served.
	TTL time.Duration
	// NegativeTTL is how long an empty answer is served.
	NegativeTTL time.Duration
	// StaleTTL is how long an entry may be served when the source fails.
	StaleTTL time.Duration
	// MissRefresh is how old an entry must be before a key miss refreshes
	// it, and the shortest time between two refreshes for one key of one
	// login.
	MissRefresh time.Duration
	// FetchTimeout bounds one request to the source.
	FetchTimeout time.Duration
	// Clock returns the current time. Nil uses time.Now.
	Clock func() time.Time
}

// Cache is a Resolver that remembers the answers of another one.
//
// An answer with keys is served for TTL, an empty answer for NegativeTTL.
// When the source fails, an entry up to StaleTTL old is served, but only if
// it settles the question: an entry that lacks the wanted key is a failed
// lookup, because a stale answer cannot say a key is not known.
//
// A wanted key that is not in a current entry is a miss. An entry fetched
// less than MissRefresh ago is the source's answer for that moment, so the
// miss is final ("not known") and costs no request. An older entry makes the
// cache ask the source again (a miss of a login whose request is in flight
// joins it), and that answer decides. A refresh that fails is a failed
// lookup (ErrKeyUnconfirmed), and so is a miss of the same key of the same
// login inside MissRefresh after it, which does not ask again; a miss of
// another key asks. So a sender that signs with keys nobody has costs at most
// one request per login per MissRefresh while the source answers, and never
// makes a lookup fail; the price is that a key added to the source after the
// entry was fetched, and used before the entry is MissRefresh old, is "not
// known".
//
// Concurrent lookups of one login share one request. That request runs on a
// context of its own, with the values of the caller that started it but not
// its cancellation, bounded by FetchTimeout: a caller whose context ends
// stops waiting and gets its own context's error, while the others keep
// waiting and the answer is still stored.
//
// A Cache is safe for concurrent use. It does no file I/O: Snapshot and Load
// carry its entries to and from a store of the caller's.
type Cache struct {
	cfg CacheConfig
	id  string

	mu      sync.Mutex
	entries map[string]*cacheEntry
	refresh map[refreshKey]time.Time
	flights map[string]*flight
}

// refreshKey names the key of a login a miss refresh was for.
type refreshKey struct{ login, want string }

type cacheEntry struct {
	set     Set
	fetched time.Time
}

type flight struct {
	done chan struct{}
	set  Set
	err  error
}

// NewCache returns a Cache over cfg.Source.
func NewCache(cfg CacheConfig) *Cache {
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = DefaultNegativeTTL
	}
	if cfg.StaleTTL <= 0 {
		cfg.StaleTTL = DefaultStaleTTL
	}
	if cfg.MissRefresh <= 0 {
		cfg.MissRefresh = DefaultMissRefresh
	}
	if cfg.FetchTimeout <= 0 {
		cfg.FetchTimeout = DefaultFetchTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	id := cfg.ID
	if id == "" {
		if s, ok := cfg.Source.(interface{ ID() string }); ok {
			id = s.ID()
		}
	}
	return &Cache{
		cfg:     cfg,
		id:      id,
		entries: make(map[string]*cacheEntry),
		refresh: make(map[refreshKey]time.Time),
		flights: make(map[string]*flight),
	}
}

// Keys implements Resolver.
func (c *Cache) Keys(ctx context.Context, login, want string) (Set, error) {
	return c.lookup(ctx, wire.NormalizeLogin(login), want)
}

// Fresh returns a Resolver over the same entries that always asks the source
// and never serves a stale entry: when the source fails, so does the lookup.
// What it fetches is stored.
func (c *Cache) Fresh() Resolver { return freshView{c} }

type freshView struct{ c *Cache }

func (f freshView) Keys(ctx context.Context, login, _ string) (Set, error) {
	return f.c.fetch(ctx, wire.NormalizeLogin(login))
}

func (c *Cache) lookup(ctx context.Context, login, want string) (Set, error) {
	now := c.cfg.Clock()
	c.mu.Lock()
	e := c.entries[login]
	var cur Set
	var age time.Duration
	if e != nil {
		cur = cloneSet(e.set)
		age = now.Sub(e.fetched)
	}
	c.mu.Unlock()

	if e == nil {
		return c.fetch(ctx, login)
	}
	ttl := c.cfg.TTL
	if len(cur.Keys) == 0 {
		ttl = c.cfg.NegativeTTL
	}
	if age >= ttl {
		set, err := c.fetch(ctx, login)
		if err == nil || errors.Is(err, ErrNoSource) {
			return set, err
		}
		if age < c.cfg.StaleTTL && answers(cur, want) {
			return cur, nil
		}
		return Set{}, err
	}
	if answers(cur, want) {
		return cur, nil
	}
	if age < c.cfg.MissRefresh {
		// The entry is the source's answer from less than MissRefresh ago:
		// asking again would ask about the same moment.
		return cur, nil
	}
	key := refreshKey{login, want}
	c.mu.Lock()
	_, inFlight := c.flights[login]
	if last, ok := c.refresh[key]; ok && !inFlight && now.Sub(last) < c.cfg.MissRefresh {
		c.mu.Unlock()
		return Set{}, fmt.Errorf("%w: a refresh for this key was tried %s ago", ErrKeyUnconfirmed, now.Sub(last).Round(time.Second))
	}
	for k, t := range c.refresh {
		if now.Sub(t) >= c.cfg.MissRefresh {
			delete(c.refresh, k)
		}
	}
	c.refresh[key] = now
	c.mu.Unlock()
	set, err := c.fetch(ctx, login)
	if err != nil && !errors.Is(err, ErrNoSource) {
		return Set{}, fmt.Errorf("%w: %w", ErrKeyUnconfirmed, err)
	}
	return set, err
}

// answers reports whether cur settles a question about want: it is not
// asking for one key, or the key is in the set.
func answers(cur Set, want string) bool {
	if want == "" {
		return true
	}
	_, ok := cur.Source[want]
	return ok
}

// fetch asks the source for login, sharing the request with any other
// lookup of it in flight, and stores a successful answer. The request does
// not end with ctx: only this caller's wait does.
func (c *Cache) fetch(ctx context.Context, login string) (Set, error) {
	c.mu.Lock()
	f, ok := c.flights[login]
	if !ok {
		f = &flight{done: make(chan struct{})}
		c.flights[login] = f
		go c.run(context.WithoutCancel(ctx), login, f)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return cloneSet(f.set), f.err
	case <-ctx.Done():
		select {
		case <-f.done:
			return cloneSet(f.set), f.err
		default:
			return Set{}, ctx.Err()
		}
	}
}

// run makes the request of flight f and stores a successful answer.
func (c *Cache) run(ctx context.Context, login string, f *flight) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.FetchTimeout)
	defer cancel()
	set, err := c.cfg.Source.Keys(ctx, login, "")
	c.mu.Lock()
	delete(c.flights, login)
	if err == nil {
		c.entries[login] = &cacheEntry{set: cloneSet(set), fetched: c.cfg.Clock()}
	}
	f.set, f.err = set, err
	c.mu.Unlock()
	close(f.done)
}

func cloneSet(s Set) Set {
	return Set{Keys: slices.Clone(s.Keys), Source: maps.Clone(s.Source)}
}

// Snapshot is the entries of a Cache as plain data, for a caller to persist.
// It is keyed by source id, then by login.
type Snapshot map[string]map[string]EntrySnapshot

// EntrySnapshot is one cached answer. Keys holds authorized_keys lines and
// Sources the source of each, in the same order.
type EntrySnapshot struct {
	Keys    []string  `json:"keys"`
	Sources []Source  `json:"sources"`
	Fetched time.Time `json:"fetched"`
}

// Snapshot returns the entries of the cache.
func (c *Cache) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	logins := make(map[string]EntrySnapshot, len(c.entries))
	for login, e := range c.entries {
		es := EntrySnapshot{Keys: []string{}, Sources: []Source{}, Fetched: e.fetched}
		for _, k := range e.set.Keys {
			es.Keys = append(es.Keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
			es.Sources = append(es.Sources, e.set.Source[ssh.FingerprintSHA256(k)])
		}
		logins[login] = es
	}
	return Snapshot{c.id: logins}
}

// Load adds the entries of snap that belong to this cache's source. An entry
// the cache already holds is replaced only by a newer one; an entry that does
// not parse is skipped.
func (c *Cache) Load(snap Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for login, es := range snap[c.id] {
		if len(es.Keys) != len(es.Sources) {
			continue
		}
		if old, ok := c.entries[login]; ok && !es.Fetched.After(old.fetched) {
			continue
		}
		var set Set
		ok := true
		for i, line := range es.Keys {
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				ok = false
				break
			}
			set.Add(k, es.Sources[i])
		}
		if ok {
			c.entries[login] = &cacheEntry{set: set, fetched: es.Fetched}
		}
	}
}
