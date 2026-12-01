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
	// DefaultFailBackoff is how long, after a request for a login failed,
	// the cache answers lookups of that login without asking the source. A
	// failure that is final (ErrLookupFinal) is an answer, and its backoff
	// lasts DefaultNegativeTTL, as an answer of "no keys" does.
	DefaultFailBackoff = time.Minute
)

// ErrKeyUnconfirmed reports that a lookup could not say whether a key
// belongs to a login: the source could not be reached, or a refresh for that
// key was tried less than MissRefresh ago and did not answer. It is not
// final, and it is never "not known".
var ErrKeyUnconfirmed = errors.New("keys: the key could not be confirmed")

// ErrSourceBackoff reports that a request for the login failed less than
// FailBackoff ago (NegativeTTL for a final failure), so the source was not
// asked again. On its own it is not final: the lookup failed, and one after
// the backoff asks. The backoff of a final failure wraps that failure too.
var ErrSourceBackoff = errors.New("keys: the source failed moments ago and is not asked again yet")

// Prober is a Resolver that can tell, without asking anyone, whether a
// lookup would make a request to its source. The broker holds one (a Cache
// or a Static) and charges a caller's lookup budget only for a lookup that
// would.
type Prober interface {
	Resolver
	// WouldFetch reports whether Keys(ctx, login, want) would start a
	// request to the source now. A lookup that joins a request in flight
	// starts none.
	WouldFetch(login, want string) bool
}

// CacheConfig configures a Cache. Zero durations take the defaults. The
// other lifetimes are the same everywhere: DefaultNegativeTTL,
// DefaultStaleTTL, DefaultFetchTimeout and DefaultFailBackoff.
type CacheConfig struct {
	// Source is the resolver the cache wraps. Required.
	Source Resolver
	// ID names the source in the cache (the API URL of a GitHub resolver),
	// so two sources never share an entry. Empty uses Source's ID method
	// when it has one.
	ID string
	// TTL is how long an answer with keys is served.
	TTL time.Duration
	// MissRefresh is how old an entry must be before a key miss refreshes
	// it, and the shortest time between two refreshes for one key of one
	// login.
	MissRefresh time.Duration
	// Clock returns the current time. Nil uses time.Now.
	Clock func() time.Time
}

// Cache is a Resolver that remembers the answers of another one.
//
// An answer with keys is served for TTL, an empty answer for
// DefaultNegativeTTL (NegativeTTL below; StaleTTL, FetchTimeout and
// FailBackoff are the other Default constants). When the source fails, an
// entry up to StaleTTL old is served, but only if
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
// another key asks once the backoff of the login (below) is over. So a
// sender that signs with keys nobody has costs at most one source lookup per
// login per MissRefresh while the source answers, and never makes a lookup fail;
// the price is that a key added to the source after the entry was fetched,
// and used before the entry is MissRefresh old, is "not known".
//
// A request for a login that fails starts a backoff of FailBackoff for that
// login: until it ends, no lookup of the login asks the source. A lookup
// that needs the source then fails (ErrSourceBackoff; on a miss also
// ErrKeyUnconfirmed): a missing entry, an expired one that does not settle
// the question (an expired entry up to StaleTTL old that does is served, as
// when the source fails), and a miss of any key. So a source that fails costs
// at most one source lookup per login per FailBackoff, whatever the lookups
// ask for (a lookup of keys.GitHub makes at most two requests). A lookup that would join a request in flight still joins it, and a
// successful answer ends the backoff. Fresh ignores the backoff. A request
// whose error wraps ErrLookupFinal is an answer that cannot change by asking
// again, so it is kept like an answer of "no keys": its backoff lasts
// NegativeTTL, not FailBackoff, and every lookup of the login the backoff
// answers wraps that error as well, as does the refresh limit of a key of the
// login for the rest of its MissRefresh. So a sender whose keys GitHub
// refuses for good (a list longer than one page) costs at most one source
// lookup per login per NegativeTTL, like a sender with no keys.
//
// Concurrent lookups of one login share one request. That request runs on a
// context of its own, with the values of the caller that started it but not
// its cancellation, bounded by FetchTimeout: a caller whose context ends
// stops waiting and gets its own context's error, while the others keep
// waiting and the answer is still stored.
//
// A Cache is safe for concurrent use. It does no file I/O: Snapshot and Load
// carry its entries and the failure backoffs that last to and from a store
// of the caller's, so a process that starts within the backoff of another
// does not ask the source again either.
type Cache struct {
	cfg CacheConfig
	id  string

	mu      sync.Mutex
	entries map[string]*cacheEntry
	refresh map[refreshKey]refreshTry
	flights map[string]*flight
	// failed holds when the last request for a login failed, while its
	// backoff lasts, and its error when that is final (ErrLookupFinal).
	failed map[string]failure
}

// failure is a failed request for a login: when it ended and, when it can
// not change by asking again, its error.
type failure struct {
	at    time.Time
	final error
}

// lasts is how long the backoff of f lasts: FailBackoff, or NegativeTTL when
// f is final, since a final failure is an answer that asking again within
// the window of an answer of "no keys" would only repeat.
func (f failure) lasts() time.Duration {
	if f.final != nil {
		return DefaultNegativeTTL
	}
	return DefaultFailBackoff
}

// refreshKey names the key of a login a miss refresh was for.
type refreshKey struct{ login, want string }

// refreshTry is a miss refresh: when it was tried and, once the request it
// made or joined failed for good (ErrLookupFinal), that error. The refresh
// limit of the key answers with it for the rest of MissRefresh, which may
// outlast the backoff of the failure: the answer it stands for cannot change
// by asking again, so neither can the lookup's.
type refreshTry struct {
	at    time.Time
	final error
}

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
	if cfg.MissRefresh <= 0 {
		cfg.MissRefresh = DefaultMissRefresh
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
		refresh: make(map[refreshKey]refreshTry),
		flights: make(map[string]*flight),
		failed:  make(map[string]failure),
	}
}

var (
	_ Prober = (*Cache)(nil)
	_ Prober = (*Static)(nil)
)

// Keys implements Resolver.
func (c *Cache) Keys(ctx context.Context, login, want string) (Set, error) {
	return c.lookup(ctx, wire.NormalizeLogin(login), want)
}

// Fresh returns a Resolver over the same entries that always asks the source
// and never serves a stale entry: when the source fails, so does the lookup.
// It asks during a backoff too (an explicit re-check), and what it fetches is
// stored; a failure starts a backoff, an answer ends one.
func (c *Cache) Fresh() Resolver { return freshView{c} }

type freshView struct{ c *Cache }

func (f freshView) Keys(ctx context.Context, login, _ string) (Set, error) {
	return f.c.fetch(ctx, wire.NormalizeLogin(login))
}

// WouldFetch implements Prober.
func (c *Cache) WouldFetch(login, want string) bool {
	login = wire.NormalizeLogin(login)
	now := c.cfg.Clock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, inFlight := c.flights[login]; inFlight {
		return false
	}
	return c.decide(now, login, want).step != stepAnswer
}

// lookupStep is what a lookup does, as decide works it out.
type lookupStep int

const (
	// stepAnswer answers with the decision's set and error and asks nobody.
	stepAnswer lookupStep = iota
	// stepFetch asks the source and returns its answer: there is no entry.
	stepFetch
	// stepExpired asks the source because the entry expired; when the
	// source fails, the entry is served if it is stale but settles the
	// question.
	stepExpired
	// stepMiss asks the source because the wanted key is not in an entry
	// that is at least MissRefresh old.
	stepMiss
)

// decision is what a lookup does. set and err are the answer of stepAnswer;
// set is also the entry stepExpired falls back to when stale is true.
type decision struct {
	step  lookupStep
	set   Set
	err   error
	stale bool
}

// decide works out what a lookup of want for login does at now. It changes
// nothing. The caller holds c.mu.
func (c *Cache) decide(now time.Time, login, want string) decision {
	_, inFlight := c.flights[login]
	var backoff error
	if f, ok := c.failed[login]; ok && !inFlight && now.Sub(f.at) < f.lasts() {
		backoff = fmt.Errorf("%w: it failed %s ago", ErrSourceBackoff, now.Sub(f.at).Round(time.Second))
		if f.final != nil {
			// the answer the backoff stands for is final: so is this one
			backoff = fmt.Errorf("%w: %w", f.final, backoff)
		}
	}
	e := c.entries[login]
	if e == nil {
		if backoff != nil {
			return decision{step: stepAnswer, err: backoff}
		}
		return decision{step: stepFetch}
	}
	cur, age := cloneSet(e.set), now.Sub(e.fetched)
	ttl := c.cfg.TTL
	if len(cur.Keys) == 0 {
		ttl = DefaultNegativeTTL
	}
	if age >= ttl {
		stale := age < DefaultStaleTTL && answers(cur, want)
		switch {
		case backoff == nil:
			return decision{step: stepExpired, set: cur, stale: stale}
		case stale:
			return decision{step: stepAnswer, set: cur}
		default:
			return decision{step: stepAnswer, err: backoff}
		}
	}
	if answers(cur, want) || age < c.cfg.MissRefresh {
		// A current entry that holds the key answers. One from less than
		// MissRefresh ago that lacks it is the source's answer for that
		// moment: asking again would ask about the same moment.
		return decision{step: stepAnswer, set: cur}
	}
	if backoff != nil && errors.Is(backoff, ErrLookupFinal) {
		return decision{step: stepAnswer, err: fmt.Errorf("%w: %w", ErrKeyUnconfirmed, backoff)}
	}
	if last, ok := c.refresh[refreshKey{login, want}]; ok && !inFlight && now.Sub(last.at) < c.cfg.MissRefresh {
		err := fmt.Errorf("%w: a refresh for this key was tried %s ago",
			ErrKeyUnconfirmed, now.Sub(last.at).Round(time.Second))
		if last.final != nil {
			err = fmt.Errorf("%w: %w", err, last.final)
		}
		return decision{step: stepAnswer, err: err}
	}
	if backoff != nil {
		return decision{step: stepAnswer, err: fmt.Errorf("%w: %w", ErrKeyUnconfirmed, backoff)}
	}
	return decision{step: stepMiss}
}

func (c *Cache) lookup(ctx context.Context, login, want string) (Set, error) {
	now := c.cfg.Clock()
	c.mu.Lock()
	d := c.decide(now, login, want)
	if d.step == stepAnswer {
		c.mu.Unlock()
		return d.set, d.err
	}
	if d.step == stepMiss {
		for k, t := range c.refresh {
			if now.Sub(t.at) >= c.cfg.MissRefresh {
				delete(c.refresh, k)
			}
		}
		c.refresh[refreshKey{login, want}] = refreshTry{at: now}
	}
	// The request starts, or is joined, under the lock the decision was
	// taken under: a request that ends in between would otherwise be made
	// again, its answer unseen.
	f := c.flightLocked(ctx, login)
	c.mu.Unlock()

	switch d.step {
	case stepFetch:
		return wait(ctx, f)
	case stepExpired:
		set, err := wait(ctx, f)
		if err == nil || errors.Is(err, ErrNoSource) {
			return set, err
		}
		if d.stale {
			return d.set, nil
		}
		return Set{}, err
	default:
		set, err := wait(ctx, f)
		if err != nil && !errors.Is(err, ErrNoSource) {
			return Set{}, fmt.Errorf("%w: %w", ErrKeyUnconfirmed, err)
		}
		return set, err
	}
}

// markRefreshesLocked records on the refresh limits of login's keys the
// outcome of its latest request (its error when that is final, else nil):
// a limit answers with it while it lasts. The caller holds c.mu.
func (c *Cache) markRefreshesLocked(login string, final error) {
	for k, try := range c.refresh {
		if k.login == login {
			try.final = final
			c.refresh[k] = try
		}
	}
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
	f := c.flightLocked(ctx, login)
	c.mu.Unlock()
	return wait(ctx, f)
}

// flightLocked returns the request for login in flight, and starts one when
// there is none. The caller holds c.mu.
func (c *Cache) flightLocked(ctx context.Context, login string) *flight {
	f, ok := c.flights[login]
	if !ok {
		f = &flight{done: make(chan struct{})}
		c.flights[login] = f
		go c.run(context.WithoutCancel(ctx), login, f)
	}
	return f
}

// Settled returns a channel that is closed once no request for login is in
// flight: at once when there is none, else when the one in flight has ended
// and its outcome is stored. A caller whose context ended while it waited
// for a request waits on it to see that outcome before it takes a Snapshot.
func (c *Cache) Settled(login string) <-chan struct{} {
	login = wire.NormalizeLogin(login)
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.flights[login]; ok {
		return f.done
	}
	return closedChan
}

// closedChan is a closed channel, what Settled returns when nothing is in
// flight.
var closedChan = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// wait waits for the answer of f, or for ctx to end.
func wait(ctx context.Context, f *flight) (Set, error) {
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
	ctx, cancel := context.WithTimeout(ctx, DefaultFetchTimeout)
	defer cancel()
	set, err := c.cfg.Source.Keys(ctx, login, "")
	now := c.cfg.Clock()
	c.mu.Lock()
	delete(c.flights, login)
	switch {
	case err == nil:
		c.entries[login] = &cacheEntry{set: cloneSet(set), fetched: now}
		delete(c.failed, login)
		c.markRefreshesLocked(login, nil)
	case errors.Is(err, ErrNoSource):
		// A final answer, not a failure: there is nothing to back off from.
		delete(c.failed, login)
	default:
		for l, f := range c.failed {
			if now.Sub(f.at) >= f.lasts() {
				delete(c.failed, l)
			}
		}
		fl := failure{at: now}
		if errors.Is(err, ErrLookupFinal) {
			fl.final = err
		}
		c.failed[login] = fl
		c.markRefreshesLocked(login, fl.final)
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

// EntrySnapshot is what a Cache holds for one login: the cached answer and
// the failure backoff, either of which may be missing. Keys holds
// authorized_keys lines and Sources the source of each, in the same order;
// Fetched is zero when there is no answer. Failed is when the last request
// failed, zero when no backoff lasts, and FailedFinal the reason when that
// failure was final (ErrLookupFinal).
type EntrySnapshot struct {
	Keys        []string  `json:"keys"`
	Sources     []Source  `json:"sources"`
	Fetched     time.Time `json:"fetched,omitzero"`
	Failed      time.Time `json:"failed,omitzero"`
	FailedFinal string    `json:"failed_final,omitempty"`
}

// MergeEntry returns what into and from say together: the answer fetched
// later, and the failure that happened later, which a later answer ends.
func MergeEntry(into, from EntrySnapshot) EntrySnapshot {
	out := into
	if from.Fetched.After(out.Fetched) {
		out.Keys, out.Sources, out.Fetched = from.Keys, from.Sources, from.Fetched
	}
	if from.Failed.After(out.Failed) {
		out.Failed, out.FailedFinal = from.Failed, from.FailedFinal
	}
	if !out.Failed.After(out.Fetched) {
		out.Failed, out.FailedFinal = time.Time{}, ""
	}
	if out.Keys == nil {
		out.Keys, out.Sources = []string{}, []Source{}
	}
	return out
}

// Snapshot returns the entries of the cache and the failure backoffs that
// last.
func (c *Cache) Snapshot() Snapshot {
	now := c.cfg.Clock()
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
	for login, f := range c.failed {
		if now.Sub(f.at) >= f.lasts() {
			continue
		}
		es, ok := logins[login]
		if !ok {
			es = EntrySnapshot{Keys: []string{}, Sources: []Source{}}
		}
		es.Failed = f.at
		if f.final != nil {
			es.FailedFinal = f.final.Error()
		}
		logins[login] = es
	}
	return Snapshot{c.id: logins}
}

// finalReason is a final failure read back from a Snapshot: its text, and
// ErrLookupFinal for errors.Is.
type finalReason string

func (f finalReason) Error() string { return string(f) }
func (f finalReason) Unwrap() error { return ErrLookupFinal }

// Load adds the entries of snap that belong to this cache's source. An entry
// the cache already holds is replaced only by a newer one; an entry that does
// not parse is skipped. A failure is taken when it is newer than the answer
// and the failure the cache holds for that login, so the backoff it started
// lasts in this process too.
func (c *Cache) Load(snap Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for login, es := range snap[c.id] {
		c.loadFailureLocked(login, es)
		if es.Fetched.IsZero() || len(es.Keys) != len(es.Sources) {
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
			if f, failed := c.failed[login]; failed && !f.at.After(es.Fetched) {
				delete(c.failed, login) // the answer came after the failure
			}
		}
	}
}

// loadFailureLocked takes the failure of es for login when it is the latest
// thing known of that login. The caller holds c.mu.
func (c *Cache) loadFailureLocked(login string, es EntrySnapshot) {
	if es.Failed.IsZero() || !es.Failed.After(es.Fetched) {
		return
	}
	if e, ok := c.entries[login]; ok && !es.Failed.After(e.fetched) {
		return
	}
	if f, ok := c.failed[login]; ok && !es.Failed.After(f.at) {
		return
	}
	fl := failure{at: es.Failed}
	if es.FailedFinal != "" {
		fl.final = finalReason(es.FailedFinal)
	}
	c.failed[login] = fl
}
