package keys_test

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

// stubSource is a Resolver whose answers the test sets.
type stubSource struct {
	mu    sync.Mutex
	sets  map[string]keys.Set
	err   error
	calls int
	ctx   context.Context // the context of the last lookup
	gate  chan struct{}   // when set, a lookup waits for it to be closed or for its context to end
	in    chan struct{}   // when set, receives once per lookup that started
}

func newStub() *stubSource { return &stubSource{sets: make(map[string]keys.Set)} }

func (s *stubSource) put(login string, ks ...ssh.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var set keys.Set
	for _, k := range ks {
		set.Add(k, keys.SourceGitHubSigning)
	}
	s.sets[login] = set
}

func (s *stubSource) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *stubSource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *stubSource) lastCtx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx
}

func (s *stubSource) Keys(ctx context.Context, login, _ string) (keys.Set, error) {
	s.mu.Lock()
	s.calls++
	s.ctx = ctx
	gate, in := s.gate, s.in
	s.mu.Unlock()
	if in != nil {
		in <- struct{}{}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return keys.Set{}, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return keys.Set{}, s.err
	}
	return s.sets[login], nil
}

// testClock is a hand-moved clock.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *testClock {
	return &testClock{now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newCache(src keys.Resolver, clock *testClock, id string) *keys.Cache {
	return keys.NewCache(keys.CacheConfig{Source: src, ID: id, Clock: clock.Now})
}

func TestCacheHitAndExpiry(t *testing.T) {
	k := newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", k)
	c := newCache(src, clock, "src")

	for range 3 {
		set, err := lookup(t, c, "Alice")
		if err != nil || len(set.Keys) != 1 {
			t.Fatalf("lookup = %v, %v", set, err)
		}
	}
	if n := src.count(); n != 1 {
		t.Fatalf("source asked %d times, want 1", n)
	}
	clock.advance(keys.DefaultTTL - time.Second)
	if _, err := lookup(t, c, "alice"); err != nil || src.count() != 1 {
		t.Fatalf("inside the TTL: err %v, calls %d", err, src.count())
	}
	clock.advance(time.Second)
	if _, err := lookup(t, c, "alice"); err != nil || src.count() != 2 {
		t.Fatalf("after the TTL: err %v, calls %d", err, src.count())
	}
}

func TestCacheNegativeEntry(t *testing.T) {
	src, clock := newStub(), newClock()
	c := newCache(src, clock, "src")

	for range 2 {
		set, err := lookup(t, c, "alice")
		if err != nil || len(set.Keys) != 0 {
			t.Fatalf("lookup = %v, %v", set, err)
		}
	}
	if src.count() != 1 {
		t.Fatalf("calls = %d, want 1", src.count())
	}
	clock.advance(keys.DefaultNegativeTTL)
	if _, err := lookup(t, c, "alice"); err != nil || src.count() != 2 {
		t.Fatalf("after the negative TTL: err %v, calls %d", err, src.count())
	}
}

func TestCacheStaleOnError(t *testing.T) {
	k := newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", k)
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	src.fail(errors.New("down"))

	clock.advance(keys.DefaultTTL)
	set, err := lookup(t, c, "alice")
	if err != nil || len(set.Keys) != 1 {
		t.Fatalf("stale lookup = %v, %v", set, err)
	}
	// A stale entry that does settle the question for the wanted key.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if _, err := c.Keys(ctx, "alice", ssh.FingerprintSHA256(k)); err != nil {
		t.Fatalf("stale entry holding want: %v", err)
	}
	// Past the stale limit the failure is reported.
	clock.advance(keys.DefaultStaleTTL)
	if _, err := lookup(t, c, "alice"); err == nil {
		t.Fatal("entry older than the stale limit was served")
	}
}

func TestCacheStaleEntryLackingWantIsFailedLookup(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	src.fail(errors.New("down"))
	clock.advance(keys.DefaultTTL)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := c.Keys(ctx, "alice", ssh.FingerprintSHA256(newKey(t)))
	if err == nil || errors.Is(err, keys.ErrNoSource) {
		t.Fatalf("err = %v, want a failed lookup", err)
	}
}

func TestCacheMissRefresh(t *testing.T) {
	old, added := newKey(t), newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", old)
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	want := ssh.FingerprintSHA256(added)

	// The key is added on GitHub after the cached lookup.
	src.put("alice", old, added)
	clock.advance(10 * time.Second)
	set, err := c.Keys(ctx, "alice", want)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := set.Find(want); !ok {
		t.Fatal("the miss refresh did not find the new key")
	}
	if src.count() != 2 {
		t.Fatalf("calls = %d, want 2", src.count())
	}
	// The key is now cached, so asking again costs nothing.
	if _, err := c.Keys(ctx, "alice", want); err != nil || src.count() != 2 {
		t.Fatalf("err %v, calls %d", err, src.count())
	}
}

func TestCacheSecondMissInsideTheMinute(t *testing.T) {
	known, unknown := newKey(t), newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", known)
	c := newCache(src, clock, "src")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	want := ssh.FingerprintSHA256(unknown)

	// The first lookup fetches and finds the key not known.
	set, err := c.Keys(ctx, "alice", want)
	if err != nil || len(set.Keys) != 1 {
		t.Fatalf("first lookup = %v, %v", set, err)
	}
	// The first miss refresh answers, and the key is still not known.
	clock.advance(time.Second)
	if set, err = c.Keys(ctx, "alice", want); err != nil || len(set.Keys) != 1 {
		t.Fatalf("refresh = %v, %v", set, err)
	}
	if src.count() != 2 {
		t.Fatalf("calls = %d, want 2", src.count())
	}
	// A second miss inside the minute is a failed lookup, not "not known".
	clock.advance(30 * time.Second)
	_, err = c.Keys(ctx, "alice", want)
	if !errors.Is(err, keys.ErrKeyUnconfirmed) {
		t.Fatalf("err = %v, want ErrKeyUnconfirmed", err)
	}
	if src.count() != 2 {
		t.Fatalf("a held-back refresh asked the source: calls = %d", src.count())
	}
	// After the minute the refresh decides.
	clock.advance(time.Minute)
	set, err = c.Keys(ctx, "alice", want)
	if err != nil || len(set.Keys) != 1 {
		t.Fatalf("decisive refresh = %v, %v", set, err)
	}
	if src.count() != 3 {
		t.Fatalf("calls = %d, want 3", src.count())
	}
}

func TestCacheFailedMissRefreshIsFailedLookup(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	src.fail(errors.New("down"))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, err := c.Keys(ctx, "alice", ssh.FingerprintSHA256(newKey(t)))
	if !errors.Is(err, keys.ErrKeyUnconfirmed) {
		t.Fatalf("err = %v, want ErrKeyUnconfirmed", err)
	}
}

func TestCacheNoSourceIsFinalAndNotCached(t *testing.T) {
	src := newStub()
	src.fail(keys.ErrNoSource)
	c := newCache(src, newClock(), "src")
	for range 2 {
		if _, err := lookup(t, c, "alice"); !errors.Is(err, keys.ErrNoSource) {
			t.Fatalf("err = %v, want ErrNoSource", err)
		}
	}
	if src.count() != 2 {
		t.Fatalf("calls = %d, want 2", src.count())
	}
}

func TestCacheFresh(t *testing.T) {
	k := newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", k)
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	fresh := c.Fresh()

	// It always asks.
	if _, err := lookup(t, fresh, "alice"); err != nil || src.count() != 2 {
		t.Fatalf("err %v, calls %d", err, src.count())
	}
	// It never serves a stale entry, and a failure is a failed lookup.
	src.fail(errors.New("down"))
	if _, err := lookup(t, fresh, "alice"); err == nil {
		t.Fatal("Fresh served the entry while the source was down")
	}
	// The ordinary view still has it.
	if set, err := lookup(t, c, "alice"); err != nil || len(set.Keys) != 1 {
		t.Fatalf("cached lookup = %v, %v", set, err)
	}
	// What Fresh fetched is stored.
	src.fail(nil)
	added := newKey(t)
	src.put("alice", k, added)
	if _, err := lookup(t, fresh, "alice"); err != nil {
		t.Fatal(err)
	}
	calls := src.count()
	set, err := lookup(t, c, "alice")
	if err != nil || len(set.Keys) != 2 || src.count() != calls {
		t.Fatalf("after Fresh: %v, %v, calls %d (was %d)", set, err, src.count(), calls)
	}
}

func TestCacheKeepsSourcesApart(t *testing.T) {
	a, b := newKey(t), newKey(t)
	srcA, srcB := newStub(), newStub()
	srcA.put("alice", a)
	srcB.put("alice", b)
	clock := newClock()
	ca, cb := newCache(srcA, clock, "https://one.example"), newCache(srcB, clock, "https://two.example")
	if _, err := lookup(t, ca, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup(t, cb, "alice"); err != nil {
		t.Fatal(err)
	}

	// Each snapshot names its source only, and loading one cache's into the
	// other changes nothing.
	snap := ca.Snapshot()
	if _, ok := snap["https://one.example"]; !ok || len(snap) != 1 {
		t.Fatalf("snapshot = %v", snap)
	}
	cb.Load(snap)
	set, err := lookup(t, cb, "alice")
	if err != nil || len(set.Keys) != 1 || ssh.FingerprintSHA256(set.Keys[0]) != ssh.FingerprintSHA256(b) {
		t.Fatalf("cb = %v, %v", fingerprints(set), err)
	}
}

func TestCacheCoalescesLookups(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	src.gate = make(chan struct{})
	src.in = make(chan struct{}, 1)
	c := newCache(src, clock, "src")

	const n = 8
	var wg, started sync.WaitGroup
	var failed atomic.Int32
	for range n {
		wg.Add(1)
		started.Add(1)
		go func() {
			defer wg.Done()
			started.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			if set, err := c.Keys(ctx, "alice", ""); err != nil || len(set.Keys) != 1 {
				failed.Add(1)
			}
		}()
	}
	started.Wait()
	select {
	case <-src.in:
	case <-time.After(timeout):
		t.Fatal("no lookup reached the source")
	}
	// Let the other callers reach the flight before it is released. A caller
	// that comes later finds the stored entry, so the count holds either way.
	for range 100 {
		runtime.Gosched()
	}
	close(src.gate)
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("%d lookups failed", failed.Load())
	}
	if src.count() != 1 {
		t.Fatalf("source asked %d times, want 1", src.count())
	}
}

// TestCacheRequestOutlivesTheCaller checks that the shared request does not
// run on the context of the caller that started it: when that caller gives
// up, a lookup that joined the request still gets the answer, and the answer
// is stored.
func TestCacheRequestOutlivesTheCaller(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	src.gate = make(chan struct{})
	src.in = make(chan struct{}, 1)
	c := newCache(src, clock, "src")

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leader := make(chan error, 1)
	go func() {
		_, err := c.Keys(leaderCtx, "alice", "")
		leader <- err
	}()
	select {
	case <-src.in:
	case <-time.After(timeout):
		t.Fatal("the lookup did not reach the source")
	}
	cancelLeader()
	select {
	case err := <-leader:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the caller that gave up got %v, want its own context's error", err)
		}
	case <-time.After(timeout):
		t.Fatal("the caller whose context ended kept waiting")
	}
	reqCtx := src.lastCtx()
	if err := reqCtx.Err(); err != nil {
		t.Fatalf("the request ended with its first caller: %v", err)
	}
	if deadline, ok := reqCtx.Deadline(); !ok || deadline.After(time.Now().Add(keys.DefaultFetchTimeout)) {
		t.Fatalf("the request is not bounded by the fetch timeout: %v, %v", deadline, ok)
	}

	// The request is still in flight, so this lookup joins it.
	follower := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		set, err := c.Keys(ctx, "alice", "")
		if err == nil && len(set.Keys) != 1 {
			err = errors.New("no key")
		}
		follower <- err
	}()
	close(src.gate)
	if err := <-follower; err != nil {
		t.Fatalf("the lookup that joined the request: %v", err)
	}
	if set, err := lookup(t, c, "alice"); err != nil || len(set.Keys) != 1 || src.count() != 1 {
		t.Fatalf("stored answer = %v, %v, calls %d (want 1)", set, err, src.count())
	}
}

func TestCacheSnapshotRoundTrip(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", k1, k2)
	c := newCache(src, clock, "src")
	for _, login := range []string{"alice", "bob"} {
		if _, err := lookup(t, c, login); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(c.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snap keys.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}

	empty := newStub()
	loaded := newCache(empty, clock, "src")
	loaded.Load(snap)
	set, err := lookup(t, loaded, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fingerprints(set), []string{fpSource(k1, keys.SourceGitHubSigning), fpSource(k2, keys.SourceGitHubSigning)}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("loaded keys = %v, want %v", got, want)
	}
	// The negative entry came across too.
	if set, err := lookup(t, loaded, "bob"); err != nil || len(set.Keys) != 0 {
		t.Fatalf("bob = %v, %v", set, err)
	}
	if empty.count() != 0 {
		t.Fatalf("loaded cache asked the source %d times", empty.count())
	}
	// An older entry does not replace a newer one, and a broken one is skipped.
	snap["src"]["carol"] = keys.EntrySnapshot{Keys: []string{"not a key"}, Sources: []keys.Source{keys.SourcePinned}, Fetched: clock.Now()}
	loaded.Load(snap)
	if _, err := lookup(t, loaded, "carol"); err != nil || empty.count() != 1 {
		t.Fatalf("carol: err %v, calls %d (want the source asked once)", err, empty.count())
	}
}
