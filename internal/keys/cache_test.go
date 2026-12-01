package keys_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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

// missKey looks up want for alice and reports the set, whether the source
// was asked, and the error.
func missKey(t *testing.T, c *keys.Cache, src *stubSource, want ssh.PublicKey) (keys.Set, bool, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	before := src.count()
	set, err := c.Keys(ctx, "alice", ssh.FingerprintSHA256(want))
	return set, src.count() != before, err
}

func TestCacheMissRefresh(t *testing.T) {
	old, added := newKey(t), newKey(t)
	tests := []struct {
		name  string
		after time.Duration
		found bool
	}{
		// The entry is the source's answer from less than a minute ago: the
		// miss is final, and the source is not asked.
		{"a key added inside the minute after the fetch is not known", keys.DefaultMissRefresh - time.Second, false},
		// An entry a minute old is asked again, and the new key binds.
		{"a key added later binds through the refresh", keys.DefaultMissRefresh, true},
		{"a key added within the hour binds through the refresh", keys.DefaultTTL - time.Second, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, clock := newStub(), newClock()
			src.put("alice", old)
			c := newCache(src, clock, "src")
			if _, err := lookup(t, c, "alice"); err != nil {
				t.Fatal(err)
			}
			// The key is added on GitHub after the cached lookup.
			src.put("alice", old, added)
			clock.advance(tt.after)
			set, asked, err := missKey(t, c, src, added)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, ok := set.Find(ssh.FingerprintSHA256(added)); ok != tt.found || asked != tt.found {
				t.Fatalf("found %v, source asked %v; want %v", ok, asked, tt.found)
			}
			if !tt.found {
				return
			}
			// The key is now cached, so asking again costs nothing.
			if _, asked, err := missKey(t, c, src, added); err != nil || asked {
				t.Fatalf("err %v, source asked %v", err, asked)
			}
		})
	}
}

// TestCacheRandomKeysNeverFailALookup checks that a sender who signs with a
// new key nobody has, again and again, gets a final "not known" each time
// while the source answers: never a failed lookup, which would hold the
// record back on a receiver that accepts signed messages only, and at most
// one request per minute.
func TestCacheRandomKeysNeverFailALookup(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	const step = 20 * time.Second
	const rounds = 30
	for i := range rounds {
		clock.advance(step)
		set, _, err := missKey(t, c, src, newKey(t))
		if err != nil || len(set.Keys) != 1 {
			t.Fatalf("round %d: %v, %v; want the key not known", i, fingerprints(set), err)
		}
	}
	if limit := 1 + int(rounds*step/keys.DefaultMissRefresh); src.count() > limit {
		t.Fatalf("source asked %d times, want at most %d", src.count(), limit)
	}
}

// TestCacheMissJoinsARefreshInFlight checks that a miss of a key whose
// refresh is still running joins that refresh instead of being held back.
func TestCacheMissJoinsARefreshInFlight(t *testing.T) {
	unknown := newKey(t)
	want := ssh.FingerprintSHA256(unknown)
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	clock.advance(keys.DefaultMissRefresh)
	src.gate = make(chan struct{})
	src.in = make(chan struct{}, 1)

	first := make(chan error, 1)
	go func() {
		_, _, err := missKey(t, c, src, unknown)
		first <- err
	}()
	select {
	case <-src.in:
	case <-time.After(timeout):
		t.Fatal("the refresh did not reach the source")
	}
	// The refresh is in flight until the gate opens. A miss that joins it
	// waits on its own context, which has already ended here, so it reports
	// that context's error; a miss held back would report no context error.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Keys(ended, "alice", want)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the joined wait to end with its context", err)
	}
	close(src.gate)
	if err := <-first; err != nil {
		t.Fatalf("the refresh: err = %v, want the key not known", err)
	}
	if src.count() != 2 {
		t.Fatalf("calls = %d, want 2", src.count())
	}
}

func TestCacheFailedMissRefreshIsFailedLookup(t *testing.T) {
	first, other := newKey(t), newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	clock.advance(keys.DefaultMissRefresh)
	src.fail(errors.New("down"))

	steps := []struct {
		name    string
		advance time.Duration
		key     ssh.PublicKey
		recover bool
		wantErr bool
		asked   bool
	}{
		{"a failed refresh is a failed lookup", 0, first, false, true, true},
		{"the same key inside the minute is held back", 30 * time.Second, first, false, true, false},
		{"another key is held back by the backoff of the login", 0, other, false, true, false},
		{"the source answers again: the same key still waits for its minute", 10 * time.Second, first, true, true, false},
		{"after the minute the refresh decides", 30 * time.Second, first, false, false, true},
		{"the fresh answer settles another key", time.Second, other, false, false, false},
	}
	for _, st := range steps {
		clock.advance(st.advance)
		if st.recover {
			src.fail(nil)
		}
		set, asked, err := missKey(t, c, src, st.key)
		if st.wantErr != errors.Is(err, keys.ErrKeyUnconfirmed) || asked != st.asked {
			t.Fatalf("%s: err %v, source asked %v", st.name, err, asked)
		}
		if !st.wantErr && len(set.Keys) != 1 {
			t.Fatalf("%s: set %v", st.name, fingerprints(set))
		}
	}
}

// TestCacheFinalFailureStaysFinal: a request that fails for good
// (ErrLookupFinal) is final for the lookup that made it and for every lookup
// its backoff answers, missing entry and key miss alike, while a stale entry
// that holds the key still binds. Its backoff lasts NegativeTTL, like an
// answer of "no keys", so the source is asked for the login once per
// NegativeTTL; a failure that can change is never final and is asked again
// after FailBackoff.
func TestCacheFinalFailureStaysFinal(t *testing.T) {
	held, other := newKey(t), newKey(t)
	finalErr := fmt.Errorf("%w: github ssh_signing_keys of alice lists more than 100 keys", keys.ErrLookupFinal)

	t.Run("no entry", func(t *testing.T) {
		src, clock := newStub(), newClock()
		src.fail(finalErr)
		c := newCache(src, clock, "src")
		for i, name := range []string{"the request", "the backoff"} {
			_, asked, err := missKey(t, c, src, held)
			if !errors.Is(err, keys.ErrLookupFinal) || asked != (i == 0) {
				t.Fatalf("%s: err %v, asked %v; want a final failure", name, err, asked)
			}
		}
		clock.advance(keys.DefaultFailBackoff)
		if _, asked, err := missKey(t, c, src, held); !errors.Is(err, keys.ErrLookupFinal) || asked {
			t.Fatalf("past FailBackoff: err %v, asked %v; want the final failure without a request", err, asked)
		}
		clock.advance(keys.DefaultNegativeTTL - keys.DefaultFailBackoff - time.Second)
		if _, asked, err := missKey(t, c, src, held); !errors.Is(err, keys.ErrLookupFinal) || asked {
			t.Fatalf("inside NegativeTTL: err %v, asked %v; want the final failure without a request", err, asked)
		}
		clock.advance(time.Second)
		if _, asked, err := missKey(t, c, src, held); !errors.Is(err, keys.ErrLookupFinal) || !asked {
			t.Fatalf("after NegativeTTL: err %v, asked %v; want a new request", err, asked)
		}
	})
	t.Run("a miss of a stale entry", func(t *testing.T) {
		src, clock := newStub(), newClock()
		src.put("alice", held)
		c := newCache(src, clock, "src")
		if _, err := lookup(t, c, "alice"); err != nil {
			t.Fatal(err)
		}
		clock.advance(keys.DefaultTTL + time.Minute)
		src.fail(finalErr)
		// the stale entry settles the question for the key it holds
		if set, _, err := missKey(t, c, src, held); err != nil || len(set.Keys) != 1 {
			t.Fatalf("held key: set %v err %v, want the stale entry", fingerprints(set), err)
		}
		for _, name := range []string{"miss after the failure", "the same miss again"} {
			_, _, err := missKey(t, c, src, other)
			if !errors.Is(err, keys.ErrLookupFinal) {
				t.Fatalf("%s: err %v, want a final failure", name, err)
			}
		}
	})
	t.Run("a refresh of a miss", func(t *testing.T) {
		src, clock := newStub(), newClock()
		src.put("alice", held)
		c := newCache(src, clock, "src")
		if _, err := lookup(t, c, "alice"); err != nil {
			t.Fatal(err)
		}
		clock.advance(keys.DefaultMissRefresh)
		src.fail(finalErr)
		for i, name := range []string{"the refresh", "the same key inside the minute"} {
			_, asked, err := missKey(t, c, src, other)
			if !errors.Is(err, keys.ErrLookupFinal) || asked != (i == 0) {
				t.Fatalf("%s: err %v, asked %v; want a final failure", name, err, asked)
			}
		}
	})
	t.Run("a refresh of a miss, past the backoff with a longer MissRefresh", func(t *testing.T) {
		// a client's MissRefresh outlasts the backoff: the refresh limit
		// of the key answers alone after the backoff, and still finally
		src, clock := newStub(), newClock()
		src.put("alice", held)
		c := keys.NewCache(keys.CacheConfig{Source: src, ID: "src", MissRefresh: 10 * time.Minute, Clock: clock.Now})
		if _, err := lookup(t, c, "alice"); err != nil {
			t.Fatal(err)
		}
		clock.advance(10 * time.Minute)
		src.fail(finalErr)
		if _, asked, err := missKey(t, c, src, other); !errors.Is(err, keys.ErrLookupFinal) || !asked {
			t.Fatalf("the refresh: err %v, asked %v; want a final failure", err, asked)
		}
		clock.advance(keys.DefaultFailBackoff)
		_, asked, err := missKey(t, c, src, other)
		if !errors.Is(err, keys.ErrLookupFinal) || !errors.Is(err, keys.ErrKeyUnconfirmed) || asked {
			t.Fatalf("the same key after the backoff: err %v, asked %v; want a final failure without a request", err, asked)
		}
		// a later failure that can change (an explicit re-check, which asks
		// inside the backoff) is no longer final for it
		src.fail(errors.New("answered 503 Service Unavailable"))
		before := src.count()
		if _, err := c.Fresh().Keys(context.Background(), "alice", ""); err == nil || src.count() != before+1 {
			t.Fatalf("the re-check: err %v, %d requests; want one that fails", err, src.count()-before)
		}
		if _, _, err := missKey(t, c, src, other); err == nil || errors.Is(err, keys.ErrLookupFinal) {
			t.Fatalf("after a failure that can change: err %v, want a failure that is not final", err)
		}
	})
	t.Run("a failure that can change", func(t *testing.T) {
		src, clock := newStub(), newClock()
		src.fail(errors.New("answered 503 Service Unavailable"))
		c := newCache(src, clock, "src")
		for _, name := range []string{"the request", "the backoff"} {
			if _, _, err := missKey(t, c, src, held); err == nil || errors.Is(err, keys.ErrLookupFinal) {
				t.Fatalf("%s: err %v, want a failure that is not final", name, err)
			}
		}
		clock.advance(keys.DefaultFailBackoff)
		if _, asked, err := missKey(t, c, src, held); err == nil || errors.Is(err, keys.ErrLookupFinal) || !asked {
			t.Fatalf("after FailBackoff: err %v, asked %v; want a new request that fails, not finally", err, asked)
		}
	})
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

// errDown is the error of a source that is down.
var errDown = errors.New("down")

// TestCacheBackoffAfterFailedFetch checks that a failed request for a login
// makes the cache answer every lookup of that login that needs the source
// with a failed lookup, without asking, until FailBackoff has passed: a
// missing entry, an expired one and a miss alike.
func TestCacheBackoffAfterFailedFetch(t *testing.T) {
	held, missing := newKey(t), newKey(t)
	type step struct {
		name    string
		advance time.Duration
		want    ssh.PublicKey // nil asks for every key
		asked   bool
		err     error // nil: the lookup answers
	}
	tests := []struct {
		name  string
		entry bool // alice's keys were fetched before the source went down
		age   time.Duration
		steps []step
	}{
		{
			name: "no entry",
			steps: []step{
				{"the first lookup asks and fails", 0, nil, true, errDown},
				{"every key", 0, nil, false, keys.ErrSourceBackoff},
				{"a key", 10 * time.Second, missing, false, keys.ErrSourceBackoff},
				{"another key", 10 * time.Second, newKey(t), false, keys.ErrSourceBackoff},
				{"after the backoff it asks", keys.DefaultFailBackoff, missing, true, errDown},
				{"and backs off again", time.Second, newKey(t), false, keys.ErrSourceBackoff},
			},
		},
		{
			name: "an expired entry", entry: true, age: brokerTTL,
			steps: []step{
				{"the first lookup asks, and the stale entry answers", 0, held, true, nil},
				{"the stale entry still answers", 0, nil, false, nil},
				{"a key the stale entry lacks", 10 * time.Second, missing, false, keys.ErrSourceBackoff},
				{"after the backoff it asks", keys.DefaultFailBackoff, missing, true, errDown},
			},
		},
		{
			name: "a miss", entry: true, age: keys.DefaultMissRefresh,
			steps: []step{
				{"the refresh asks and fails", 0, missing, true, keys.ErrKeyUnconfirmed},
				{"another key", 0, newKey(t), false, keys.ErrSourceBackoff},
				{"the current entry answers for a key it holds", 0, held, false, nil},
				{"after the backoff another key asks", keys.DefaultFailBackoff, newKey(t), true, keys.ErrKeyUnconfirmed},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, clock := newStub(), newClock()
			c := keys.NewCache(keys.CacheConfig{Source: src, ID: "src", TTL: brokerTTL, Clock: clock.Now})
			if tt.entry {
				src.put("alice", held)
				if _, err := lookup(t, c, "alice"); err != nil {
					t.Fatal(err)
				}
				clock.advance(tt.age)
			}
			src.fail(errDown)
			for _, st := range tt.steps {
				clock.advance(st.advance)
				want := ""
				if st.want != nil {
					want = ssh.FingerprintSHA256(st.want)
				}
				wouldFetch := c.WouldFetch("alice", want)
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				before := src.count()
				_, err := c.Keys(ctx, "alice", want)
				cancel()
				asked := src.count() != before
				if asked != st.asked || wouldFetch != st.asked {
					t.Fatalf("%s: source asked %v, WouldFetch %v; want %v", st.name, asked, wouldFetch, st.asked)
				}
				if (st.err == nil) != (err == nil) || (st.err != nil && !errors.Is(err, st.err)) {
					t.Fatalf("%s: err = %v, want %v", st.name, err, st.err)
				}
			}
		})
	}
}

// brokerTTL is the positive TTL the broker gives its cache.
const brokerTTL = 10 * time.Minute

// TestCacheBackoffEndsWithAnAnswer checks that a successful answer ends the
// backoff of a login: Fresh asks through it, and the next miss asks.
func TestCacheBackoffEndsWithAnAnswer(t *testing.T) {
	src, clock := newStub(), newClock()
	c := newCache(src, clock, "src")
	src.fail(errDown)
	if _, err := lookup(t, c, "alice"); !errors.Is(err, errDown) {
		t.Fatalf("err = %v, want the source's error", err)
	}
	if _, err := lookup(t, c, "alice"); !errors.Is(err, keys.ErrSourceBackoff) {
		t.Fatalf("err = %v, want the backoff", err)
	}
	src.fail(nil)
	src.put("alice", newKey(t))
	if _, err := lookup(t, c.Fresh(), "alice"); err != nil {
		t.Fatalf("Fresh: %v", err)
	}
	clock.advance(keys.DefaultMissRefresh)
	if _, asked, err := missKey(t, c, src, newKey(t)); err != nil || !asked {
		t.Fatalf("a miss after the answer: err %v, source asked %v; want a refresh", err, asked)
	}
}

// TestCacheRandomKeysWhileTheSourceFails checks that a sender who signs with
// a new key nobody has, again and again, while the source fails, costs at
// most one request per FailBackoff: a failed refresh holds back every key of
// the login, not only the one it was for.
func TestCacheRandomKeysWhileTheSourceFails(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	clock.advance(keys.DefaultMissRefresh)
	src.fail(errDown)
	before := src.count()
	const step = 5 * time.Second
	const rounds = 60
	for i := range rounds {
		clock.advance(step)
		if _, _, err := missKey(t, c, src, newKey(t)); !errors.Is(err, keys.ErrKeyUnconfirmed) {
			t.Fatalf("round %d: err = %v, want a failed lookup", i, err)
		}
	}
	if asked, limit := src.count()-before, 1+int(rounds*step/keys.DefaultFailBackoff); asked > limit {
		t.Fatalf("source asked %d times, want at most %d", asked, limit)
	}
}

// TestCacheBackoffShorterThanMissRefresh checks the two limits apart, as on a
// client whose MissRefresh is longer than the backoff: after the backoff
// another key asks, while the key whose refresh failed still waits for its
// MissRefresh.
func TestCacheBackoffShorterThanMissRefresh(t *testing.T) {
	first := newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := keys.NewCache(keys.CacheConfig{Source: src, ID: "src", MissRefresh: 10 * time.Minute, Clock: clock.Now})
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	clock.advance(10 * time.Minute)
	src.fail(errDown)
	if _, asked, err := missKey(t, c, src, first); !errors.Is(err, keys.ErrKeyUnconfirmed) || !asked {
		t.Fatalf("the refresh: err %v, source asked %v", err, asked)
	}
	clock.advance(keys.DefaultFailBackoff)
	if _, asked, _ := missKey(t, c, src, first); asked {
		t.Fatal("the key whose refresh failed asked before its MissRefresh")
	}
	if _, asked, _ := missKey(t, c, src, newKey(t)); !asked {
		t.Fatal("another key did not ask after the backoff")
	}
}

// TestCacheWouldFetch checks the answers of WouldFetch against what a lookup
// does.
func TestCacheWouldFetch(t *testing.T) {
	held := newKey(t)
	src, clock := newStub(), newClock()
	src.put("alice", held)
	c := newCache(src, clock, "src")
	heldFP, otherFP := ssh.FingerprintSHA256(held), ssh.FingerprintSHA256(newKey(t))

	if !c.WouldFetch("Alice", heldFP) {
		t.Error("no entry: WouldFetch = false")
	}
	if _, err := lookup(t, c, "alice"); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		advance time.Duration
		want    string
		fetch   bool
	}{
		{"a held key", 0, heldFP, false},
		{"every key", 0, "", false},
		{"a miss of a fresh entry", 0, otherFP, false},
		{"a miss of an entry a minute old", keys.DefaultMissRefresh, otherFP, true},
		{"a held key of an entry a minute old", 0, heldFP, false},
		{"an expired entry", keys.DefaultTTL, heldFP, true},
	}
	for _, tt := range tests {
		clock.advance(tt.advance)
		if got := c.WouldFetch("alice", tt.want); got != tt.fetch {
			t.Errorf("%s: WouldFetch = %v, want %v", tt.name, got, tt.fetch)
		}
	}
	if src.count() != 1 {
		t.Errorf("WouldFetch asked the source: calls = %d, want 1", src.count())
	}

	// A lookup that would join a request in flight starts none.
	src.gate = make(chan struct{})
	src.in = make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := lookup(t, c, "alice")
		done <- err
	}()
	select {
	case <-src.in:
	case <-time.After(timeout):
		t.Fatal("the request did not reach the source")
	}
	if c.WouldFetch("alice", otherFP) {
		t.Error("a request in flight: WouldFetch = true")
	}
	close(src.gate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestCacheSnapshotCarriesTheBackoff: a failure backoff that lasts goes
// through Snapshot and Load, so a cache loaded inside it asks the source
// nothing until it is over (FailBackoff, NegativeTTL for a final failure), a
// final failure stays final, and a backoff that is over or that a later
// answer ended is left out.
func TestCacheSnapshotCarriesTheBackoff(t *testing.T) {
	for _, tt := range []struct {
		name  string
		err   error
		final bool
		lasts time.Duration
	}{
		{"a failure", errDown, false, keys.DefaultFailBackoff},
		{"a final failure", fmt.Errorf("%w: answered 410 Gone", keys.ErrLookupFinal), true, keys.DefaultNegativeTTL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clock := newClock()
			src := newStub()
			src.err = tt.err
			c := newCache(src, clock, "src")
			if _, err := lookup(t, c, "alice"); !errors.Is(err, tt.err) {
				t.Fatalf("err = %v, want %v", err, tt.err)
			}
			raw, err := json.Marshal(c.Snapshot())
			if err != nil {
				t.Fatal(err)
			}
			var snap keys.Snapshot
			if err := json.Unmarshal(raw, &snap); err != nil {
				t.Fatal(err)
			}

			clock.advance(tt.lasts - time.Second)
			fresh := newStub()
			loaded := newCache(fresh, clock, "src")
			loaded.Load(snap)
			_, err = lookup(t, loaded, "alice")
			if !errors.Is(err, keys.ErrSourceBackoff) || errors.Is(err, keys.ErrLookupFinal) != tt.final {
				t.Fatalf("inside the backoff: err = %v, want a backoff (final %v)", err, tt.final)
			}
			if fresh.count() != 0 {
				t.Fatalf("the loaded cache asked the source %d times inside the backoff", fresh.count())
			}
			if again := loaded.Snapshot()["src"]["alice"]; again.Failed.IsZero() || (again.FailedFinal != "") != tt.final {
				t.Fatalf("the loaded backoff is not saved again: %+v", again)
			}

			clock.advance(time.Second)
			if _, err := lookup(t, loaded, "alice"); err != nil || fresh.count() != 1 {
				t.Fatalf("after the backoff: err %v, %d requests; want one that answers", err, fresh.count())
			}
			if after := loaded.Snapshot()["src"]["alice"]; !after.Failed.IsZero() {
				t.Fatalf("an answer did not end the saved backoff: %+v", after)
			}
		})
	}
}

// TestMergeEntry: the answer fetched later and the failure that happened
// later win, and an answer after the failure ends it.
func TestMergeEntry(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(s), 0).UTC() }
	answer := func(s int, key string) keys.EntrySnapshot {
		return keys.EntrySnapshot{Keys: []string{key}, Sources: []keys.Source{keys.SourceGitHubSigning}, Fetched: at(s)}
	}
	failed := func(e keys.EntrySnapshot, s int, final string) keys.EntrySnapshot {
		e.Failed, e.FailedFinal = at(s), final
		return e
	}
	tests := []struct {
		name       string
		into, from keys.EntrySnapshot
		want       keys.EntrySnapshot
	}{
		{"the later answer wins", answer(1, "a"), answer(2, "b"), answer(2, "b")},
		{"an older answer loses", answer(2, "b"), answer(1, "a"), answer(2, "b")},
		{"a failure after the answer stays", answer(1, "a"), failed(keys.EntrySnapshot{}, 2, "gone"), failed(answer(1, "a"), 2, "gone")},
		{"an answer after the failure ends it", failed(answer(1, "a"), 2, ""), answer(3, "c"), answer(3, "c")},
		{"a failure before the answer is dropped", answer(3, "c"), failed(answer(1, "a"), 2, "gone"), answer(3, "c")},
		{"the later failure wins", failed(answer(1, "a"), 2, ""), failed(answer(1, "a"), 4, "gone"), failed(answer(1, "a"), 4, "gone")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := keys.MergeEntry(tt.into, tt.from)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

// TestCacheSettled: Settled is closed at once when no request for the login
// is in flight, and while one is, only once it has ended and its answer is
// stored.
func TestCacheSettled(t *testing.T) {
	src, clock := newStub(), newClock()
	src.put("alice", newKey(t))
	c := newCache(src, clock, "src")
	select {
	case <-c.Settled("alice"):
	default:
		t.Fatal("nothing in flight: Settled is not closed")
	}

	src.gate = make(chan struct{})
	src.in = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Keys(ctx, "alice", "")
		done <- err
	}()
	select {
	case <-src.in:
	case <-time.After(timeout):
		t.Fatal("the request did not reach the source")
	}
	cancel() // the caller gives up; the request goes on
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the caller's own", err)
	}
	settled := c.Settled("Alice")
	select {
	case <-settled:
		t.Fatal("Settled is closed while the request is in flight")
	default:
	}
	close(src.gate)
	select {
	case <-settled:
	case <-time.After(timeout):
		t.Fatal("Settled is not closed after the request ended")
	}
	if e := c.Snapshot()["src"]["alice"]; e.Fetched.IsZero() || len(e.Keys) != 1 {
		t.Fatalf("after Settled the answer is not stored: %+v", e)
	}
}
