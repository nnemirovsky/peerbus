package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

// lockPath is the lock file of a config directory.
func lockPath(dir string) string { return filepath.Join(dir, lockFile) }

// plantLock creates a lock file in dir as a process that died would have
// left it, with the given modification time.
func plantLock(t *testing.T, dir string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath(dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(lockPath(dir), mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TestUpdateBindingsConcurrently: many writers each add their own binding.
// Without the lock each would write back the file it read, and all but the
// last change of a round would be lost.
func TestUpdateBindingsConcurrently(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	const writers, each = 12, 4
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				key := fmt.Sprintf("/work/%d/%d", w, i)
				errs <- UpdateBindings(context.Background(), dir, func(b Bindings) (bool, error) {
					b[key] = fmt.Sprintf("s%d", w)
					return true, nil
				})
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("UpdateBindings: %v", err)
		}
	}
	got, err := LoadBindings(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != writers*each {
		t.Fatalf("%d of %d bindings survived", len(got), writers*each)
	}
	if exists(lockPath(dir)) {
		t.Fatal("the lock file was left behind")
	}
}

// TestUpdateCredentialsConcurrently: a login and a secret change at the same
// moment both land, although each writes the whole file.
func TestUpdateCredentialsConcurrently(t *testing.T) {
	for round := range 20 {
		dir := filepath.Join(t.TempDir(), "config")
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for _, change := range []func(*Credentials) error{
			func(c *Credentials) error { c.Token, c.Login = "t0k3n", "alice"; return nil },
			func(c *Credentials) error { c.HMACSecret = secret32; return nil },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- UpdateCredentials(context.Background(), dir, change)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("UpdateCredentials: %v", err)
			}
		}
		got, err := LoadCredentials(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got.Token != "t0k3n" || got.Login != "alice" || got.HMACSecret != secret32 {
			t.Fatalf("round %d: one change was lost: %+v", round, got)
		}
	}
}

// TestUpdateWaitsForTheLock: an update does not touch the file while another
// holder has the lock, and goes through when the lock is given back.
func TestUpdateWaitsForTheLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	release, err := configLock.acquire(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- UpdateBindings(context.Background(), dir, func(b Bindings) (bool, error) {
			b["/work"] = "laptop"
			return true, nil
		})
	}()
	select {
	case err := <-done:
		t.Fatalf("the update did not wait for the lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	if exists(filepath.Join(dir, bindingsFile)) {
		t.Fatal("the file was written while the lock was held")
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("UpdateBindings: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the update did not go through after the lock was given back")
	}
	if got, _ := LoadBindings(dir); got["/work"] != "laptop" {
		t.Fatalf("bindings = %v", got)
	}
}

// TestUpdateWritesNothingOnError: a change that fails, or reports no change,
// leaves the file alone and gives the lock back.
func TestUpdateWritesNothingOnError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	boom := errors.New("boom")
	if err := UpdateCredentials(context.Background(), dir, func(*Credentials) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("UpdateCredentials = %v, want boom", err)
	}
	if err := UpdateBindings(context.Background(), dir, func(Bindings) (bool, error) { return true, boom }); !errors.Is(err, boom) {
		t.Fatalf("UpdateBindings = %v, want boom", err)
	}
	if err := UpdateBindings(context.Background(), dir, func(Bindings) (bool, error) { return false, nil }); err != nil {
		t.Fatalf("UpdateBindings without a change: %v", err)
	}
	for _, name := range []string{credentialsFile, bindingsFile, lockFile} {
		if exists(filepath.Join(dir, name)) {
			t.Errorf("%s exists after failed updates", name)
		}
	}

	// a corrupt file is a configuration error, and the lock is given back
	if err := writeFile(dir, credentialsFile, "{not json"); err != nil {
		t.Fatal(err)
	}
	var ce *ConfigError
	if err := UpdateCredentials(context.Background(), dir, func(*Credentials) error { return nil }); !errors.As(err, &ce) {
		t.Fatalf("UpdateCredentials on a corrupt file = %v, want a ConfigError", err)
	}
	if exists(lockPath(dir)) {
		t.Fatal("the lock file was left behind")
	}
}

// TestStaleLockIsBroken: a lock left behind by a process that died never
// blocks a later command. An old one is broken at once; one whose age cannot
// be read from its time (the clock of the file system is ahead) is broken
// after it was watched unchanged for the stale time.
func TestStaleLockIsBroken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mtime time.Time
		lock  dirLock
		least time.Duration
	}{
		{"old by its time", time.Now().Add(-time.Hour), configLock, 0},
		{"time in the future", time.Now().Add(time.Hour), dirLock{staleAfter: 100 * time.Millisecond, wait: 10 * time.Second}, 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "config")
			plantLock(t, dir, tc.mtime)
			start := time.Now()
			release, err := tc.lock.acquire(context.Background(), dir)
			if err != nil {
				t.Fatalf("acquire over a stale lock: %v", err)
			}
			if took := time.Since(start); took < tc.least || took > 5*time.Second {
				t.Errorf("acquire took %v, want at least %v and far less than the stale time of a live lock", took, tc.least)
			}
			if !exists(lockPath(dir)) {
				t.Fatal("no lock file while the lock is held")
			}
			release()
			if exists(lockPath(dir)) || exists(lockPath(dir)+lockBreakSuffix) {
				t.Fatal("a lock file was left behind")
			}
		})
	}
}

// TestStaleLockWithManyWaiters: several commands find the same stale lock at
// once. One of them breaks it, none removes the fresh lock of another, and
// every change lands.
func TestStaleLockWithManyWaiters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	plantLock(t, dir, time.Now().Add(-time.Hour))
	const writers = 12
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- UpdateBindings(context.Background(), dir, func(b Bindings) (bool, error) {
				b[fmt.Sprintf("/work/%d", w)] = "laptop"
				return true, nil
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("UpdateBindings: %v", err)
		}
	}
	if got, _ := LoadBindings(dir); len(got) != writers {
		t.Fatalf("%d of %d bindings survived", len(got), writers)
	}
}

// TestStaleBreakGuardLeftBehind: a process died while it was breaking a stale
// lock and left its guard. The guard is removed when it is old, and the lock
// is taken on the next attempt.
func TestStaleBreakGuardLeftBehind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	old := time.Now().Add(-time.Hour)
	plantLock(t, dir, old)
	guard := lockPath(dir) + lockBreakSuffix
	if err := os.WriteFile(guard, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(guard, old, old); err != nil {
		t.Fatal(err)
	}
	release, err := configLock.acquire(context.Background(), dir)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	release()
	if exists(lockPath(dir)) || exists(guard) {
		t.Fatal("a lock file was left behind")
	}
}

// TestLockHeldByALiveProcess: a fresh lock is obeyed. The wait ends with an
// error that names the lock file, or with the context.
func TestLockHeldByALiveProcess(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	release, err := configLock.acquire(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	impatient := dirLock{staleAfter: time.Hour, wait: 100 * time.Millisecond}
	if _, err := impatient.acquire(context.Background(), dir); !errors.Is(err, errLocked) {
		t.Fatalf("acquire = %v, want errLocked", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := configLock.acquire(ctx, dir)
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("acquire = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("acquire did not end with its context")
	}
	if !exists(lockPath(dir)) {
		t.Fatal("a waiter removed the lock of a live holder")
	}
}

// TestReleaseLeavesAForeignLock: a holder whose lock was broken (it was
// slower than the stale time) does not remove the lock of the process that
// took over.
func TestReleaseLeavesAForeignLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	release, err := configLock.acquire(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	// another process broke the lock and took it
	if err := os.Remove(lockPath(dir)); err != nil {
		t.Fatal(err)
	}
	plantLock(t, dir, time.Now().Add(time.Minute))
	release()
	if !exists(lockPath(dir)) {
		t.Fatal("release removed a lock it did not hold")
	}
}

// TestLockNeedsAUsableDirectory: a config directory that cannot be created is
// an error at once, not a wait.
func TestLockNeedsAUsableDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := configLock.acquire(context.Background(), filepath.Join(file, "config")); err == nil || errors.Is(err, errLocked) {
		t.Fatalf("acquire below a file = %v, want an error about the directory", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("acquire waited for a directory that cannot exist")
	}
}

// TestSessionUseConcurrently: agents started together in several directories
// each run `session use`. Every one of them reports its binding, and every
// binding is in the file.
func TestSessionUseConcurrently(t *testing.T) {
	b := brokertest.New(t)
	base := user(t, b, "alice")
	const agents, rounds = 6, 5
	want := map[string]string{}
	for round := range rounds {
		envs := make([]*cliEnv, agents)
		for i := range envs {
			env := newCLIEnv(t)
			env.vars = base.vars // one config directory for all of them
			envs[i] = env
			want[env.cwd] = fmt.Sprintf("agent-%d-%d", round, i)
		}
		results := make([]result, agents)
		var wg sync.WaitGroup
		for i, env := range envs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i] = runCLI(t, env, "session", "use", want[env.cwd])
			}()
		}
		wg.Wait()
		for _, r := range results {
			r.wantCode(t, 0)
		}
	}
	got, err := LoadBindings(base.configDir())
	if err != nil {
		t.Fatal(err)
	}
	for dir, name := range want {
		if got[dir] != name {
			t.Errorf("the binding of %s is %q, want %q", dir, got[dir], name)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d bindings in the file, want %d", len(got), len(want))
	}
}

// TestUpdateKeyCacheKeepsBothSaves: two processes that save the key cache at
// the same moment keep each other's entries.
func TestUpdateKeyCacheKeepsBothSaves(t *testing.T) {
	dir := t.TempDir()
	const logins = 8
	var wg sync.WaitGroup
	for i := range logins {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap := keys.Snapshot{"https://api.example": {
				fmt.Sprintf("user%d", i): {Keys: []string{}, Sources: []keys.Source{}, Fetched: time.Unix(int64(100+i), 0).UTC()},
			}}
			if err := UpdateKeyCache(context.Background(), dir, func(into keys.Snapshot) { MergeKeyCache(into, snap) }); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := LoadKeyCache(dir)["https://api.example"]; len(got) != logins {
		t.Fatalf("the cache holds %d entries, want %d: %v", len(got), logins, got)
	}
}

// TestMergeKeyCacheKeepsTheNewerEntry and a corrupt file is ignored.
func TestMergeKeyCacheKeepsTheNewerEntry(t *testing.T) {
	older := keys.EntrySnapshot{Keys: []string{"a"}, Sources: []keys.Source{keys.SourceGitHubAuth}, Fetched: time.Unix(1, 0).UTC()}
	newer := keys.EntrySnapshot{Keys: []string{"b"}, Sources: []keys.Source{keys.SourceGitHubAuth}, Fetched: time.Unix(2, 0).UTC()}
	into := keys.Snapshot{"s": {"alice": newer}}
	MergeKeyCache(into, keys.Snapshot{"s": {"alice": older}})
	if into["s"]["alice"].Keys[0] != "b" {
		t.Fatalf("an older entry replaced a newer one: %v", into)
	}
	into = keys.Snapshot{"s": {"alice": older}}
	MergeKeyCache(into, keys.Snapshot{"s": {"alice": newer}})
	if into["s"]["alice"].Keys[0] != "b" {
		t.Fatalf("a newer entry did not replace an older one: %v", into)
	}
}

func TestLoadKeyCacheIgnoresACorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, keyCacheFile), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadKeyCache(dir); len(got) != 0 {
		t.Fatalf("LoadKeyCache = %v, want an empty cache", got)
	}
	if err := UpdateKeyCache(context.Background(), dir, func(keys.Snapshot) {}); err != nil {
		t.Fatalf("UpdateKeyCache over a corrupt file: %v", err)
	}
}

func TestUpdatePins(t *testing.T) {
	dir := t.TempDir()
	_, pub := newTestSSHSigner(t)
	line := string(ssh.MarshalAuthorizedKey(pub))
	add := func(broker string) {
		t.Helper()
		err := UpdatePins(context.Background(), dir, func(p *keys.Pins) (bool, error) {
			_, err := p.Add(broker, "bob", line)
			return true, err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("http://one.example")
	add("http://two.example")
	p, err := LoadPins(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keys("http://one.example", "bob")) != 1 || len(p.Keys("http://two.example", "bob")) != 1 || len(p.Keys("http://three.example", "bob")) != 0 {
		t.Fatalf("pins = %v", p)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(dir, pinsFile)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("pins.json: %v, %v; want 0600", info, err)
		}
	}
	// nothing is written when fn reports no change, or fails
	before, _ := os.ReadFile(filepath.Join(dir, pinsFile))
	if err := UpdatePins(context.Background(), dir, func(*keys.Pins) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if err := UpdatePins(context.Background(), dir, func(p *keys.Pins) (bool, error) {
		p.Remove("http://one.example", "bob", ssh.FingerprintSHA256(pub))
		return true, errors.New("boom")
	}); err == nil {
		t.Fatal("an error of fn was swallowed")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, pinsFile)); string(after) != string(before) {
		t.Fatalf("pins.json changed without a save:\n%s\n%s", before, after)
	}
	// a corrupt file is a *ConfigError
	if err := os.WriteFile(filepath.Join(dir, pinsFile), []byte("[1]"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ce *ConfigError
	if err := UpdatePins(context.Background(), dir, func(*keys.Pins) (bool, error) { return true, nil }); !errors.As(err, &ce) {
		t.Fatalf("err = %v, want a *ConfigError", err)
	}
}
