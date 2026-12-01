package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
)

// The files of the config directory are changed by read-modify-write:
// `session use` adds one binding to sessions.json, `login` replaces three
// members of credentials.json and keeps the fourth. The atomic rename of
// writeJSON keeps a file whole, but it does not keep two commands that run at
// the same moment from each writing back what it read, so one of the two
// changes would be lost. Every such change therefore runs under dirLock.
//
// The lock is a file created with O_EXCL, which every platform the binary is
// built for offers, so there is no flock here and no build-tagged fork. A
// lock file has one weakness: a process that dies while it holds the lock
// leaves the file behind. Such a lock is broken, not obeyed: see acquire.

const (
	// lockFile is the lock of a config directory.
	lockFile = "config.lock"
	// lockBreakSuffix names the guard a process holds while it removes a
	// stale lock.
	lockBreakSuffix = ".break"
	// lockStaleAfter is how old a lock may be before a waiting process
	// takes its holder for dead. A holder reads and writes one small file,
	// which takes milliseconds.
	lockStaleAfter = 10 * time.Second
	// lockWait is how long a command waits for the lock. It is longer than
	// lockStaleAfter, so a lock left behind is always broken before a
	// command gives up, and no stale lock can block every later run.
	lockWait = 15 * time.Second
	// lockPollMin and lockPollMax bound the jittered pause between two
	// attempts.
	lockPollMin = 2 * time.Millisecond
	lockPollMax = 20 * time.Millisecond
)

// dirLock is the cross-process lock of a config directory. The zero value is
// not usable; configLock is the one the commands use, and a test builds its
// own with short times.
type dirLock struct {
	staleAfter time.Duration
	wait       time.Duration
}

// configLock is the lock every command takes around a change of a file in
// the config directory.
var configLock = dirLock{staleAfter: lockStaleAfter, wait: lockWait}

// errLocked is what acquire returns when another process held the lock for
// the whole wait.
var errLocked = errors.New("another peerbus command is changing the configuration")

// lockBusy reports whether the failed creation of a lock file means that the
// file exists. On Windows a file that is being deleted answers "access
// denied" for a moment instead.
func lockBusy(err error) bool {
	return errors.Is(err, fs.ErrExist) || (runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission))
}

// sameLockFile reports whether two looks at the lock path saw the same lock:
// a lock file is never written to after its creation, so a different
// modification time is a different file.
func sameLockFile(a, b os.FileInfo) bool {
	return a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

// acquire takes the lock of dir, creating the directory when it is missing,
// and returns the function that gives it back. It waits while another process
// holds the lock, until ctx ends or l.wait has passed (errLocked).
//
// A lock whose holder died is broken after l.staleAfter. Its age is judged
// in two ways, and either is enough: by its modification time, which settles
// an old lock at once, and by this process having watched the same lock file
// for l.staleAfter, which also works when the clock of the file system and
// the clock of this machine disagree.
func (l dirLock) acquire(ctx context.Context, dir string) (release func(), err error) {
	if err := os.MkdirAll(dir, configDirMode); err != nil {
		return nil, fmt.Errorf("create the config directory %s: %w", dir, err)
	}
	path := filepath.Join(dir, lockFile)
	start := time.Now()
	var (
		watched os.FileInfo // the lock file this process is waiting on
		since   time.Time   // when it first saw that file
	)
	for {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		switch {
		case err == nil:
			_ = f.Close()
			// Remember which file is ours, so that release never removes
			// the lock of a process that took over after ours was broken.
			// It is read the way every later look reads it, by path.
			if mine, err := os.Stat(path); err == nil {
				return func() { releaseLock(path, mine) }, nil
			}
			_ = os.Remove(path) // a lock that cannot be told apart is not held
		case !lockBusy(err):
			return nil, fmt.Errorf("lock the config directory %s: %w", dir, err)
		default:
			if info, err := os.Stat(path); err == nil {
				if watched == nil || !sameLockFile(watched, info) {
					watched, since = info, time.Now()
				}
				if time.Since(info.ModTime()) > l.staleAfter || time.Since(since) > l.staleAfter {
					l.breakStale(path, info)
				}
			}
		}
		if time.Since(start) > l.wait {
			return nil, fmt.Errorf("%w (lock file %s)", errLocked, path)
		}
		pause := lockPollMin + rand.N(lockPollMax-lockPollMin)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// releaseLock removes the lock file at path if it is still the one this
// process created.
func releaseLock(path string, mine os.FileInfo) {
	if info, err := os.Stat(path); err == nil && sameLockFile(info, mine) {
		_ = os.Remove(path)
	}
}

// breakStale removes the lock file at path if it is still the file that was
// judged stale. Several waiting processes reach this point together, and a
// plain remove by each of them would also remove the fresh lock that the
// first of them takes a moment later. So one process at a time does it, under
// a guard file of its own, and looks at the lock again once it holds the
// guard. A guard left behind by a process that died in this very step is
// removed when it is old, by whoever finds it.
func (l dirLock) breakStale(path string, stale os.FileInfo) {
	guard := path + lockBreakSuffix
	f, err := os.OpenFile(guard, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if info, serr := os.Stat(guard); serr == nil {
			if age := time.Since(info.ModTime()); age > l.staleAfter || age < -l.staleAfter {
				_ = os.Remove(guard)
			}
		}
		return
	}
	_ = f.Close()
	defer func() { _ = os.Remove(guard) }()
	if info, err := os.Stat(path); err == nil && sameLockFile(info, stale) {
		_ = os.Remove(path)
	}
}

// do runs fn while it holds the lock of dir.
func (l dirLock) do(ctx context.Context, dir string, fn func() error) error {
	release, err := l.acquire(ctx, dir)
	if err != nil {
		return err
	}
	defer release()
	return fn()
}

// UpdateCredentials changes credentials.json: under the lock of the config
// directory it loads the file, runs fn on it and saves the result, so two
// commands that run at the same moment never overwrite each other's change.
// When fn returns an error nothing is written.
func UpdateCredentials(ctx context.Context, dir string, fn func(*Credentials) error) error {
	return configLock.do(ctx, dir, func() error {
		c, err := LoadCredentials(dir)
		if err != nil {
			return err
		}
		if err := fn(&c); err != nil {
			return err
		}
		return SaveCredentials(dir, c)
	})
}

// UpdateBindings changes sessions.json the way UpdateCredentials changes its
// file. fn reports whether it changed anything; the file is written only
// then.
func UpdateBindings(ctx context.Context, dir string, fn func(Bindings) (changed bool, err error)) error {
	return configLock.do(ctx, dir, func() error {
		b, err := LoadBindings(dir)
		if err != nil {
			return err
		}
		changed, err := fn(b)
		if err != nil || !changed {
			return err
		}
		return SaveBindings(dir, b)
	})
}

// The files of the pins and of the key cache.
const (
	pinsFile     = "pins.json"
	keyCacheFile = "keys-cache.json"
)

// LoadPins reads pins.json from dir. A missing file is no pins; a file that
// is not valid is a *ConfigError naming it.
func LoadPins(dir string) (*keys.Pins, error) {
	path := filepath.Join(dir, pinsFile)
	var raw json.RawMessage
	if err := readJSON(path, &raw); err != nil {
		return nil, err
	}
	p, err := keys.ParsePins(raw)
	if err != nil {
		return nil, configErrorf(err, "%s is not valid: delete it or fix it", path)
	}
	return p, nil
}

// UpdatePins changes pins.json the way UpdateCredentials changes its file.
// fn reports whether it changed anything; the file is written (0600) only
// then.
func UpdatePins(ctx context.Context, dir string, fn func(*keys.Pins) (changed bool, err error)) error {
	return configLock.do(ctx, dir, func() error {
		p, err := LoadPins(dir)
		if err != nil {
			return err
		}
		changed, err := fn(p)
		if err != nil || !changed {
			return err
		}
		data, err := p.Marshal()
		if err != nil {
			return fmt.Errorf("encode %s: %w", pinsFile, err)
		}
		return writeJSON(dir, pinsFile, json.RawMessage(data))
	})
}

// LoadKeyCache reads keys-cache.json from dir. A missing file is an empty
// cache. A file that cannot be used is ignored with a warning: the cache only
// saves requests, so it is never worth stopping a command for, and the next
// save replaces it.
func LoadKeyCache(dir string) keys.Snapshot {
	snap := keys.Snapshot{}
	if err := readJSON(filepath.Join(dir, keyCacheFile), &snap); err != nil || snap == nil {
		if err != nil {
			slog.Warn("ignoring the key cache", "err", err)
		}
		return keys.Snapshot{}
	}
	return snap
}

// UpdateKeyCache changes keys-cache.json: under the lock of the config
// directory it loads the file (an unusable one counts as empty, with a
// warning), runs fn on it and saves the result (0600). Two processes that
// save at the same moment keep each other's entries when fn merges into what
// it is given (MergeKeyCache).
func UpdateKeyCache(ctx context.Context, dir string, fn func(keys.Snapshot)) error {
	return configLock.do(ctx, dir, func() error {
		snap := LoadKeyCache(dir)
		fn(snap)
		return writeJSON(dir, keyCacheFile, snap)
	})
}

// MergeKeyCache adds the entries of from to into. For an entry both hold,
// the answer fetched later and the failure that happened later win
// (keys.MergeEntry).
func MergeKeyCache(into, from keys.Snapshot) {
	for id, logins := range from {
		if into[id] == nil {
			into[id] = make(map[string]keys.EntrySnapshot, len(logins))
		}
		for login, e := range logins {
			if old, ok := into[id][login]; ok {
				e = keys.MergeEntry(old, e)
			}
			into[id][login] = e
		}
	}
}

// updateFailure words a failed update of a config file: a *ConfigError (a
// corrupt file) passes as it is and exits 2, anything else is a failed
// operation that starts with what.
func updateFailure(err error, what string) error {
	var ce *ConfigError
	if errors.As(err, &ce) {
		return err
	}
	return failWrap(err, "%s", what)
}
