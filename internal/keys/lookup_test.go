package keys_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"golang.org/x/crypto/ssh"
)

// countingResolver answers with a fixed set and counts its calls.
type countingResolver struct {
	set   keys.Set
	err   error
	calls atomic.Int32
}

func (c *countingResolver) Keys(context.Context, string, string) (keys.Set, error) {
	c.calls.Add(1)
	return c.set, c.err
}

func TestLookup(t *testing.T) {
	ctx := context.Background()
	pinKey, ghKey := newKey(t), newKey(t)
	var ghSet keys.Set
	ghSet.Add(ghKey, keys.SourceGitHubSigning)
	pinsFor := func(login string) ([]ssh.PublicKey, error) {
		if login == "alice" {
			return []ssh.PublicKey{pinKey}, nil
		}
		return nil, nil
	}

	t.Run("pins win and next is not asked", func(t *testing.T) {
		next := &countingResolver{set: ghSet}
		l := keys.Lookup{Pins: func(_ context.Context, login string) ([]ssh.PublicKey, error) { return pinsFor(login) }, Next: next}
		set, err := l.Keys(ctx, "alice", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, src, ok := set.Find(ssh.FingerprintSHA256(pinKey)); !ok || src != keys.SourcePinned {
			t.Errorf("pinned key: found=%v source=%q", ok, src)
		}
		if _, _, ok := set.Find(ssh.FingerprintSHA256(ghKey)); ok {
			t.Error("a github key bound next to pins")
		}
		if next.calls.Load() != 0 {
			t.Error("next was asked although the login has pins")
		}
	})
	t.Run("no pins asks next", func(t *testing.T) {
		next := &countingResolver{set: ghSet}
		l := keys.Lookup{Pins: func(_ context.Context, login string) ([]ssh.PublicKey, error) { return pinsFor(login) }, Next: next}
		set, err := l.Keys(ctx, "bob", "")
		if err != nil || len(set.Keys) != 1 || next.calls.Load() != 1 {
			t.Fatalf("set=%v err=%v calls=%d", set, err, next.calls.Load())
		}
	})
	t.Run("no pins and no next is no source", func(t *testing.T) {
		l := keys.Lookup{Pins: func(_ context.Context, login string) ([]ssh.PublicKey, error) { return pinsFor(login) }}
		if _, err := l.Keys(ctx, "bob", ""); !errors.Is(err, keys.ErrNoSource) {
			t.Errorf("err = %v, want ErrNoSource", err)
		}
		if _, err := (keys.Lookup{}).Keys(ctx, "bob", ""); !errors.Is(err, keys.ErrNoSource) {
			t.Errorf("zero Lookup err = %v, want ErrNoSource", err)
		}
	})
	t.Run("a pins read error is a failed lookup", func(t *testing.T) {
		next := &countingResolver{set: ghSet}
		boom := errors.New("disk on fire")
		l := keys.Lookup{Pins: func(context.Context, string) ([]ssh.PublicKey, error) { return nil, boom }, Next: next}
		_, err := l.Keys(ctx, "bob", "")
		if !errors.Is(err, boom) || errors.Is(err, keys.ErrNoSource) {
			t.Errorf("err = %v, want the read error and not ErrNoSource", err)
		}
		if next.calls.Load() != 0 {
			t.Error("next was asked after a failed pins read")
		}
	})
	t.Run("next errors pass through", func(t *testing.T) {
		boom := errors.New("offline")
		l := keys.Lookup{Next: &countingResolver{err: boom}}
		if _, err := l.Keys(ctx, "bob", ""); !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
	})
}
