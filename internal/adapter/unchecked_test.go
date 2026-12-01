package adapter

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// sshSender is a sender's SSH key: the signer of its messages and the set of
// keys a resolver answers for it.
type sshSender struct {
	signer trust.SSHSigner
	keys   keys.Set
}

func newSSHSender(t *testing.T) sshSender {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := trust.NewSSHSigner(s)
	if err != nil {
		t.Fatal(err)
	}
	var set keys.Set
	set.Add(s.PublicKey(), keys.SourceGitHubSigning)
	return sshSender{signer: signer, keys: set}
}

// switchableKeys is a key source that answers with one set for every login
// and fails for the lookups of the key fingerprints the test marks.
type switchableKeys struct {
	mu   sync.Mutex
	set  keys.Set
	down map[string]bool
	// final marks the fingerprints whose lookup fails for good
	// (keys.ErrLookupFinal).
	final map[string]bool
}

func (s *switchableKeys) setDown(fp string, down bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.down[fp] = down
}

func (s *switchableKeys) Keys(_ context.Context, _, want string) (keys.Set, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.final[want] {
		return keys.Set{}, fmt.Errorf("%w: the source refuses the keys", keys.ErrLookupFinal)
	}
	if s.down[want] {
		return keys.Set{}, errors.New("the key source is down")
	}
	return s.set, nil
}

// TestGeneric_UncheckedRecordIsNeitherPendingNorAcked: a receiver that
// accepts signed messages only cannot check the second record of three. The
// drain hands over the first and leaves the other two unexamined and not
// pending; while the keys stay unavailable no drain acks past the first
// record, and when they are back the other two come, once each.
func TestGeneric_UncheckedRecordIsNeitherPendingNorAcked(t *testing.T) {
	b := brokertest.New(t)
	// both keys are alice's: the source fails for the lookups of the second
	first, second := newSSHSender(t), newSSHSender(t)
	set := first.keys
	for _, k := range second.keys.Keys {
		set.Add(k, keys.SourceGitHubSigning)
	}
	secondFP := second.signer.Fingerprint()
	source := &switchableKeys{set: set, down: map[string]bool{secondFP: true}}
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: source}}
	cfg.Accept = client.AcceptSigned
	var mode *genericMode
	bob := startHost(t, func(cfg Config) (Mode, error) {
		m, err := newGeneric(cfg)
		if err != nil {
			return nil, err
		}
		mode = m.(*genericMode)
		return m, nil
	}, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "first", first.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "second", second.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "third", first.signer)

	got, more := bob.drainMore()
	if len(got) != 1 || !strings.Contains(got[0].Text, "| first") || got[0].Tier != "signed" || !more {
		t.Fatalf("first drain = %+v more %v, want the first record only, and more to come", got, more)
	}
	if acks, ids, seen := pendingOf(mode); acks != 1 || ids != 1 || seen != 1 {
		t.Fatalf("pending acks %d ids %d seen %d, want 1 1 1: only what was handed over", acks, ids, seen)
	}

	for range 2 {
		r := bob.Call("bus_drain", map[string]any{})
		if !r.IsError {
			t.Fatalf("a drain that starts at an unchecked record returned %s, want an error", r.Text)
		}
		if c := b.Cursor("bob", "work", topicLog("t1")); c != 1 {
			t.Fatalf("cursor = %d, want 1: the record that could not be checked is never acked", c)
		}
		if acks, ids, seen := pendingOf(mode); acks != 0 || ids != 0 || seen != 0 {
			t.Fatalf("pending acks %d ids %d seen %d, want none: the unchecked record is not pending", acks, ids, seen)
		}
	}

	source.setDown(secondFP, false)
	got = bob.drain()
	if len(got) != 2 || !strings.Contains(got[0].Text, "| second") || !strings.Contains(got[1].Text, "| third") {
		t.Fatalf("drain after the recovery = %+v, want the second and third record", got)
	}
	if again := bob.drain(); len(again) != 0 {
		t.Fatalf("a record came twice: %+v", again)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 3 {
		t.Fatalf("cursor = %d, want 3", c)
	}
}

// TestGeneric_OtherLogsFlowWhileOneIsHeld: an unchecked record in the inbox
// holds back the inbox only. The drain hands over the topic, which the broker
// pages after the inbox (one record per page here, so the pages behind the
// held record must leave the inbox out), and leaves the inbox record behind
// the held one unexamined; once the keys are back both inbox records come, in
// order, and nothing comes twice.
func TestGeneric_OtherLogsFlowWhileOneIsHeld(t *testing.T) {
	b := brokertest.New(t, brokertest.WithPageBytes(1))
	good, bad := newSSHSender(t), newSSHSender(t)
	set := good.keys
	for _, k := range bad.keys.Keys {
		set.Add(k, keys.SourceGitHubSigning)
	}
	badFP := bad.signer.Fingerprint()
	source := &switchableKeys{set: set, down: map[string]bool{badFP: true}}
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: source}}
	cfg.Accept = client.AcceptSigned
	var mode *genericMode
	bob := startHost(t, func(cfg Config) (Mode, error) {
		m, err := newGeneric(cfg)
		if err != nil {
			return nil, err
		}
		mode = m.(*genericMode)
		return m, nil
	}, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	inbox := wire.LogRef{Kind: wire.KindDirect, Name: "bob/work"}

	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "held", bad.signer)
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "behind", good.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "topic-1", good.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "topic-2", good.signer)

	got, more := bob.drainMore()
	if len(got) != 2 || !strings.Contains(got[0].Text, "| topic-1") || !strings.Contains(got[1].Text, "| topic-2") || !more {
		t.Fatalf("first drain = %+v more %v, want both topic records, and more to come", got, more)
	}
	if acks, ids, seen := pendingOf(mode); acks != 1 || ids != 2 || seen != 2 {
		t.Fatalf("pending acks %d ids %d seen %d, want 1 2 2: the topic only", acks, ids, seen)
	}

	// the next drain acks the topic and nothing of the inbox
	r := bob.Call("bus_drain", map[string]any{})
	if !r.IsError {
		t.Fatalf("a drain with nothing but the held inbox returned %s, want an error", r.Text)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 2 {
		t.Fatalf("topic cursor = %d, want 2", c)
	}
	if c := b.Cursor("bob", "work", inbox); c != 0 {
		t.Fatalf("inbox cursor = %d, want 0: the record that could not be checked is never acked", c)
	}

	source.setDown(badFP, false)
	got = bob.drain()
	if len(got) != 2 || !strings.Contains(got[0].Text, "| held") || !strings.Contains(got[1].Text, "| behind") {
		t.Fatalf("drain after the recovery = %+v, want the two inbox records", got)
	}
	if again := bob.drain(); len(again) != 0 {
		t.Fatalf("a record came twice: %+v", again)
	}
	if c := b.Cursor("bob", "work", inbox); c != 2 {
		t.Fatalf("inbox cursor = %d, want 2", c)
	}
}
