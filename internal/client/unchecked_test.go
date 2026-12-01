package client_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// sshIdentity is a sender's SSH key: the signer of its messages and the set
// of keys a resolver answers for it.
type sshIdentity struct {
	signer trust.SSHSigner
	keys   keys.Set
}

func newSSHIdentity(t *testing.T) sshIdentity {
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
	return sshIdentity{signer: signer, keys: set}
}

// fakeResolver is a key source the test switches off and on, per login or for
// all of them. A lookup of a login it holds no keys for is an empty set.
type fakeResolver struct {
	mu       sync.Mutex
	keys     map[string]keys.Set
	down     bool
	downFor  map[string]bool
	calls    atomic.Int64
	downErr  error         // the error of a lookup while down; nil is a plain failure
	started  chan struct{} // gets a value when a lookup begins
	blocking bool          // a lookup waits for its context
}

func newFakeResolver(ids map[string]sshIdentity) *fakeResolver {
	r := &fakeResolver{keys: make(map[string]keys.Set), downFor: make(map[string]bool)}
	for login, id := range ids {
		r.keys[login] = id.keys
	}
	return r
}

func (r *fakeResolver) setDown(down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.down = down
}

func (r *fakeResolver) setDownFor(login string, down bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.downFor[login] = down
}

func (r *fakeResolver) Keys(ctx context.Context, login, _ string) (keys.Set, error) {
	r.calls.Add(1)
	if r.started != nil {
		select {
		case r.started <- struct{}{}:
		default:
		}
	}
	if r.blocking {
		<-ctx.Done()
		return keys.Set{}, ctx.Err()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down || r.downFor[login] {
		if r.downErr != nil {
			return keys.Set{}, r.downErr
		}
		return keys.Set{}, errors.New("the key source is down")
	}
	return r.keys[login], nil
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)) }

func idOf(n string) string { return strings.Repeat(n, 32) }

// TestReceiverAccept: what each Accept setting does with each kind of record.
func TestReceiverAccept(t *testing.T) {
	bobKey := newSSHIdentity(t)
	hmacSigner, _ := trust.NewHMACSigner(testSecret)
	hmacVerifier, _ := trust.NewHMACVerifier(testSecret)

	for _, tt := range []struct {
		name       string
		accept     client.Accept
		signer     trust.Signer
		knownKey   bool
		down       bool
		final      bool
		wantTier   trust.Tier
		wantShown  bool
		wantErr    bool
		wantSeen   int
		wantUncked bool
	}{
		{name: "any: ssh signed", accept: client.AcceptAny, signer: bobKey.signer, knownKey: true, wantTier: trust.TierSigned, wantShown: true, wantSeen: 1},
		{name: "signed: ssh signed", accept: client.AcceptSigned, signer: bobKey.signer, knownKey: true, wantTier: trust.TierSigned, wantShown: true, wantSeen: 1},
		{name: "signed: hmac signed counts", accept: client.AcceptSigned, signer: hmacSigner, wantTier: trust.TierSigned, wantShown: true, wantSeen: 1},
		{name: "any: unsigned", accept: client.AcceptAny, wantTier: trust.TierAttested, wantShown: true, wantSeen: 1},
		{name: "signed: unsigned is dropped", accept: client.AcceptSigned, wantTier: trust.TierAttested},
		{name: "signed: unknown key is dropped", accept: client.AcceptSigned, signer: bobKey.signer, wantTier: trust.TierAttested},
		{name: "any: unknown key is surfaced", accept: client.AcceptAny, signer: bobKey.signer, wantTier: trust.TierAttested, wantShown: true, wantSeen: 1},
		{name: "any: unchecked is surfaced as attested", accept: client.AcceptAny, signer: bobKey.signer, knownKey: true, down: true, wantTier: trust.TierAttested, wantShown: true, wantSeen: 1, wantUncked: true},
		{name: "signed: unchecked is held back", accept: client.AcceptSigned, signer: bobKey.signer, knownKey: true, down: true, wantTier: trust.TierAttested, wantErr: true, wantUncked: true},
		{name: "signed: a lookup that failed for good is dropped", accept: client.AcceptSigned, signer: bobKey.signer, knownKey: true, down: true, final: true, wantTier: trust.TierAttested},
		{name: "any: a lookup that failed for good is surfaced as attested", accept: client.AcceptAny, signer: bobKey.signer, knownKey: true, down: true, final: true, wantTier: trust.TierAttested, wantShown: true, wantSeen: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ids := map[string]sshIdentity{}
			if tt.knownKey {
				ids["bob"] = bobKey
			}
			res := newFakeResolver(ids)
			res.setDown(tt.down)
			if tt.final {
				res.downErr = fmt.Errorf("%w: answered 401 Unauthorized", keys.ErrLookupFinal)
			}
			r := &client.Receiver{
				Self:      selfPeer,
				Accept:    tt.accept,
				Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: res}, hmacVerifier},
				Dedupe:    client.NewDedupe(),
				Logger:    discardLogger(),
			}
			msg := record(t, idOf("1"), 1, "bob/desk", wire.KindTopic, topicName, tt.signer)
			s, shown, err := r.Examine(context.Background(), msg)
			var unchecked *client.UncheckedError
			if gotErr := errors.As(err, &unchecked); gotErr != tt.wantErr {
				t.Fatalf("err = %v, want an UncheckedError: %v", err, tt.wantErr)
			}
			if unchecked != nil && unchecked.ID != msg.ID {
				t.Errorf("UncheckedError.ID = %q, want %q", unchecked.ID, msg.ID)
			}
			if shown != tt.wantShown || s.Tier != tt.wantTier || s.Unchecked != tt.wantUncked {
				t.Errorf("shown %v tier %s unchecked %v, want %v %s %v", shown, s.Tier, s.Unchecked, tt.wantShown, tt.wantTier, tt.wantUncked)
			}
			if n := r.Dedupe.Len(); n != tt.wantSeen {
				t.Errorf("the seen-id cache holds %d ids, want %d: a record that was dropped or held back is not marked as seen", n, tt.wantSeen)
			}
		})
	}
}

// TestReceiverFilterHandsOverWhatCameBeforeAnUncheckedRecord: the middle
// record cannot be checked; the first is returned with its ack, the third is
// not examined and covered by no ack; once the lookup works, the second and
// third come through and the first is a duplicate of one that is still
// unacked.
func TestReceiverFilterHandsOverWhatCameBeforeAnUncheckedRecord(t *testing.T) {
	aliceKey, bobKey := newSSHIdentity(t), newSSHIdentity(t)
	res := newFakeResolver(map[string]sshIdentity{"alice": aliceKey, "bob": bobKey})
	res.setDownFor("bob", true)
	r := &client.Receiver{
		Self:      selfPeer,
		Accept:    client.AcceptSigned,
		Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: res}},
		Dedupe:    client.NewDedupe(),
		Logger:    discardLogger(),
	}
	ctx := context.Background()
	m1 := record(t, idOf("1"), 1, "alice/laptop", wire.KindTopic, topicName, aliceKey.signer)
	m2 := record(t, idOf("2"), 2, "bob/desk", wire.KindTopic, topicName, bobKey.signer)
	m3 := record(t, idOf("3"), 3, "alice/laptop", wire.KindTopic, topicName, aliceKey.signer)
	batch := []wire.Message{m1, m2, m3}

	surface, acks, err := filterAll(ctx, r, batch)
	var unchecked *client.UncheckedError
	if !errors.As(err, &unchecked) || unchecked.ID != m2.ID {
		t.Fatalf("err = %v, want an UncheckedError for the second record", err)
	}
	if len(surface) != 1 || surface[0].Message.ID != m1.ID {
		t.Fatalf("surface = %d records, want just the first", len(surface))
	}
	if len(acks) != 1 || acks[0].Seq != 1 {
		t.Fatalf("acks = %+v, want the topic up to 1 and no further: the record that was held back is not covered", acks)
	}
	if n := r.Dedupe.Len(); n != 1 {
		t.Fatalf("the seen-id cache holds %d ids, want 1 (only the first)", n)
	}

	res.setDownFor("bob", false)
	surface, acks, err = filterAll(ctx, r, batch)
	if err != nil {
		t.Fatalf("Filter after the recovery: %v", err)
	}
	if len(surface) != 2 || surface[0].Message.ID != m2.ID || surface[1].Message.ID != m3.ID {
		t.Fatalf("surface = %d records, want the second and third (the first is a duplicate)", len(surface))
	}
	if len(acks) != 1 || acks[0].Seq != 3 {
		t.Fatalf("acks = %+v, want the topic up to 3", acks)
	}
}

// TestReceiverCancelledContextEndsABlockedLookup: a lookup that never answers
// ends with the caller's context, and under AcceptSigned the record is held
// back, not acked.
func TestReceiverCancelledContextEndsABlockedLookup(t *testing.T) {
	key := newSSHIdentity(t)
	res := newFakeResolver(map[string]sshIdentity{"bob": key})
	res.blocking = true
	res.started = make(chan struct{}, 1)
	r := &client.Receiver{
		Self:      selfPeer,
		Accept:    client.AcceptSigned,
		Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: res, Timeout: time.Hour}},
		Dedupe:    client.NewDedupe(),
		Logger:    discardLogger(),
	}
	msg := record(t, idOf("1"), 1, "bob/desk", wire.KindTopic, topicName, key.signer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := r.Examine(ctx, msg)
		done <- err
	}()
	select {
	case <-res.started:
	case <-time.After(testTimeout):
		t.Fatal("the lookup did not start")
	}
	cancel()
	select {
	case err := <-done:
		var unchecked *client.UncheckedError
		if !errors.As(err, &unchecked) {
			t.Fatalf("err = %v, want an UncheckedError", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("a cancelled context did not end the lookup")
	}
}

func sendSigned(t *testing.T, c *client.Client, key sshIdentity, text string) {
	t.Helper()
	s := &client.Sender{Client: c, Session: "desk", Peer: "bob/desk", Signer: key.signer, RetryDelay: time.Millisecond}
	if _, err := s.Send(testContext(t), wire.KindTopic, topicName, []byte(`"`+text+`"`)); err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
}

// TestFollowerHoldsBackAnUncheckedRecordUntilItCanBeChecked: the follower of
// a receiver that accepts signed messages only does not ack a record whose
// keys cannot be looked up. It attaches again and again, and surfaces the
// record once, when the key source answers.
func TestFollowerHoldsBackAnUncheckedRecordUntilItCanBeChecked(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	bobKey := newSSHIdentity(t)
	res := newFakeResolver(map[string]sshIdentity{"bob": bobKey})
	res.setDown(true)
	sendSigned(t, bob, bobKey, "held")

	h := newHarness(t, alice, nil)
	h.f.Receiver.Accept = client.AcceptSigned
	h.f.Receiver.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: res}}
	h.start()

	// the follower keeps attaching: the lookup is made again each time
	brokertest.Eventually(t, testTimeout, "the follower to try the record again", func() bool {
		return res.calls.Load() >= 3
	})
	h.expectNothing()
	if n := unread(t, alice); n != 1 {
		t.Fatalf("unread = %d, want 1: a record that could not be checked is never acked", n)
	}

	res.setDown(false)
	h.expect("held")
	waitUnread(t, alice, 0)
	h.expectNothing()
	if n := h.f.Receiver.Dedupe.Len(); n != 0 {
		t.Errorf("the seen-id cache holds %d ids after the ack", n)
	}
}

// TestFollowerHeldPauseIsAtLeastHeldPause: a log held back is read again
// after HeldPause at the soonest, however short the backoff: while the key
// cache backs off, a sooner read would only make the broker send the held log
// once more. The default is the cache's failure backoff.
func TestFollowerHeldPauseIsAtLeastHeldPause(t *testing.T) {
	if client.DefaultHeldPause != keys.DefaultFailBackoff {
		t.Fatalf("DefaultHeldPause = %v, want the failure backoff of the key cache, %v", client.DefaultHeldPause, keys.DefaultFailBackoff)
	}
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	bobKey := newSSHIdentity(t)
	res := newFakeResolver(map[string]sshIdentity{"bob": bobKey})
	res.setDown(true)
	sendSigned(t, bob, bobKey, "held")

	const heldPause = 300 * time.Millisecond
	h := newHarness(t, alice, nil)
	h.f.HeldPause = heldPause
	h.f.Receiver.Accept = client.AcceptSigned
	h.f.Receiver.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: res}}
	h.start()
	select {
	case <-h.connected:
	case <-time.After(testTimeout):
		t.Fatal("the follower did not attach")
	}
	first := time.Now()
	select {
	case <-h.connected:
		if gap := time.Since(first); gap < heldPause {
			t.Fatalf("the held log was read again after %v, want at least %v", gap, heldPause)
		}
	case <-time.After(testTimeout):
		t.Fatal("the follower did not attach again to read the held log")
	}
	if n := res.calls.Load(); n < 1 {
		t.Fatalf("the record was looked up %d times", n)
	}
}

// TestFollowerDropsAFinalAttestedRecordUnderAcceptSigned: a record that is
// definitely not signed is acked and never handed to the handler, and the
// signed one behind it is.
func TestFollowerDropsAFinalAttestedRecordUnderAcceptSigned(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	bobKey := newSSHIdentity(t)
	res := newFakeResolver(map[string]sshIdentity{"bob": bobKey})

	sendText(t, bob, "desk", "bob/desk", topicName, "plain")
	sendSigned(t, bob, bobKey, "signed")

	h := newHarness(t, alice, nil)
	h.f.Receiver.Accept = client.AcceptSigned
	h.f.Receiver.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: res}}
	h.start()
	h.expect("signed")
	waitUnread(t, alice, 0)
	h.expectNothing()
}

// fpKeys answers every lookup with one set and fails the lookups of the key
// fingerprints the test marks.
type fpKeys struct {
	mu   sync.Mutex
	set  keys.Set
	down map[string]bool
}

func newFPKeys(ids ...sshIdentity) *fpKeys {
	k := &fpKeys{down: make(map[string]bool)}
	for _, id := range ids {
		for _, pk := range id.keys.Keys {
			k.set.Add(pk, keys.SourceGitHubSigning)
		}
	}
	return k
}

func (k *fpKeys) setDown(fp string, down bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.down[fp] = down
}

func (k *fpKeys) Keys(_ context.Context, _, want string) (keys.Set, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.down[want] {
		return keys.Set{}, errors.New("the key source is down")
	}
	return k.set, nil
}

// TestReceiverFilterHoldsBackOnlyTheLogOfAnUncheckedRecord: an unchecked
// record in the inbox holds back the inbox from it on, and the topic behind
// it in the batch is examined and acked as usual.
func TestReceiverFilterHoldsBackOnlyTheLogOfAnUncheckedRecord(t *testing.T) {
	good, bad := newSSHIdentity(t), newSSHIdentity(t)
	res := newFPKeys(good, bad)
	res.setDown(bad.signer.Fingerprint(), true)
	r := &client.Receiver{
		Self:      selfPeer,
		Accept:    client.AcceptSigned,
		Verifiers: []trust.Verifier{trust.SSHVerifier{Keys: res}},
		Dedupe:    client.NewDedupe(),
		Logger:    discardLogger(),
	}
	inbox := []wire.Message{
		record(t, idOf("1"), 1, "bob/desk", wire.KindDirect, selfPeer, good.signer),
		record(t, idOf("2"), 2, "bob/desk", wire.KindDirect, selfPeer, bad.signer),
		record(t, idOf("3"), 3, "bob/desk", wire.KindDirect, selfPeer, good.signer),
	}
	topic := []wire.Message{
		record(t, idOf("4"), 1, "bob/desk", wire.KindTopic, topicName, good.signer),
		record(t, idOf("5"), 2, "bob/desk", wire.KindTopic, topicName, good.signer),
	}
	surface, acks, err := filterAll(context.Background(), r, append(append([]wire.Message{}, inbox...), topic...))
	var unchecked *client.UncheckedError
	if !errors.As(err, &unchecked) || unchecked.ID != idOf("2") || unchecked.Log != inbox[1].Log || unchecked.Seq != 2 {
		t.Fatalf("err = %v, want the UncheckedError of the second inbox record", err)
	}
	var shown []string
	for _, s := range surface {
		shown = append(shown, s.Message.ID[:1])
	}
	if strings.Join(shown, ",") != "1,4,5" {
		t.Fatalf("surface = %v, want the first inbox record and both topic records", shown)
	}
	want := []wire.AckEntry{{Log: inbox[0].Log, Seq: 1}, {Log: topic[0].Log, Seq: 2}}
	if len(acks) != 2 || acks[0] != want[0] || acks[1] != want[1] {
		t.Fatalf("acks = %+v, want %+v: the inbox no further than before the record held back, the topic in full", acks, want)
	}
}

func sendSignedTo(t *testing.T, c *client.Client, key sshIdentity, kind wire.Kind, to, text string) {
	t.Helper()
	s := &client.Sender{Client: c, Session: "desk", Peer: "bob/desk", Signer: key.signer, RetryDelay: time.Millisecond}
	if _, err := s.Send(testContext(t), kind, to, []byte(`"`+text+`"`)); err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
}

// TestFollowerKeepsOtherLogsFlowingWhileOneIsHeld: a record in the inbox
// that cannot be checked holds back the inbox only. The topic, which the
// stream sends after the inbox, is consumed, backlog and live, and the inbox
// record behind the held one waits for it; once the keys are back both
// inbox records come, in order.
func TestFollowerKeepsOtherLogsFlowingWhileOneIsHeld(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	good, bad := newSSHIdentity(t), newSSHIdentity(t)
	res := newFPKeys(good, bad)
	res.setDown(bad.signer.Fingerprint(), true)
	sendSignedTo(t, bob, bad, wire.KindDirect, selfPeer, "held")
	sendSignedTo(t, bob, good, wire.KindDirect, selfPeer, "behind")
	sendSignedTo(t, bob, good, wire.KindTopic, topicName, "topic-1")

	h := newHarness(t, alice, nil)
	h.f.Receiver.Accept = client.AcceptSigned
	h.f.Receiver.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: res}}
	h.start()

	h.expect("topic-1")
	sendSignedTo(t, bob, good, wire.KindTopic, topicName, "topic-2")
	h.expect("topic-2")
	h.expectNothing()
	waitUnread(t, alice, 2)

	res.setDown(bad.signer.Fingerprint(), false)
	h.expect("held", "behind")
	waitUnread(t, alice, 0)
	h.expectNothing()
}

// TestFollowerReadsPastAHeldLogWhosePauseEndsFirst: the pause of a held log
// that ends while its backlog is still arriving does not end the attach
// before the logs behind it. The inbox (sent first by the broker) holds the
// unchecked record; the stream is cut off right behind it until the pause is
// over, as when the held backlog takes longer than the pause to arrive. The
// topic record behind it must reach the handler before the follower attaches
// again, or a held log with a long backlog would starve every log behind it
// on every attach.
func TestFollowerReadsPastAHeldLogWhosePauseEndsFirst(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	good, bad := newSSHIdentity(t), newSSHIdentity(t)
	res := newFPKeys(good, bad)
	res.setDown(bad.signer.Fingerprint(), true)
	const heldText = "held-back"
	sendSignedTo(t, bob, bad, wire.KindDirect, selfPeer, heldText)
	sendSignedTo(t, bob, good, wire.KindTopic, topicName, "topic-1")

	// the first stream stops right behind the held record until released
	gate := &streamGate{marker: []byte(heldText), release: make(chan struct{})}
	alice.HTTP = &http.Client{Transport: gate}

	h := newHarness(t, alice, nil)
	events := make(chan string, 100)
	h.f.Receiver.Accept = client.AcceptSigned
	h.f.Receiver.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: res}}
	h.f.OnConnect = func() { events <- "connect" }
	handler := h.f.Handler
	h.f.Handler = func(ctx context.Context, s trust.Surfaced) error {
		var text string
		_ = json.Unmarshal(s.Payload.Body, &text)
		events <- text
		return handler(ctx, s)
	}
	var fired atomic.Bool
	client.SetFollowerAfterFunc(h.f, func(_ time.Duration, end func()) func() bool {
		if fired.CompareAndSwap(false, true) {
			// the pause is over before the rest of the backlog came
			end()
			close(gate.release)
		}
		return func() bool { return false }
	})
	h.start()

	var got []string
	for len(got) < 3 {
		select {
		case ev := <-events:
			got = append(got, ev)
		case <-time.After(testTimeout):
			t.Fatalf("events %v, want connect, topic-1, connect", got)
		}
	}
	if strings.Join(got, ",") != "connect,topic-1,connect" {
		t.Fatalf("events %v, want the topic record before the next attach: the attach ended before the log behind the held one", got)
	}
	if n := unread(t, alice); n != 1 {
		t.Fatalf("unread = %d, want 1: the held record only", n)
	}
}

// streamGate is a transport whose first event stream stops right behind the
// bytes that end the event holding marker, until release is closed or the
// stream is closed. Every other request and stream passes through.
type streamGate struct {
	marker  []byte
	release chan struct{}
	gated   atomic.Bool
}

func (g *streamGate) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || req.URL.Path != wire.PathStream || !g.gated.CompareAndSwap(false, true) {
		return resp, err
	}
	resp.Body = &gatedBody{body: resp.Body, marker: g.marker, release: g.release, done: req.Context().Done(), closed: make(chan struct{})}
	return resp, nil
}

// gatedBody passes a body through up to the end of the first event that
// holds marker, then holds the rest back until release or Close.
type gatedBody struct {
	body    io.ReadCloser
	marker  []byte
	release <-chan struct{}
	done    <-chan struct{}

	seen      []byte // what passed before the gate engaged
	pending   []byte // what was read past the gate
	engaged   bool
	closed    chan struct{}
	closeOnce sync.Once
}

func (b *gatedBody) Read(p []byte) (int, error) {
	if b.engaged {
		select {
		case <-b.closed:
			return 0, io.ErrClosedPipe
		default:
		}
		select {
		case <-b.release:
		case <-b.closed:
			return 0, io.ErrClosedPipe
		case <-b.done:
			return 0, io.ErrClosedPipe
		}
		if len(b.pending) > 0 {
			n := copy(p, b.pending)
			b.pending = b.pending[n:]
			return n, nil
		}
		return b.body.Read(p)
	}
	n, err := b.body.Read(p)
	all := append(b.seen, p[:n]...)
	if i := bytes.Index(all, b.marker); i >= 0 {
		if j := bytes.Index(all[i:], []byte("\n\n")); j >= 0 {
			cut := i + j + 2 - len(b.seen)
			b.pending = append(b.pending, p[cut:n]...)
			b.engaged = true
			return cut, err
		}
	}
	b.seen = all
	return n, err
}

func (b *gatedBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return b.body.Close()
}
