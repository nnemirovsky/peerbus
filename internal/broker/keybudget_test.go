package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// countingKeys is a key resolver of a test that counts its lookups per login
// and answers with the keys set for each login, or with err.
type countingKeys struct {
	mu    sync.Mutex
	sets  map[string]keys.Set
	err   error
	calls map[string]int
}

func newCountingKeys() *countingKeys {
	return &countingKeys{sets: make(map[string]keys.Set), calls: make(map[string]int)}
}

func (c *countingKeys) Keys(_ context.Context, login, _ string) (keys.Set, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls[login]++
	if c.err != nil {
		return keys.Set{}, c.err
	}
	return c.sets[login], nil
}

// WouldFetch says every lookup asks the source: each one is charged.
func (*countingKeys) WouldFetch(string, string) bool { return true }

func (c *countingKeys) count(login string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls[login]
}

// signedPost posts text signed by s from the session of login and returns
// the sig_check the broker stored.
func signedPost(t *testing.T, tb *testBroker, login, session string, s ssh.Signer, text string) string {
	t.Helper()
	payload := payloadText(t, wire.Payload{From: login + "/" + session, To: topicName, Kind: wire.KindTopic, Body: textBody(text)})
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, login, session, payload, sshSig(t, s, payload)))
	check, _ := tb.storedCheck(t, sent.ID)
	return check
}

// TestSend_KeyLookupBudget: the lookups that ask the key source are limited
// per login, before the resolver is called. A post past the budget is
// stored as unverified without a lookup, another login has a budget of its
// own, and the budget fills again with time.
func TestSend_KeyLookupBudget(t *testing.T) {
	alice, bob := newSSHSigner(t), newSSHSigner(t)
	src := newCountingKeys()
	src.sets["alice"] = setOf(keys.SourceGitHubSigning, alice.PublicKey())
	src.sets["bob"] = setOf(keys.SourceGitHubSigning, bob.PublicKey())
	// A resolver whose every lookup would ask the source is charged for
	// every lookup.
	tb := twoPeers(t, withOption(WithKeyResolver(src)))

	for i := range keyLookupBudget {
		if check := signedPost(t, tb, "alice", "laptop", alice, fmt.Sprint("inside ", i)); check != wire.SigCheckVerified {
			t.Fatalf("post %d: sig_check = %q, want verified", i, check)
		}
	}
	if check := signedPost(t, tb, "alice", "laptop", alice, "past the budget"); check != wire.SigCheckUnverified {
		t.Errorf("past the budget: sig_check = %q, want unverified", check)
	}
	if n := src.count("alice"); n != keyLookupBudget {
		t.Errorf("alice's lookups = %d, want %d: the one past the budget reached the resolver", n, keyLookupBudget)
	}
	if check := signedPost(t, tb, "bob", "desk", bob, "own budget"); check != wire.SigCheckVerified {
		t.Errorf("bob: sig_check = %q, want verified", check)
	}
	tb.clock.Advance(keyLookupWindow / keyLookupBudget)
	if check := signedPost(t, tb, "alice", "laptop", alice, "later"); check != wire.SigCheckVerified {
		t.Errorf("after the budget filled: sig_check = %q, want verified", check)
	}
}

// TestSend_CachedLookupsCostNoBudget: a lookup the cache answers costs
// nothing, so a sender whose keys are cached never meets the budget.
func TestSend_CachedLookupsCostNoBudget(t *testing.T) {
	alice := newSSHSigner(t)
	tb := newTestBroker(t, withGitHub(allowPeers))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token, wire.SessionEnsureRequest{Session: "laptop"}))
	tb.gh.AddSigningKey("alice", alice.PublicKey())

	for i := range 2 * keyLookupBudget {
		payload := alicePayload(t, fmt.Sprint("cached ", i))
		sent := decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, token,
			wire.SendRequest{Session: "laptop", Payload: payload, Sig: sshSig(t, alice, payload)}))
		if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckVerified {
			t.Fatalf("post %d: sig_check = %q, want verified", i, check)
		}
	}
	keyRequests := 0
	for _, r := range tb.gh.Requests() {
		if strings.Contains(r, "/users/alice/ssh_signing_keys") {
			keyRequests++
		}
	}
	if keyRequests != 1 {
		t.Errorf("requests for alice's keys = %d, want 1", keyRequests)
	}
}

// TestSend_FailingKeySourceIsAskedOncePerBackoff: while the key source fails,
// posts signed with a new key each time cost at most one request per backoff
// of the cache, not one per post, and each is stored as unverified.
func TestSend_FailingKeySourceIsAskedOncePerBackoff(t *testing.T) {
	src := newCountingKeys()
	src.err = errors.New("rate limited")
	tb := twoPeers(t, withOption(func(s *Service) {
		s.keys = keys.NewCache(keys.CacheConfig{Source: src, ID: "github", TTL: brokerKeyTTL, Clock: s.now})
	}))

	const step = 10 * time.Second
	const posts = 20
	for i := range posts {
		tb.clock.Advance(step)
		if check := signedPost(t, tb, "alice", "laptop", newSSHSigner(t), fmt.Sprint("random key ", i)); check != wire.SigCheckUnverified {
			t.Fatalf("post %d: sig_check = %q, want unverified", i, check)
		}
	}
	if n, limit := src.count("alice"), 1+int(posts*step/keys.DefaultFailBackoff); n > limit {
		t.Errorf("the key source was asked %d times, want at most %d", n, limit)
	}
}
