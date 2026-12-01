package broker

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// switchableKeys is a key resolver whose source a test turns off and on.
type switchableKeys struct {
	down atomic.Bool
	set  keys.Set
}

func (s *switchableKeys) Keys(context.Context, string, string) (keys.Set, error) {
	if s.down.Load() {
		return keys.Set{}, errors.New("the key source is down")
	}
	return s.set, nil
}

// WouldFetch says every lookup asks the source.
func (*switchableKeys) WouldFetch(string, string) bool { return true }

// requireSignedBroker is a broker with the switch on, in which alice's key is
// the one that verifies.
func requireSignedBroker(t *testing.T, alice ssh.Signer, opts ...brokerOption) *testBroker {
	t.Helper()
	opts = append([]brokerOption{withConfig(func(c *Config) {
		c.RequireSigned = true
		c.StaticKeys = "alice=" + keyLine(alice)
	})}, opts...)
	return twoPeers(t, opts...)
}

// TestSend_RequireSignedRefusals: with the switch on, a post that the broker
// did not verify is refused, and nothing is stored or audited.
func TestSend_RequireSignedRefusals(t *testing.T) {
	alice, other := newSSHSigner(t), newSSHSigner(t)
	tb := requireSignedBroker(t, alice)
	payload := alicePayload(t, "refused")

	tests := []struct {
		name string
		send func() reply
		code string
	}{
		{"unsigned", func() reply { return tb.sendPayload(t, "alice", "laptop", payload, nil) }, wire.CodeSignatureRequired},
		{"an hmac signature", func() reply { return tb.sendPayload(t, "alice", "laptop", payload, sign(t, payload)) }, wire.CodeSignatureRequired},
		{"the message form", func() reply {
			return tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindTopic, To: topicName, Body: textBody("x")})
		}, wire.CodeSignatureRequired},
		{"a key that is not the sender's", func() reply {
			return tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, other, payload))
		}, wire.CodeSignatureRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.send()
			wantError(t, r, tt.code)
			if r.status != http.StatusForbidden {
				t.Errorf("status = %d, want %d", r.status, http.StatusForbidden)
			}
		})
	}
	if posts := tb.posts(t); len(posts) != 0 {
		t.Errorf("post events = %v, want none", posts)
	}
	if head := tb.head(t, topicLog(topicName)); head != 0 {
		t.Errorf("head = %d, want 0", head)
	}
	if spent := tb.tokensSpent(); spent != 0 {
		t.Errorf("the refused sends cost %v tokens of the rate limit, want none", spent)
	}
}

// TestSend_RequireSignedVerifiedPasses: a post the broker verified goes
// through.
func TestSend_RequireSignedVerifiedPasses(t *testing.T) {
	alice := newSSHSigner(t)
	tb := requireSignedBroker(t, alice)
	payload := alicePayload(t, "signed")
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, alice, payload)))
	if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckVerified {
		t.Errorf("sig_check = %q, want verified", check)
	}
}

// TestSend_RequireSignedOff: without the switch the same posts are stored.
func TestSend_RequireSignedOff(t *testing.T) {
	tb := twoPeers(t)
	payload := alicePayload(t, "unsigned is fine")
	decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, nil))
}

// TestSend_RequireSignedLookupFailed: a failed key lookup is 503, a retryable
// error, and nothing is stored; once the keys are back the same send passes.
func TestSend_RequireSignedLookupFailed(t *testing.T) {
	alice := newSSHSigner(t)
	src := &switchableKeys{set: setOf(keys.SourceStatic, alice.PublicKey())}
	src.down.Store(true)
	tb := requireSignedBroker(t, alice, withOption(WithKeyResolver(src)))
	payload := alicePayload(t, "keys are down")
	sig := sshSig(t, alice, payload)

	r := tb.sendPayload(t, "alice", "laptop", payload, sig)
	wantError(t, r, wire.CodeKeysUnavailable)
	if r.status != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d", r.status, http.StatusServiceUnavailable)
	}
	if head := tb.head(t, topicLog(topicName)); head != 0 {
		t.Errorf("head = %d, want 0", head)
	}

	src.down.Store(false)
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig))
	if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckVerified {
		t.Errorf("sig_check = %q, want verified", check)
	}
}

// TestSend_RequireSignedRetryDuringOutage: a retry of a stored message gets
// the original reply while the keys cannot be looked up, and the same id
// without the signature is refused, not taken for the stored message.
func TestSend_RequireSignedRetryDuringOutage(t *testing.T) {
	alice := newSSHSigner(t)
	src := &switchableKeys{set: setOf(keys.SourceStatic, alice.PublicKey())}
	tb := requireSignedBroker(t, alice, withOption(WithKeyResolver(src)))
	payload := alicePayload(t, "once")
	sig := sshSig(t, alice, payload)
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig))

	src.down.Store(true)
	if again := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig)); again != sent {
		t.Errorf("retry during the outage = %+v, want %+v", again, sent)
	}
	wantError(t, tb.sendPayload(t, "alice", "laptop", payload, nil), wire.CodeSignatureRequired)
	if posts := tb.posts(t); len(posts) != 1 {
		t.Errorf("post events = %v, want one", posts)
	}
}

// TestSend_RequireSignedSenderRetriesThroughOutage: a client.Sender that gets
// "keys_unavailable" sends the same payload again until the keys are back,
// and the message is stored once.
func TestSend_RequireSignedSenderRetriesThroughOutage(t *testing.T) {
	alice := newSSHSigner(t)
	var failures atomic.Int32
	src := resolverFunc(func(context.Context, string, string) (keys.Set, error) {
		if failures.Add(1) <= 2 {
			return keys.Set{}, errors.New("github is down")
		}
		return setOf(keys.SourceStatic, alice.PublicKey()), nil
	})
	tb := requireSignedBroker(t, alice, withOption(WithKeyResolver(src)))
	signer, err := trust.NewSSHSigner(alice)
	if err != nil {
		t.Fatalf("NewSSHSigner: %v", err)
	}
	sender := &client.Sender{
		Client:     &client.Client{BaseURL: tb.srv.URL, Token: tb.token(t, "alice")},
		Session:    "laptop",
		Peer:       "alice/laptop",
		Signer:     signer,
		RetryDelay: time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	sent, err := sender.Send(ctx, wire.KindTopic, topicName, textBody("through the outage"))
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := failures.Load(); got != 3 {
		t.Errorf("lookups = %d, want 3 (two failures, then the keys)", got)
	}
	if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckVerified {
		t.Errorf("sig_check = %q, want verified", check)
	}
	if head := tb.head(t, topicLog(topicName)); head != 1 {
		t.Errorf("head = %d, want 1", head)
	}
}
