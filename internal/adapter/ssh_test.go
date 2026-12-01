package adapter

import (
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// publishThrough has the adapter host publish body on topic and fails the
// test when it did not.
func publishThrough(t *testing.T, h *host, topic, body string) {
	t.Helper()
	h.MustCall("bus_publish", map[string]any{"topic": topic, "body": body})
}

// TestAdapters_SSHSignedMessagesShowTheKey: an adapter of either mode that is
// given an SSH signer sends messages that a receiving adapter of either mode
// classifies as signed and shows with the fingerprint of the key.
func TestAdapters_SSHSignedMessagesShowTheKey(t *testing.T) {
	sender := newSSHSender(t)
	fp := sender.signer.Fingerprint()
	verify := []trust.Verifier{trust.SSHVerifier{Keys: &switchableKeys{set: sender.keys}}}

	t.Run("generic sends, cc receives", func(t *testing.T) {
		b := brokertest.New(t)
		cfg := ccCfgFor(t, b, "bob", "work")
		cfg.Verifiers = verify
		bob := startHost(t, newCC, cfg)
		bob.Handshake()
		bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

		acfg := cfgFor(t, b, "alice", "src")
		acfg.Signer = sender.signer
		alice := startHost(t, newGeneric, acfg)
		alice.Handshake()
		publishThrough(t, alice, "t1", "from the generic adapter")

		p := bob.nextMessage()
		if p.Meta[framing.MetaTier] != "signed" || p.Meta[framing.MetaSig] != "sshsig" || p.Meta[framing.MetaKeyFP] != fp {
			t.Fatalf("meta = %v, want tier signed, sig sshsig and key_fp %s", p.Meta, fp)
		}
		if !strings.Contains(p.Content, "sshsig "+fp[:len("SHA256:")+12]) {
			t.Fatalf("content = %q, want the fingerprint in the tier line", p.Content)
		}
	})

	t.Run("cc sends, generic receives", func(t *testing.T) {
		b := brokertest.New(t)
		cfg := cfgFor(t, b, "bob", "work")
		cfg.Verifiers = verify
		bob := startHost(t, newGeneric, cfg)
		bob.Handshake()
		bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

		acfg := ccCfgFor(t, b, "alice", "src")
		acfg.Signer = sender.signer
		alice := startHost(t, newCC, acfg)
		alice.Handshake()
		publishThrough(t, alice, "t1", "from the cc adapter")

		brokertest.Eventually(t, testTimeout, "the message to be drainable", func() bool {
			got := bob.drain()
			if len(got) == 0 {
				return false
			}
			if got[0].Tier != "signed" || got[0].KeyFP != fp {
				t.Fatalf("drained = %+v, want tier signed and key_fp %s", got[0], fp)
			}
			return true
		})
	})
}

// TestGeneric_AcceptSignedDropsFinalAttested: a receiver that accepts signed
// messages only surfaces the signed one, drops an unsigned message, a message
// of an unknown key and one whose keys can never be fetched, and acks them
// all: none of them is held back.
func TestGeneric_AcceptSignedDropsFinalAttested(t *testing.T) {
	b := brokertest.New(t)
	good, stranger, refused := newSSHSender(t), newSSHSender(t), newSSHSender(t)
	source := &switchableKeys{
		set:   good.keys,
		final: map[string]bool{refused.signer.Fingerprint(): true},
	}
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: source}}
	cfg.Accept = client.AcceptSigned
	bob := startHost(t, newGeneric, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "unsigned", nil)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "unknown key", stranger.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "refused keys", refused.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "good", good.signer)

	got := bob.drain()
	if len(got) != 1 || !strings.Contains(got[0].Text, "| good") || got[0].Tier != "signed" || got[0].KeyFP != good.signer.Fingerprint() {
		t.Fatalf("drain = %+v, want the signed message only", got)
	}
	if again := bob.drain(); len(again) != 0 {
		t.Fatalf("drain again = %+v, want nothing", again)
	}
	if c := b.Cursor("bob", "work", topicLog("t1")); c != 4 {
		t.Fatalf("cursor = %d, want 4: the dropped records are acked, not held", c)
	}
}

// TestCC_AcceptSignedHoldsBackOnlyTheUncheckedLog: the cc adapter of a
// receiver that accepts signed messages only drops final attested records,
// holds back the inbox behind a record whose keys are unavailable (never
// acking it) while the topic is pushed, and pushes the held records, in
// order, once the keys are back.
func TestCC_AcceptSignedHoldsBackOnlyTheUncheckedLog(t *testing.T) {
	b := brokertest.New(t)
	good, bad, refused := newSSHSender(t), newSSHSender(t), newSSHSender(t)
	set := good.keys
	for _, k := range bad.keys.Keys {
		set.Add(k, keys.SourceGitHubSigning)
	}
	badFP := bad.signer.Fingerprint()
	source := &switchableKeys{
		set:   set,
		down:  map[string]bool{badFP: true},
		final: map[string]bool{refused.signer.Fingerprint(): true},
	}
	cfg := ccCfgFor(t, b, "bob", "work")
	cfg.Verifiers = []trust.Verifier{trust.SSHVerifier{Keys: source}}
	cfg.Accept = client.AcceptSigned
	bob := startHost(t, newCC, cfg)
	bob.Handshake()
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	inbox := inboxLog("bob/work")

	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "held", bad.signer)
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "behind", good.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "refused keys", refused.signer)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", "topic", good.signer)

	p := bob.nextMessage()
	if !strings.Contains(p.Content, "| topic") || p.Meta[framing.MetaTier] != "signed" {
		t.Fatalf("first push = %+v, want the topic message: the refused one is dropped, the inbox is held", p)
	}
	b.WaitCursor("bob", "work", topicLog("t1"), 2)
	if c := b.Cursor("bob", "work", inbox); c != 0 {
		t.Fatalf("inbox cursor = %d, want 0: a record that could not be checked is never acked", c)
	}

	source.setDown(badFP, false)
	for _, want := range []string{"| held", "| behind"} {
		if p := bob.nextMessage(); !strings.Contains(p.Content, want) || p.Meta[framing.MetaTier] != "signed" {
			t.Fatalf("push = %+v, want %q once the keys are back", p, want)
		}
	}
	b.WaitCursor("bob", "work", inbox, 2)
	bob.noMoreNow()
}
