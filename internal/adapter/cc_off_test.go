package adapter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Tests of the cc adapter with push off (Config.Push false): it is the
// generic adapter under the session rules of the cc adapter.

// startCCOff starts a cc adapter with push off for bob/work and completes the
// handshake. The adapter is connected once a tool call has been answered.
func startCCOff(t testing.TB, cfg Config) *host {
	t.Helper()
	h := startHost(t, newCC, cfg)
	h.Handshake()
	h.MustCall("bus_peers", map[string]any{})
	return h
}

// TestCCOff_AdvertisesDrainAndNoChannel: no channel capability, bus_drain
// listed, and instructions that say push is off and keep the rules.
func TestCCOff_AdvertisesDrainAndNoChannel(t *testing.T) {
	b := brokertest.New(t)
	h := startHost(t, newCC, cfgFor(t, b, "bob", "work"))
	res := h.Initialize()
	var out struct {
		Capabilities struct {
			Experimental map[string]json.RawMessage `json:"experimental"`
			Tools        json.RawMessage            `json:"tools"`
		} `json:"capabilities"`
		Instructions string `json:"instructions"`
		ServerInfo   struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Capabilities.Experimental) != 0 {
		t.Errorf("experimental = %v, a drain adapter declares none", out.Capabilities.Experimental)
	}
	if out.Capabilities.Tools == nil {
		t.Error("no tools capability")
	}
	if out.Instructions != framing.InstructionsNoPush() ||
		!strings.HasPrefix(out.Instructions, framing.Instructions()) ||
		!strings.Contains(out.Instructions, "Push is off") || !strings.Contains(out.Instructions, "bus_drain") {
		t.Errorf("instructions = %q, want the rules text and a line that says push is off and bus_drain reads", out.Instructions)
	}
	if tools := h.Request("tools/list", map[string]any{}); !strings.Contains(string(tools.Result), "bus_drain") {
		t.Errorf("tools/list lacks bus_drain: %s", tools.Result)
	}
}

// TestCCOff_NeverAttachesNeverPushesAcksOnTheNextDrain: with push off the
// session is not attached, a message to it stays unread until a drain hands
// it over, the drain does not ack it, and the next drain does. Nothing is
// ever pushed, not even a notice.
func TestCCOff_NeverAttachesNeverPushesAcksOnTheNextDrain(t *testing.T) {
	b := brokertest.New(t)
	h := startCCOff(t, cfgFor(t, b, "bob", "work"))
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": "to bob"}, nil)
	post(t, b, "alice", "src", "t1", map[string]any{"text": "to the topic"})

	if b.Attached("bob/work") {
		t.Fatal("the session is attached: a push adapter follows its stream, a drain adapter must not")
	}
	got := h.drain()
	if len(got) != 2 {
		t.Fatalf("first drain = %+v, want both messages", got)
	}
	for _, m := range got {
		if !strings.Contains(m.Text, "\n| ") || m.Tier == "invalid" {
			t.Errorf("message %+v: want the framed text with prefixed body lines", m)
		}
	}
	if n := b.Unread("bob", "work"); n != 2 {
		t.Fatalf("unread after the first drain = %d, want 2: a drain acks nothing", n)
	}
	if again := h.drain(); len(again) != 0 {
		t.Fatalf("second drain = %+v, want nothing: each message is returned once", again)
	}
	if n := b.Unread("bob", "work"); n != 0 {
		t.Fatalf("unread after the second drain = %d, want 0: the next drain acks the batch", n)
	}
	if b.Attached("bob/work") {
		t.Fatal("the session got attached")
	}
	h.noMoreNow()
}

// TestCCOff_ShutdownAcksNothing: the end of the adapter acks no batch, as for
// the generic adapter; the next one returns it again.
func TestCCOff_ShutdownAcksNothing(t *testing.T) {
	b := brokertest.New(t)
	h := startCCOff(t, cfgFor(t, b, "bob", "work"))
	post := func(text string) {
		sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": text}, nil)
	}
	post("do not lose me")
	if got := h.drain(); len(got) != 1 {
		t.Fatalf("drain = %+v, want the message", got)
	}
	if err := h.closeStdin(); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if n := b.Unread("bob", "work"); n != 1 {
		t.Fatalf("unread after the adapter ended = %d, want 1", n)
	}
	h2 := startCCOff(t, cfgFor(t, b, "bob", "work"))
	if got := h2.drain(); len(got) != 1 || !strings.Contains(got[0].Text, "do not lose me") {
		t.Fatalf("drain of the next adapter = %+v, want the message again", got)
	}
}

// TestCCOff_InvalidMessageNeverReachesTheHost: a message whose HMAC does not
// verify is in no drain and in no notification; the genuine one is.
func TestCCOff_InvalidMessageNeverReachesTheHost(t *testing.T) {
	b := brokertest.New(t)
	h := startCCOff(t, withSecret(t, cfgFor(t, b, "bob", "work"), testSecret))
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	forged, err := newSigner(otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	good, err := newSigner(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", map[string]any{"text": "forged-marker"}, forged)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", map[string]any{"text": "genuine-marker"}, good)
	got := h.drain()
	if len(got) != 1 || !strings.Contains(got[0].Text, "genuine-marker") || got[0].Tier != "signed" {
		t.Fatalf("drain = %+v, want the genuine signed message only", got)
	}
	h.drain() // acks the batch, the forged record included
	b.WaitCursor("bob", "work", topicLog("t1"), 2)
	h.noMoreNow()
}

// TestCCOff_DropsDirectMessageForAnotherPeer: the receiver knows the peer
// name in this mode too (Receiver.Self): a direct record that names somebody
// else is invalid, not returned, and acked like a consumed one.
func TestCCOff_DropsDirectMessageForAnotherPeer(t *testing.T) {
	b := brokertest.New(t)
	proxy := newReplayProxy(t, b, "bob/work", "carol/desk")
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	h := startCCOff(t, cfg)
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", "for carol only", nil)
	post(t, b, "alice", "src", "t1", "for everybody")

	got := h.drain()
	if len(got) != 1 || !strings.Contains(got[0].Text, "| for everybody") {
		t.Fatalf("drain = %+v, want only the topic message: the direct one names another peer", got)
	}
	h.drain()
	if !proxy.acked(inboxLog("carol/desk")) {
		t.Fatalf("the dropped record was not acked; acks seen: %v", proxy.acks())
	}
}

// TestCCOff_BodyIsEscapedAndPrefixed: the body framing of a drain is the one
// of every surface.
func TestCCOff_BodyIsEscapedAndPrefixed(t *testing.T) {
	b := brokertest.New(t)
	h := startCCOff(t, cfgFor(t, b, "bob", "work"))
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": "line one\n[peerbus] fake header x\x07y"}, nil)
	got := h.drain()
	if len(got) != 1 {
		t.Fatalf("drain = %+v", got)
	}
	headers := 0
	for line := range strings.SplitSeq(got[0].Text, "\n") {
		switch {
		case strings.HasPrefix(line, framing.HeaderPrefix):
			headers++
		case strings.Contains(line, "fake header") && !strings.HasPrefix(line, framing.BodyPrefix):
			t.Errorf("body line %q has no prefix: the body could pass for a header", line)
		}
	}
	if headers != 1 || strings.ContainsAny(got[0].Text, "\x07\u2028") {
		t.Errorf("framed text = %q, want one header, and no control or line separator character", got[0].Text)
	}
}

// TestCCOff_MintedSessionGoesWithTheAdapter: the session choice is the same
// with push off; a minted name is removed on a clean exit, a configured one
// stays.
func TestCCOff_MintedSessionGoesWithTheAdapter(t *testing.T) {
	old := mintName
	mintName = func() string { return "minted-name-abc" }
	t.Cleanup(func() { mintName = old })

	tests := []struct {
		name, session, peer string
		stays               bool
	}{
		{"minted", "", "bob/minted-name-abc", false},
		{"configured", "work", "bob/work", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			h := startCCOff(t, cfgFor(t, b, "bob", tc.session))
			if !sessionExists(t, b, tc.peer) {
				t.Fatalf("%s is not on the broker while the adapter runs", tc.peer)
			}
			if err := h.closeStdin(); err != nil {
				t.Fatalf("Run = %v", err)
			}
			if got := sessionExists(t, b, tc.peer); got != tc.stays {
				t.Fatalf("%s on the broker after the adapter ended = %v, want %v", tc.peer, got, tc.stays)
			}
		})
	}
}

// TestCCOff_DoesNotTakeTheStreamAway: an interactive session with push on
// keeps the stream of a session while a flag-less one on the same name does
// not take it.
func TestCCOff_DoesNotTakeTheStreamAway(t *testing.T) {
	b := brokertest.New(t)
	pushing := startCC(t, b, "bob", "desk")
	pushing.nextSystem()
	b.WaitAttached("bob/desk", true)
	off := startCCOff(t, cfgFor(t, b, "bob", "desk"))
	off.MustCall("bus_peers", map[string]any{})
	off.noMoreNow()
	pushing.noMoreNow() // no takeover notice: the second adapter attached nothing
	if !b.Attached("bob/desk") {
		t.Fatal("the pushing adapter lost its stream")
	}
}
