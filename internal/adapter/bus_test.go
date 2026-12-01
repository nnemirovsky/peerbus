package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// startGeneric runs a generic adapter for login/session on b and completes
// the MCP handshake.
func startGeneric(t testing.TB, b *brokertest.Broker, login, session string) *host {
	t.Helper()
	h := startHost(t, newGeneric, cfgFor(t, b, login, session))
	h.Handshake()
	return h
}

// TestBus_EveryToolEndToEnd runs each tool through real MCP JSON-RPC over
// pipes against a real broker, with two generic adapters talking to each
// other.
func TestBus_EveryToolEndToEnd(t *testing.T) {
	b := brokertest.New(t)
	alice := startGeneric(t, b, "alice", "work")
	bob := startGeneric(t, b, "bob", "work")

	alice.MustCall("bus_subscribe", map[string]any{"topic": "conflict/widgets/12+15"})
	bob.MustCall("bus_publish", map[string]any{"topic": "conflict/widgets/12+15", "body": map[string]any{"text": "taking the parser change"}})
	bob.MustCall("bus_send", map[string]any{"to": "Alice/work", "body": "direct hello"})
	bob.MustCall("bus_broadcast", map[string]any{"body": map[string]any{"text": "to everybody"}})

	got := alice.drain()
	if len(got) != 3 {
		t.Fatalf("alice drained %d messages, want 3: %+v", len(got), got)
	}
	byKind := map[string]drained{}
	for _, m := range got {
		byKind[m.Kind] = m
	}
	topic := byKind["topic"]
	if topic.Topic != "conflict/widgets/12+15" || topic.From != "bob/work" || topic.Tier != "attested" {
		t.Errorf("topic message = %+v", topic)
	}
	if !strings.HasPrefix(topic.Text, "[peerbus] topic conflict/widgets/12+15 · from bob/work") ||
		!strings.Contains(topic.Text, "\n| taking the parser change") {
		t.Errorf("topic text is not the framed message: %q", topic.Text)
	}
	if d := byKind["direct"]; d.From != "bob/work" || !strings.Contains(d.Text, "| direct hello") {
		t.Errorf("direct message = %+v", d)
	}
	if bc := byKind["broadcast"]; bc.From != "bob/work" || !strings.Contains(bc.Text, "| to everybody") {
		t.Errorf("broadcast message = %+v", bc)
	}
	if again := alice.drain(); len(again) != 0 {
		t.Errorf("a second drain returned %d messages, want 0", len(again))
	}

	topics := alice.MustCall("bus_topics", map[string]any{"prefix": "conflict/"})
	if !strings.Contains(topics.Text, `"conflict/widgets/12+15"`) {
		t.Errorf("bus_topics = %s", topics.Text)
	}
	if none := alice.MustCall("bus_topics", map[string]any{"prefix": "nothing/"}); !strings.Contains(none.Text, `"topics":[]`) {
		t.Errorf("bus_topics with an unmatched prefix = %s", none.Text)
	}

	var peers struct {
		Self  string
		Peers []wire.PeerInfo
	}
	if err := json.Unmarshal(alice.MustCall("bus_peers", map[string]any{}).Data, &peers); err != nil {
		t.Fatal(err)
	}
	if peers.Self != "alice/work" {
		t.Errorf("self = %q, want alice/work", peers.Self)
	}
	if len(peers.Peers) != 1 || peers.Peers[0].Name != "bob/work" || peers.Peers[0].Attached {
		t.Errorf("peers = %+v, want only bob/work, not attached (self filtered out)", peers.Peers)
	}

	alice.MustCall("bus_unsubscribe", map[string]any{"topic": "conflict/widgets/12+15"})
	bob.MustCall("bus_publish", map[string]any{"topic": "conflict/widgets/12+15", "body": "after unsubscribe"})
	if after := alice.drain(); len(after) != 0 {
		t.Errorf("a message of an unsubscribed topic was drained: %+v", after)
	}
}

// TestBus_ToolErrors: a bad argument or a rejected call is an in-band tool
// error, and nothing reaches the broker for it.
func TestBus_ToolErrors(t *testing.T) {
	b := brokertest.New(t)
	alice := startGeneric(t, b, "alice", "work")
	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"send to a name without a session", "bus_send", map[string]any{"to": "bob", "body": "x"}},
		{"send to an invalid peer", "bus_send", map[string]any{"to": "bob/Bad Name", "body": "x"}},
		{"send to a session that does not exist", "bus_send", map[string]any{"to": "bob/nowhere", "body": "x"}},
		{"publish to an invalid topic", "bus_publish", map[string]any{"topic": "bad topic", "body": "x"}},
		{"subscribe to an invalid topic", "bus_subscribe", map[string]any{"topic": "bad topic"}},
		{"subscribe with an invalid from", "bus_subscribe", map[string]any{"topic": "t1", "from": "yesterday"}},
		{"unsubscribe from an invalid topic", "bus_unsubscribe", map[string]any{"topic": "bad topic"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if r := alice.Call(tc.tool, tc.args); !r.IsError {
				t.Fatalf("%s %v succeeded: %s", tc.tool, tc.args, r.Text)
			}
		})
	}
	if topics := alice.MustCall("bus_topics", map[string]any{}); strings.Contains(topics.Text, "bad topic") {
		t.Errorf("an invalid topic was created: %s", topics.Text)
	}
}

// TestBus_SignedSends: with a secret configured the adapter signs what it
// sends, and a receiver that holds the secret classifies it as signed while
// one without it keeps the message attested, with a note.
func TestBus_SignedSends(t *testing.T) {
	b := brokertest.New(t)
	sender := startHost(t, newGeneric, withSecret(t, cfgFor(t, b, "alice", "work"), testSecret))
	sender.Handshake()
	withKey := startHost(t, newGeneric, withSecret(t, cfgFor(t, b, "bob", "keyed"), testSecret))
	withKey.Handshake()
	withoutKey := startGeneric(t, b, "bob", "plain")
	for _, h := range []*host{withKey, withoutKey} {
		h.MustCall("bus_subscribe", map[string]any{"topic": "signed/topic"})
	}

	sender.MustCall("bus_publish", map[string]any{"topic": "signed/topic", "body": "signed hello"})

	got := withKey.drain()
	if len(got) != 1 || got[0].Tier != "signed" {
		t.Fatalf("receiver with the secret got %+v, want one signed message", got)
	}
	if !strings.Contains(got[0].Text, "tier signed (hmac-sha256)") {
		t.Errorf("header does not name the algorithm: %q", got[0].Text)
	}
	got = withoutKey.drain()
	if len(got) != 1 || got[0].Tier != "attested" || got[0].TierNote != "signature present, not checked here" {
		t.Fatalf("receiver without the secret got %+v, want one attested message with the note", got)
	}
}

// TestBus_OfflineDirectMessage: a direct message sent while the recipient had
// no adapter running is drained after the adapter starts.
func TestBus_OfflineDirectMessage(t *testing.T) {
	b := brokertest.New(t)
	c := client.New(b.URL(), b.Token("bob"))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: "work"}); err != nil {
		t.Fatal(err)
	}
	sendAs(t, b, "alice", "work", wire.KindDirect, "bob/work", map[string]any{"text": "while you were out"}, nil)

	bob := startGeneric(t, b, "bob", "work")
	got := bob.drain()
	if len(got) != 1 || got[0].Kind != "direct" || got[0].From != "alice/work" {
		t.Fatalf("drained %+v, want the queued direct message from alice/work", got)
	}
}

// TestBus_NeverAttached: a generic adapter takes no push sink, so its session
// never shows as attached.
func TestBus_NeverAttached(t *testing.T) {
	b := brokertest.New(t)
	bob := startGeneric(t, b, "bob", "work")
	post(t, b, "alice", "work", "t1", "x")
	bob.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	bob.drain()

	c := client.New(b.URL(), b.Token("alice"))
	list, err := c.SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range list.Sessions {
		if p.Name == "bob/work" {
			found = true
			if p.Attached {
				t.Errorf("bob/work is attached, a generic adapter must not take the push sink")
			}
		}
	}
	if !found {
		t.Fatalf("bob/work is not listed: %+v", list.Sessions)
	}
}

// TestNewGeneric_RejectsBadConfig: the constructor refuses what the broker
// would only reject later.
func TestNewGeneric_RejectsBadConfig(t *testing.T) {
	good := Config{Client: client.New("http://broker.example", "t"), Session: "work", Login: "alice"}
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"no client", func(c *Config) { c.Client = nil }},
		{"no session", func(c *Config) { c.Session = "" }},
		{"uppercase session", func(c *Config) { c.Session = "Work" }},
		{"login with a slash", func(c *Config) { c.Login = "a/b" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := good
			tc.edit(&cfg)
			_, err := newGeneric(cfg)
			if err == nil {
				t.Fatalf("newGeneric(%+v) succeeded", cfg)
			}
			// the binary tells a missing session from every other refusal
			if got, want := errors.Is(err, ErrNoSession), tc.name == "no session"; got != want {
				t.Fatalf("errors.Is(%v, ErrNoSession) = %v, want %v", err, got, want)
			}
		})
	}
	if _, err := newGeneric(good); err != nil {
		t.Fatalf("newGeneric(good): %v", err)
	}
	// without a stored login the mode asks the broker when it starts
	noLogin := good
	noLogin.Login = ""
	if _, err := newGeneric(noLogin); err != nil {
		t.Fatalf("newGeneric without a stored login: %v", err)
	}
}

// TestInboundCarriesTheReceiversKey: key_fp and key_source of a drained
// message come from the receiver's own result, not from the attestation.
func TestInboundCarriesTheReceiversKey(t *testing.T) {
	payload, err := wire.BuildPayload(wire.Payload{
		ProtocolVersion: wire.ProtocolVersion,
		ID:              "7f3c9a1e52b84d06a1c2e3f405162738",
		From:            "alice/laptop",
		To:              "team/widgets",
		Kind:            wire.KindTopic,
		TS:              "2026-11-27T10:00:00Z",
		Source:          "peerbus",
		Body:            json.RawMessage(`"hi"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	msg := wire.Message{ID: "7f3c9a1e52b84d06a1c2e3f405162738", Payload: string(payload)}
	msg.Attestation.KeyFP = "SHA256:claimedbythebroker"
	p, err := wire.ParsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	res := trust.Result{
		Tier: trust.TierSigned, SigAlg: wire.AlgSSHSig, Payload: p,
		KeyFP: "SHA256:abcdefghijklmnopqrstuvwxyz", KeySource: "pinned",
	}
	got := inbound(trust.Surfaced{Message: msg, Result: res})
	if got.KeyFP != res.KeyFP || got.KeySource != "pinned" {
		t.Fatalf("inbound key = %q, %q", got.KeyFP, got.KeySource)
	}
	if !strings.Contains(got.Text, "tier signed (sshsig SHA256:abcdefghijkl)") {
		t.Errorf("text = %q", got.Text)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"key_fp":"SHA256:abcdefghijklmnopqrstuvwxyz"`) || !strings.Contains(string(raw), `"key_source":"pinned"`) {
		t.Errorf("json = %s", raw)
	}

	got = inbound(trust.Surfaced{Message: msg, Result: trust.Result{Tier: trust.TierAttested, Payload: p}})
	raw, _ = json.Marshal(got)
	if strings.Contains(string(raw), "key_fp") || strings.Contains(string(raw), "key_source") || strings.Contains(string(raw), "claimedbythebroker") {
		t.Errorf("an unsigned message carries a key: %s", raw)
	}
}
