package broker

import (
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// storedRecord sends a message and returns its stored row.
func (tb *testBroker) storedRecord(t *testing.T, id string) store.MessageRow {
	t.Helper()
	return tb.storedMessage(t, id)
}

func TestSurfaceOf_Rule1(t *testing.T) {
	tb := twoPeers(t)
	direct := tb.sendDirect(t, "bob", "desk", "alice/laptop", "hello")
	topic := tb.sendText(t, "bob", "desk", topicName, "to a topic")

	tests := []struct {
		name string
		row  func() store.MessageRow
		self string
		want trust.Tier
		note string
	}{
		{"direct message for the receiver", func() store.MessageRow { return tb.storedRecord(t, direct.ID) }, "alice/laptop", trust.TierAttested, ""},
		{"direct message for another session", func() store.MessageRow { return tb.storedRecord(t, direct.ID) }, "alice/desk", trust.TierInvalid, "addressed to"},
		{"topic message", func() store.MessageRow { return tb.storedRecord(t, topic.ID) }, "alice/laptop", trust.TierAttested, ""},
		{"payload that is no payload", func() store.MessageRow {
			row := tb.storedRecord(t, topic.ID)
			row.Payload = []byte(`{"n":"x"}`)
			return row
		}, "alice/laptop", trust.TierInvalid, "payload"},
		{"another sender than the attested one", func() store.MessageRow {
			row := tb.storedRecord(t, topic.ID)
			row.Sender = "carol/phone"
			return row
		}, "alice/laptop", trust.TierInvalid, "attested sender"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := surfaceOf(tt.row(), tt.self)
			if got.Tier != tt.want || !strings.Contains(got.Note, tt.note) {
				t.Errorf("tier %q note %q, want tier %q and a note with %q", got.Tier, got.Note, tt.want, tt.note)
			}
		})
	}
}

func TestSurfaceOf_SignedRecordIsAttestedWithoutVerifiers(t *testing.T) {
	tb := twoPeers(t)
	payload := payloadText(t, wire.Payload{
		From: "bob/desk", To: wire.BroadcastTo, Kind: wire.KindBroadcast, Body: textBody("signed"),
	})
	r := tb.sendPayload(t, "bob", "desk", payload, sign(t, payload))
	sent := decodeReply[wire.SendReply](t, r)
	got := surfaceOf(tb.storedRecord(t, sent.ID), "alice/laptop")
	if got.Tier != trust.TierAttested || got.SigAlg != wire.AlgHMAC || got.Note != trust.NoteSigUnchecked {
		t.Errorf("signed record without verifiers: tier %q alg %q note %q", got.Tier, got.SigAlg, got.Note)
	}
}

func TestBrokerItemOf(t *testing.T) {
	tb := twoPeers(t)
	sent := tb.sendDirect(t, "bob", "desk", "alice/laptop", "line one\nline two")
	s := surfaceOf(tb.storedRecord(t, sent.ID), "alice/laptop")
	item := framing.BrokerItemOf(s)
	if got := item.BrokerCheck[framing.BrokerCheckSig]; got != wire.SigCheckNone {
		t.Errorf("broker check = %v", item.BrokerCheck)
	}
	if _, ok := item.BrokerCheck[framing.BrokerCheckKeyFP]; ok {
		t.Errorf("broker check holds a key fingerprint: %v", item.BrokerCheck)
	}
	for _, want := range []string{"broker check: none", sent.ID, "peerbus verify", "| line one", "| line two"} {
		if !strings.Contains(item.Text, want) {
			t.Errorf("text does not hold %q:\n%s", want, item.Text)
		}
	}
}
