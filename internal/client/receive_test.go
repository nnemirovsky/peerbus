package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	topicName = "conflict/widgets/12+15"
	selfPeer  = "alice/laptop"
)

// record builds a record as an honest broker stores it. A non-nil signer
// signs it.
func record(t *testing.T, id string, seq int64, from string, kind wire.Kind, to string, signer trust.Signer) wire.Message {
	t.Helper()
	raw := payloadFor(t, id, from, kind, to, `{"text":"hi"}`)
	p, err := wire.ParsePayload([]byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	msg := wire.Message{
		ID: id, Log: wire.LogRefFor(p), Seq: seq, Payload: raw,
		Attestation: wire.Attestation{From: from, SigCheck: wire.SigCheckNone, ReceivedAt: time.Date(2026, 11, 27, 10, 0, 1, 0, time.UTC)},
	}
	if signer != nil {
		sig, err := signer.Sign([]byte(raw))
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		msg.Sig = &sig
		msg.Attestation.SigCheck = wire.SigCheckUnverified
	}
	return msg
}

// filter runs FilterHeld under a background context and fails the test on
// a log held back: the records of these tests are never unchecked.
func filter(t *testing.T, r *client.Receiver, msgs []wire.Message) ([]trust.Surfaced, []wire.AckEntry) {
	t.Helper()
	surface, acks, err := filterAll(context.Background(), r, msgs)
	if err != nil {
		t.Fatalf("FilterHeld: %v", err)
	}
	return surface, acks
}

// filterAll runs FilterHeld over one batch with a holdback of its own and
// returns the errors of the logs it held back.
func filterAll(ctx context.Context, r *client.Receiver, msgs []wire.Message) ([]trust.Surfaced, []wire.AckEntry, error) {
	var held client.Holdback
	surface, acks, _ := r.FilterHeld(ctx, msgs, &held)
	return surface, acks, held.Err()
}

func TestReceiverFilter(t *testing.T) {
	signer, _ := trust.NewHMACSigner(testSecret)
	verifier, _ := trust.NewHMACVerifier(testSecret)
	otherSigner, _ := trust.NewHMACSigner([]byte("fedcba9876543210fedcba9876543210"))
	id := func(n string) string { return strings.Repeat(n, 32) }

	var logs bytes.Buffer
	r := &client.Receiver{
		Self:      selfPeer,
		Verifiers: []trust.Verifier{verifier},
		Dedupe:    client.NewDedupe(),
		Logger:    slog.New(slog.NewTextHandler(&logs, nil)),
	}

	signed := record(t, id("1"), 1, "bob/desk", wire.KindTopic, topicName, signer)
	attested := record(t, id("2"), 2, "bob/desk", wire.KindTopic, topicName, nil)
	badSig := record(t, id("3"), 3, "bob/desk", wire.KindTopic, topicName, otherSigner)
	after := record(t, id("4"), 4, "bob/desk", wire.KindTopic, topicName, nil)
	dup := record(t, id("2"), 2, "bob/desk", wire.KindTopic, topicName, nil)
	forgedFrom := record(t, id("5"), 1, "bob/desk", wire.KindBroadcast, wire.BroadcastTo, nil)
	forgedFrom.Attestation.From = "carol/server"
	toOther := record(t, id("6"), 1, "bob/desk", wire.KindDirect, "carol/server", nil)
	toOther.Log = wire.LogRef{Kind: wire.KindDirect, Name: "carol/server"}
	mine := record(t, id("7"), 2, "bob/desk", wire.KindDirect, selfPeer, nil)

	// The invalid message in the middle of the topic log does not block
	// the one behind it, and the duplicate is dropped but acked.
	surface, acks := filter(t, r, []wire.Message{signed, attested, badSig, after, dup, forgedFrom, toOther, mine})

	var got []string
	for _, s := range surface {
		got = append(got, s.Message.ID[:1]+":"+string(s.Tier))
	}
	want := []string{"1:signed", "2:attested", "4:attested", "7:attested"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("surface = %v, want %v", got, want)
	}
	wantAcks := []wire.AckEntry{
		{Log: wire.LogRef{Kind: wire.KindTopic, Name: topicName}, Seq: 4},
		{Log: wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}, Seq: 1},
		{Log: wire.LogRef{Kind: wire.KindDirect, Name: "carol/server"}, Seq: 1},
		{Log: wire.LogRef{Kind: wire.KindDirect, Name: selfPeer}, Seq: 2},
	}
	if j, _ := json.Marshal(acks); string(j) != mustJSON(t, wantAcks) {
		t.Errorf("acks = %s, want %s", j, mustJSON(t, wantAcks))
	}
	if n := strings.Count(logs.String(), "dropped an invalid message"); n != 3 {
		t.Errorf("logged %d invalid drops, want 3:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), id("3")) || !strings.Contains(logs.String(), "bob/desk") {
		t.Errorf("the log lacks the id or the sender:\n%s", logs.String())
	}

	// The same batch again: everything is a duplicate or invalid.
	surface, acks = filter(t, r, []wire.Message{signed, attested, after})
	if len(surface) != 0 || len(acks) != 1 || acks[0].Seq != 4 {
		t.Errorf("second pass: surface %d, acks %+v", len(surface), acks)
	}
}

// TestReceiverForget: an id is remembered only until the caller says its ack
// was confirmed. After that the same record is new again, because the broker
// sends it once more only when somebody rewinds the cursor on purpose.
func TestReceiverForget(t *testing.T) {
	r := &client.Receiver{Self: selfPeer, Dedupe: client.NewDedupe(), Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	id := func(n string) string { return strings.Repeat(n, 32) }
	one := record(t, id("1"), 1, "bob/desk", wire.KindTopic, topicName, nil)
	two := record(t, id("2"), 2, "bob/desk", wire.KindTopic, topicName, nil)
	batch := []wire.Message{one, two}

	if surface, _ := filter(t, r, batch); len(surface) != 2 {
		t.Fatalf("first pass surfaced %d, want 2", len(surface))
	}
	// the ack is outstanding: a redelivery is a duplicate
	if surface, acks := filter(t, r, batch); len(surface) != 0 || len(acks) != 1 || acks[0].Seq != 2 {
		t.Fatalf("redelivery: surface %d, acks %+v", len(surface), acks)
	}
	// the ack of the first record was confirmed: only that one is new again
	r.Forget(one.ID, "an-id-the-cache-never-saw")
	surface, _ := filter(t, r, batch)
	if len(surface) != 1 || surface[0].Message.ID != one.ID {
		t.Fatalf("after Forget: surface %+v, want only %s", surface, one.ID)
	}
	if r.Dedupe.Len() != 2 {
		t.Fatalf("cache holds %d ids, want 2", r.Dedupe.Len())
	}
	r.ForgetAll()
	if r.Dedupe.Len() != 0 {
		t.Fatalf("cache holds %d ids after ForgetAll, want 0", r.Dedupe.Len())
	}
	if surface, _ := filter(t, r, batch); len(surface) != 2 {
		t.Fatalf("after ForgetAll surfaced %d, want 2", len(surface))
	}

	// without a cache both calls do nothing
	bare := &client.Receiver{Self: selfPeer}
	bare.Forget(one.ID)
	bare.ForgetAll()
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReceiverWithoutDedupe(t *testing.T) {
	r := &client.Receiver{Self: selfPeer, Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))}
	m := record(t, strings.Repeat("a", 32), 1, "bob/desk", wire.KindTopic, topicName, nil)
	surface, _ := filter(t, r, []wire.Message{m, m})
	if len(surface) != 2 {
		t.Errorf("surface = %d, want 2 without a dedupe cache", len(surface))
	}
}

func TestReceiverFilterEmpty(t *testing.T) {
	r := &client.Receiver{Self: selfPeer}
	surface, acks := filter(t, r, nil)
	if len(surface) != 0 || len(acks) != 0 {
		t.Errorf("empty batch gave %d, %d", len(surface), len(acks))
	}
}

// TestRaiseAckAndFloors: the cumulative position per log, in the order the
// logs first appear, and the same positions as the floors of a pull.
func TestRaiseAckAndFloors(t *testing.T) {
	topic := wire.LogRef{Kind: wire.KindTopic, Name: topicName}
	inbox := wire.LogRef{Kind: wire.KindDirect, Name: selfPeer}
	var acks []wire.AckEntry
	for _, step := range []struct {
		log wire.LogRef
		seq int64
	}{{topic, 3}, {inbox, 1}, {topic, 2}, {topic, 7}, {inbox, 4}} {
		acks = client.RaiseAck(acks, step.log, step.seq)
	}
	want := []wire.AckEntry{{Log: topic, Seq: 7}, {Log: inbox, Seq: 4}}
	if j, _ := json.Marshal(acks); string(j) != mustJSON(t, want) {
		t.Fatalf("acks = %s, want %s", j, mustJSON(t, want))
	}
	floors := client.Floors(acks)
	if len(floors) != 2 || floors[0] != (wire.PullFloor{Log: topic, Seq: 7}) || floors[1] != (wire.PullFloor{Log: inbox, Seq: 4}) {
		t.Fatalf("floors = %+v, want the positions of the acks", floors)
	}
	if client.Floors(nil) != nil {
		t.Fatal("no acks must give no floors, so the request leaves the member out")
	}
}
