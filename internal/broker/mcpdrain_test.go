package broker

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// drained is one reply of the stateless bus_drain.
type drained struct {
	ids  []string
	more bool
	ack  string
	out  toolOutcome
}

// drain calls bus_drain as alice/laptop with the given ack and limit.
func (tb *testBroker) drain(t *testing.T, ack string, limit int) drained {
	t.Helper()
	args := map[string]any{}
	if ack != "" {
		args["ack"] = ack
	}
	if limit != 0 {
		args["limit"] = limit
	}
	out := tb.callTool(t, "alice", "laptop", "bus_drain", args)
	d := drained{out: out}
	if out.isError {
		return d
	}
	msgs, _ := out.structured["messages"].([]any)
	for _, m := range msgs {
		item := m.(map[string]any)
		if item["broker_check"] == nil || item["text"] == nil {
			t.Fatalf("drain item without the broker's check or text: %v", item)
		}
		d.ids = append(d.ids, item["message"].(map[string]any)["id"].(string))
	}
	d.more, _ = out.structured["more"].(bool)
	d.ack, _ = out.structured["ack"].(string)
	return d
}

// drainFixture is a broker where alice/laptop reads a topic and the broadcast
// log is not involved, with n messages from bob waiting.
func drainFixture(t *testing.T, n int, opts ...brokerOption) (*testBroker, []string) {
	t.Helper()
	tb := twoPeers(t, opts...)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	return tb, tb.sendFromBob(t, n)
}

// sendFromBob posts n messages from bob/desk to the topic through the API (a
// record the store takes straight would not pass rule 1) and returns their ids.
func (tb *testBroker) sendFromBob(t *testing.T, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for i := range n {
		ids = append(ids, tb.sendText(t, "bob", "desk", topicName, "message "+strings.Repeat("x", i)).ID)
	}
	return ids
}

// longTopicsMaxMessage is the payload limit of longTopicsFixture: small, so the
// send body limit leaves little room beyond a payload.
const longTopicsMaxMessage = 1024

// longTopicsFixture is a broker with a payload limit of longTopicsMaxMessage
// where alice/laptop reads wire.MaxPullLimit topics of the longest name, each
// with one message from bob waiting: the page whose acks take the most room.
func longTopicsFixture(t *testing.T) *testBroker {
	t.Helper()
	tb := twoPeers(t, withConfig(func(c *Config) { c.MaxMessageBytes = longTopicsMaxMessage }))
	for i := range wire.MaxPullLimit {
		topic := fmt.Sprintf("%03d", i) + strings.Repeat("t", wire.MaxTopicLen-3)
		tb.mustSubscribe(t, "alice", "laptop", topic, "")
		tb.sendText(t, "bob", "desk", topic, "m")
	}
	return tb
}

// TestMCPDrain_AckOfTheLargestPage: the ack token of the largest page is
// taken by the next drain on a broker whose payload limit is small: the body
// limit of /mcp has room for the largest token, which does not grow with the
// payload limit.
func TestMCPDrain_AckOfTheLargestPage(t *testing.T) {
	tb := longTopicsFixture(t)
	first := tb.drain(t, "", wire.MaxPullLimit)
	if first.out.isError || len(first.ids) != wire.MaxPullLimit || first.more || first.ack == "" {
		t.Fatalf("first drain = %d records, more %v, ack %d bytes, error %v",
			len(first.ids), first.more, len(first.ack), first.out.isError)
	}
	if limit := wire.BodyLimit(longTopicsMaxMessage); len(first.ack) <= limit {
		t.Fatalf("the ack token is %d bytes, within the send body limit %d: the fixture shows nothing", len(first.ack), limit)
	}
	second := tb.drain(t, first.ack, 0)
	if second.out.isError || len(second.ids) != 0 {
		t.Fatalf("drain with the ack = %d records, error %v (%s)", len(second.ids), second.out.isError, second.out.text)
	}
	if left := tb.unread(t, "alice", "laptop"); len(left) != 0 {
		t.Errorf("%d records unread after the ack", len(left))
	}
}

func TestMCPDrain_AckAdvances(t *testing.T) {
	tb, ids := drainFixture(t, 5)

	first := tb.drain(t, "", 3)
	if !slices.Equal(first.ids, ids[:3]) || !first.more || first.ack == "" {
		t.Fatalf("first drain = %+v, want %v, more and a token", first, ids[:3])
	}
	// No ack: the same page again, nothing acknowledged.
	again := tb.drain(t, "", 3)
	if !slices.Equal(again.ids, ids[:3]) || again.ack != first.ack {
		t.Fatalf("drain without the ack = %+v, want the same page and token", again)
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog(topicName)); cursor != 0 {
		t.Fatalf("cursor before any ack = %d, want 0", cursor)
	}
	// The ack advances.
	next := tb.drain(t, first.ack, 3)
	if !slices.Equal(next.ids, ids[3:]) || next.more {
		t.Fatalf("drain with the ack = %+v, want %v", next, ids[3:])
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog(topicName)); cursor != 3 {
		t.Fatalf("cursor after the ack = %d, want 3", cursor)
	}
	// Acking the last page leaves an empty page and no token.
	last := tb.drain(t, next.ack, 0)
	if len(last.ids) != 0 || last.more || last.ack != "" {
		t.Fatalf("drain after everything was acked = %+v, want nothing", last)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Fatalf("unread = %v, want nothing", got)
	}
}

func TestMCPDrain_ByteBoundedPage(t *testing.T) {
	tb, ids := drainFixture(t, 4, withConfig(func(c *Config) { c.pageBytes = 1 }))
	// A page of one byte holds the first record only, and says more.
	got := tb.drain(t, "", 0)
	if !slices.Equal(got.ids, ids[:1]) || !got.more {
		t.Fatalf("byte-bounded drain = %+v, want %v and more", got, ids[:1])
	}
	for i := 1; i < len(ids); i++ {
		got = tb.drain(t, got.ack, 0)
		if !slices.Equal(got.ids, ids[i:i+1]) {
			t.Fatalf("drain %d = %v, want %v", i, got.ids, ids[i:i+1])
		}
	}
	if got.more {
		t.Errorf("the last page says more")
	}
}

func TestMCPDrain_RefusedTokens(t *testing.T) {
	tb, _ := drainFixture(t, 2)
	tb.ensureSession(t, "alice", "other")
	first := tb.drain(t, "", 0)

	// A token of another session of the same login, and one of a session of
	// the same name of another login.
	other := tb.callTool(t, "alice", "other", "bus_drain", map[string]any{"ack": first.ack})
	if !other.isError || !strings.Contains(other.text, "another session") {
		t.Errorf("a token of another session = %+v, want a refusal", other)
	}
	tb.ensureSession(t, "bob", "laptop")
	bobs := tb.callTool(t, "bob", "laptop", "bus_drain", map[string]any{"ack": first.ack})
	if !bobs.isError || !strings.Contains(bobs.text, "another session") {
		t.Errorf("a token of another login's session of the same name = %+v, want a refusal", bobs)
	}
	forge := func(tok ackToken) string {
		raw, err := json.Marshal(tok)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	for name, token := range map[string]string{
		"not base64":    "!!!",
		"not json":      base64.RawURLEncoding.EncodeToString([]byte("nope")),
		"unknown field": base64.RawURLEncoding.EncodeToString([]byte(`{"s":"laptop","a":[],"x":1}`)),
		"too long":      strings.Repeat("A", maxAckTokenBytes+1),
		"too many logs": forge(ackToken{Session: "alice/laptop", Acks: make([]wire.AckEntry, wire.MaxPullLimit+1)}),
	} {
		if out := tb.drain(t, token, 0).out; !out.isError || !strings.Contains(out.text, "not one this server returned") {
			t.Errorf("%s: %+v, want a refusal", name, out)
		}
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog(topicName)); cursor != 0 {
		t.Errorf("cursor after refused tokens = %d, want 0", cursor)
	}
}

func TestMCPDrain_ForgedTokenCannotAckPastTheFence(t *testing.T) {
	tb, ids := drainFixture(t, 3)
	topic := topicLog(topicName)
	forge := func(session string, acks ...wire.AckEntry) string {
		raw, _ := json.Marshal(ackToken{Session: session, Acks: acks})
		return base64.RawURLEncoding.EncodeToString(raw)
	}

	// Beyond the head of the log.
	out := tb.drain(t, forge("alice/laptop", wire.AckEntry{Log: topic, Seq: 99}), 0).out
	if !out.isError || !strings.Contains(out.text, "beyond the head") {
		t.Errorf("an ack beyond the head = %+v, want a refusal", out)
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topic); cursor != 0 {
		t.Errorf("cursor after the forged ack = %d, want 0", cursor)
	}

	// Another login's inbox and a topic the session does not read: nothing
	// applies and no subscription appears.
	tb.appendMessages(t, wire.LogRef{Kind: wire.KindDirect, Name: "bob/desk"}, "alice/laptop", 1)
	other := wire.LogRef{Kind: wire.KindTopic, Name: "other/topic"}
	tb.appendMessages(t, other, "bob/desk", 1)
	got := tb.drain(t, forge("alice/laptop",
		wire.AckEntry{Log: wire.LogRef{Kind: wire.KindDirect, Name: "bob/desk"}, Seq: 1},
		wire.AckEntry{Log: other, Seq: 1}), 0)
	if got.out.isError || !slices.Equal(got.ids, ids) {
		t.Fatalf("drain with a foreign ack = %+v, want %v", got, ids)
	}
	if _, ok := tb.cursor(t, "alice", "laptop", other); ok {
		t.Errorf("an ack created a subscription to a topic")
	}
	if _, err := tb.store.GetLog(wire.LogRef{Kind: wire.KindDirect, Name: "bob/desk"}); err != nil {
		t.Fatalf("GetLog: %v", err)
	}
	if cursor, _ := tb.cursor(t, "bob", "desk", wire.LogRef{Kind: wire.KindDirect, Name: "bob/desk"}); cursor != 0 {
		t.Errorf("bob's inbox cursor moved to %d through alice's token", cursor)
	}
}

func TestMCPDrain_TokenFromBeforeARewindDoesNotSkipTheReplay(t *testing.T) {
	tb, ids := drainFixture(t, 5)
	topic := topicLog(topicName)
	first := tb.drain(t, "", 0)
	if !slices.Equal(first.ids, ids) {
		t.Fatalf("first drain = %v, want %v", first.ids, ids)
	}
	// The cursor goes back to the start; the token of the old page is still
	// on its way.
	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	replay := tb.drain(t, first.ack, 2)
	if replay.out.isError || !slices.Equal(replay.ids, ids[:2]) || !replay.more {
		t.Fatalf("drain with the old token = %+v, want the replay from %v", replay, ids[:2])
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topic); cursor != 0 {
		t.Fatalf("cursor after the old token = %d, want 0", cursor)
	}
	// The token of the replay counts.
	rest := tb.drain(t, replay.ack, 0)
	if !slices.Equal(rest.ids, ids[2:]) {
		t.Fatalf("drain after the replay's token = %v, want %v", rest.ids, ids[2:])
	}
}

func TestMCPDrain_InvalidRecordIsNotReturnedAndIsAcked(t *testing.T) {
	tb, ids := drainFixture(t, 1)
	topic := topicLog(topicName)
	bad := store.MessageRow{ID: "bad-record-2", Log: topic, Sender: "bob/desk", Payload: []byte("not json")}
	if _, err := tb.store.Append(bad, true); err != nil {
		t.Fatalf("Append: %v", err)
	}
	last := tb.sendFromBob(t, 1)

	first := tb.drain(t, "", 2)
	if !slices.Equal(first.ids, ids) || !first.more || first.ack == "" {
		t.Fatalf("drain = %+v, want %v and more", first, ids)
	}
	if strings.Contains(first.out.text, "not json") || strings.Contains(first.out.text, bad.ID) {
		t.Errorf("the invalid record is in the reply: %s", first.out.text)
	}
	// The invalid record is in the token: the next drain acks it.
	next := tb.drain(t, first.ack, 0)
	if !slices.Equal(next.ids, last) {
		t.Fatalf("next drain = %v, want %v", next.ids, last)
	}
	if cursor, _ := tb.cursor(t, "alice", "laptop", topic); cursor != 2 {
		t.Errorf("cursor = %d, want 2: the invalid record is acked", cursor)
	}
}

func TestMCPDrain_AnAllInvalidPageStillMovesOn(t *testing.T) {
	tb := twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	bad := store.MessageRow{ID: "bad-record-3", Log: topicLog(topicName), Sender: "bob/desk", Payload: []byte("{")}
	if _, err := tb.store.Append(bad, true); err != nil {
		t.Fatalf("Append: %v", err)
	}
	first := tb.drain(t, "", 0)
	if len(first.ids) != 0 || first.ack == "" {
		t.Fatalf("drain = %+v, want no message and a token", first)
	}
	if next := tb.drain(t, first.ack, 0); len(next.ids) != 0 || next.ack != "" {
		t.Fatalf("drain after the token = %+v, want nothing", next)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Errorf("unread = %v, want nothing", got)
	}
}

func TestMCPDrain_NegativeLimit(t *testing.T) {
	tb, _ := drainFixture(t, 1)
	if out := tb.drain(t, "", -1).out; !out.isError {
		t.Errorf("a negative limit = %+v, want an error", out)
	}
}

func TestEncodeAckToken(t *testing.T) {
	a := wire.LogRef{Kind: wire.KindTopic, Name: "a"}
	b := wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}
	if got := encodeAckToken("alice/laptop", nil); got != "" {
		t.Errorf("token of an empty page = %q", got)
	}
	tok := encodeAckToken("alice/laptop", []wire.Message{{Log: a, Seq: 1}, {Log: b, Seq: 4}, {Log: a, Seq: 2}})
	acks, err := decodeAckToken(tok, "alice/laptop")
	want := []wire.AckEntry{{Log: a, Seq: 2}, {Log: b, Seq: 4}}
	if err != nil || !slices.Equal(acks, want) {
		t.Errorf("decode = %v, %v, want %v", acks, err, want)
	}
	if _, err := decodeAckToken(tok, "bob/laptop"); err == nil {
		t.Error("a token of alice/laptop was taken for bob/laptop")
	}
}

// TestAckToken_LargestPage: the token of the largest page a drain can return
// (one record from each of wire.MaxPullLimit topics of the longest name, at
// the largest seq, for the longest peer name) is taken by the next drain.
func TestAckToken_LargestPage(t *testing.T) {
	peer := strings.Repeat("a", wire.MaxLoginLen) + "/" + strings.Repeat("s", wire.MaxSessionLen)
	page := make([]wire.Message, wire.MaxPullLimit)
	for i := range page {
		name := fmt.Sprintf("%03d", i) + strings.Repeat("t", wire.MaxTopicLen-3)
		page[i] = wire.Message{Log: wire.LogRef{Kind: wire.KindTopic, Name: name}, Seq: math.MaxInt64}
	}
	tok := encodeAckToken(peer, page)
	if len(tok) > maxAckTokenBytes {
		t.Fatalf("the token of the largest page is %d bytes, the cap %d", len(tok), maxAckTokenBytes)
	}
	acks, err := decodeAckToken(tok, peer)
	if err != nil || len(acks) != wire.MaxPullLimit {
		t.Fatalf("decode of the largest token = %d acks, %v", len(acks), err)
	}
}
