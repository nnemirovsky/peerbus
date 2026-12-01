package broker

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"lukechampine.com/blake3"
)

// sentAt is the time the payloads of these tests carry. It is not the time
// of the test clock, so a payload the broker built can be told apart.
const sentAt = "2026-11-27T09:59:00Z"

// testSecret is the shared secret the tests sign with.
var testSecret = []byte("a-shared-secret-of-32-bytes-or-more")

// payloadText builds a payload text the way a client does, with a fresh id
// when p has none.
func payloadText(t *testing.T, p wire.Payload) string {
	t.Helper()
	if p.ID == "" {
		p.ID = wire.NewMessageID()
	}
	if p.TS == "" {
		p.TS = sentAt
	}
	raw, err := wire.BuildPayload(p)
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	return string(raw)
}

// rawPayload writes a payload text by hand, without any check, in the
// reference order. body is a JSON text.
func rawPayload(id, from, to, kind, body string) string {
	return fmt.Sprintf(`{"protocol_version":"v2","id":%q,"from":%q,"to":%q,"kind":%q,"ts":%q,"source":"peer-bus","body":%s}`,
		id, from, to, kind, sentAt, body)
}

// textBody is the body {"text": text}.
func textBody(text string) json.RawMessage {
	body, _ := json.Marshal(map[string]string{"text": text})
	return body
}

// sign signs a payload text with testSecret.
func sign(t *testing.T, payload string) *wire.Sig {
	t.Helper()
	signer, err := trust.NewHMACSigner(testSecret)
	if err != nil {
		t.Fatalf("NewHMACSigner: %v", err)
	}
	sig, err := signer.Sign([]byte(payload))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return &sig
}

// sendPayload sends a payload a client built from a session of a static
// login.
func (tb *testBroker) sendPayload(t *testing.T, login, session, payload string, sig *wire.Sig) reply {
	t.Helper()
	return tb.post(t, wire.PathSend, tb.token(t, login),
		wire.SendRequest{Session: session, Payload: payload, Sig: sig})
}

// sendMessage sends the message form from a session of a static login.
func (tb *testBroker) sendMessage(t *testing.T, login, session string, m wire.SendMessage) reply {
	t.Helper()
	return tb.post(t, wire.PathSend, tb.token(t, login), wire.SendRequest{Session: session, Message: &m})
}

// sendText posts a text to a topic from a session of a static login, in the
// message form, and returns the reply of a send that has to succeed.
func (tb *testBroker) sendText(t *testing.T, login, session, topic, text string) wire.SendReply {
	t.Helper()
	return decodeReply[wire.SendReply](t, tb.sendMessage(t, login, session,
		wire.SendMessage{Kind: wire.KindTopic, To: topic, Body: textBody(text)}))
}

// getMessage calls message/get as a static login.
func (tb *testBroker) getMessage(t *testing.T, login, id string) reply {
	t.Helper()
	return tb.post(t, wire.PathMessageGet, tb.token(t, login), wire.MessageGetRequest{ID: id})
}

// storedMessage reads a message straight from the store.
func (tb *testBroker) storedMessage(t *testing.T, id string) store.MessageRow {
	t.Helper()
	row, err := tb.store.GetMessage(id)
	if err != nil {
		t.Fatalf("GetMessage(%s): %v", id, err)
	}
	return row
}

// head returns the head of a log, and 0 for a log that does not exist.
func (tb *testBroker) head(t *testing.T, ref wire.LogRef) int64 {
	t.Helper()
	l, err := tb.store.GetLog(ref)
	if errors.Is(err, store.ErrUnknownLog) {
		return 0
	}
	if err != nil {
		t.Fatalf("GetLog(%s %q): %v", ref.Kind, ref.Name, err)
	}
	return l.Head
}

// posts returns the post events of the audit log.
func (tb *testBroker) posts(t *testing.T) []string {
	t.Helper()
	return eventsOf(tb.auditEvents(t), auditPost)
}

// postEventOf is the audit event of an unsigned or signed post.
func postEventOf(id string, ref wire.LogRef, seq int64, from, payload string, sig *wire.Sig) string {
	hash := blake3.Sum256([]byte(payload))
	alg, check := "", wire.SigCheckNone
	if sig != nil {
		alg, check = sig.Alg, wire.SigCheckUnverified
	}
	return fmt.Sprintf(`{"event":"post","id":%q,"log_kind":%q,"log_name":%q,"seq":%d,"from":%q,`+
		`"sig_alg":%q,"sig_check":%q,"key_fp":"","payload_hash":%q}`,
		id, ref.Kind, ref.Name, seq, from, alg, check, hex.EncodeToString(hash[:]))
}

// twoPeers returns a broker with the sessions alice/laptop and bob/desk.
func twoPeers(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	tb := newTestBroker(t, opts...)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	return tb
}

// TestSend_Forms sends each kind of message in each form of the request and
// checks the reply, the stored row and the record message/get returns.
func TestSend_Forms(t *testing.T) {
	targets := []struct {
		kind wire.Kind
		to   string
		log  wire.LogRef
	}{
		{wire.KindTopic, topicName, topicLog(topicName)},
		{wire.KindDirect, "bob/desk", inboxLog("bob/desk")},
		{wire.KindBroadcast, wire.BroadcastTo, broadcastLog},
	}
	for _, target := range targets {
		for _, form := range []string{"payload", "signed payload", "message"} {
			t.Run(string(target.kind)+"/"+form, func(t *testing.T) {
				tb := twoPeers(t)
				body := textBody("taking the parser change")

				var r reply
				var payload string
				var sig *wire.Sig
				switch form {
				case "message":
					r = tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: target.kind, To: target.to, Body: body})
				default:
					payload = payloadText(t, wire.Payload{From: "alice/laptop", To: target.to, Kind: target.kind, Body: body})
					if form == "signed payload" {
						sig = sign(t, payload)
					}
					r = tb.sendPayload(t, "alice", "laptop", payload, sig)
				}
				sent := decodeReply[wire.SendReply](t, r)
				if sent.Log != target.log || sent.Seq != 1 {
					t.Errorf("reply = %+v, want log %+v and seq 1", sent, target.log)
				}

				row := tb.storedMessage(t, sent.ID)
				if form == "message" {
					payload = string(row.Payload)
					want := rawPayload(sent.ID, "alice/laptop", target.to, string(target.kind), string(body))
					want = strings.Replace(want, sentAt, "2026-11-27T10:00:00Z", 1)
					if payload != want {
						t.Errorf("built payload = %s, want %s", payload, want)
					}
					if len(sent.ID) != 32 {
						t.Errorf("generated id = %q, want 32 characters", sent.ID)
					}
				}
				if string(row.Payload) != payload || row.Sender != "alice/laptop" || row.Log != target.log {
					t.Errorf("stored row = %+v", row)
				}

				want := wire.Message{
					ID: sent.ID, Log: target.log, Seq: 1, Payload: payload, Sig: sig,
					Attestation: wire.Attestation{From: "alice/laptop", SigCheck: wire.SigCheckNone, ReceivedAt: tb.clock.Now()},
				}
				wantTier := trust.TierAttested
				if sig != nil {
					want.Attestation.SigCheck = wire.SigCheckUnverified
					wantTier = trust.TierSigned
				}
				got := decodeReply[wire.Message](t, tb.getMessage(t, "bob", sent.ID))
				if !reflect.DeepEqual(got, want) {
					t.Errorf("record = %+v, want %+v", got, want)
				}
				// The record is what a receiver classifies: the signature
				// holds over the payload text as it came back.
				verifier, err := trust.NewHMACVerifier(testSecret)
				if err != nil {
					t.Fatalf("NewHMACVerifier: %v", err)
				}
				if res := trust.Classify(got, "", verifier); res.Tier != wantTier {
					t.Errorf("tier = %s (%s), want %s", res.Tier, res.Note, wantTier)
				}

				wantPosts := []string{postEventOf(sent.ID, target.log, 1, "alice/laptop", payload, sig)}
				if posts := tb.posts(t); !reflect.DeepEqual(posts, wantPosts) {
					t.Errorf("post events = %v, want %v", posts, wantPosts)
				}
			})
		}
	}
}

// TestSend_MessageForm checks what the broker fills in when it builds the
// payload.
func TestSend_MessageForm(t *testing.T) {
	tests := []struct {
		name    string
		message string // the "message" member of the request
		// want is the built payload, with ID for a generated id.
		want string
	}{
		{
			name:    "an id and a source of the caller stand",
			message: `{"kind":"topic","to":"notes","body":{"text":"hi"},"id":"custom-id-0001","source":"my-tool"}`,
			want: `{"protocol_version":"v2","id":"custom-id-0001","from":"alice/laptop","to":"notes","kind":"topic",` +
				`"ts":"2026-11-27T10:00:00Z","source":"my-tool","body":{"text":"hi"}}`,
		},
		{
			name:    "an id is generated and the source defaults",
			message: `{"kind":"broadcast","to":"*","body":"text"}`,
			want: `{"protocol_version":"v2","id":"ID","from":"alice/laptop","to":"*","kind":"broadcast",` +
				`"ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":"text"}`,
		},
		{
			name:    "a missing body is null",
			message: `{"kind":"topic","to":"notes"}`,
			want: `{"protocol_version":"v2","id":"ID","from":"alice/laptop","to":"notes","kind":"topic",` +
				`"ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":null}`,
		},
		{
			name:    "the body keeps its bytes",
			message: `{"kind":"topic","to":"notes","body":  {"b" : [1,  2], "a":"caf\u00e9 é<&>"}  }`,
			want: `{"protocol_version":"v2","id":"ID","from":"alice/laptop","to":"notes","kind":"topic",` +
				`"ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"b" : [1,  2], "a":"caf\u00e9 é<&>"}}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := twoPeers(t)
			header := authHeader(tb.token(t, "alice"))
			r := tb.send(t, http.MethodPost, wire.PathSend, header, []byte(`{"session":"laptop","message":`+tc.message+`}`))
			sent := decodeReply[wire.SendReply](t, r)
			want := strings.Replace(tc.want, `"id":"ID"`, `"id":"`+sent.ID+`"`, 1)
			if got := string(tb.storedMessage(t, sent.ID).Payload); got != want {
				t.Errorf("built payload = %s\nwant            %s", got, want)
			}
			if _, err := wire.ParsePayload([]byte(want)); err != nil {
				t.Errorf("the built payload does not parse: %v", err)
			}
		})
	}
}

// TestSend_Refused sends requests the broker must refuse and checks that
// none of them stored anything, wrote an audit row or cost a token of the
// rate limit.
func TestSend_Refused(t *testing.T) {
	const id = "refused-message-0001"
	hexValue := strings.Repeat("ab", 32)
	valid := rawPayload(id, "alice/laptop", topicName, "topic", `{"text":"x"}`)
	quote := func(s string) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	payloadRequest := func(payload string) string {
		return `{"session":"laptop","payload":` + quote(payload) + `}`
	}
	sigRequest := func(sig string) string {
		return `{"session":"laptop","payload":` + quote(valid) + `,"sig":` + sig + `}`
	}
	messageRequest := func(message string) string {
		return `{"session":"laptop","message":` + message + `}`
	}
	tests := []struct {
		name    string
		request string
		code    string
	}{
		{"both forms", `{"session":"laptop","payload":` + quote(valid) + `,"message":{"kind":"topic","to":"notes","body":1}}`, wire.CodeBadRequest},
		{"neither form", `{"session":"laptop"}`, wire.CodeBadRequest},
		{"an empty payload", `{"session":"laptop","payload":""}`, wire.CodeBadRequest},
		{"a signature on a message form", `{"session":"laptop","message":{"kind":"topic","to":"notes","body":1},` +
			`"sig":{"alg":"hmac-sha256","value":"` + hexValue + `"}}`, wire.CodeBadRequest},
		{"an unknown member of the message", messageRequest(`{"kind":"topic","to":"notes","body":1,"from":"bob/desk"}`), wire.CodeBadRequest},

		{"an unknown session", `{"session":"nosuch","payload":` + quote(valid) + `}`, wire.CodeUnknownSession},
		{"a malformed session name", `{"session":"Laptop","payload":` + quote(valid) + `}`, wire.CodeInvalidName},
		{"no session", `{"payload":` + quote(valid) + `}`, wire.CodeInvalidName},

		{"a forged from", payloadRequest(rawPayload(id, "bob/desk", topicName, "topic", `1`)), wire.CodeSenderMismatch},
		{"another session of the caller as from", payloadRequest(rawPayload(id, "alice/other", topicName, "topic", `1`)), wire.CodeSenderMismatch},
		{"a from with an uppercase login", payloadRequest(rawPayload(id, "Alice/laptop", topicName, "topic", `1`)), wire.CodeInvalidName},
		{"a to with an uppercase login", payloadRequest(rawPayload(id, "alice/laptop", "Bob/desk", "direct", `1`)), wire.CodeInvalidName},
		{"a to with an uppercase login, message form", messageRequest(`{"kind":"direct","to":"Bob/desk","body":1}`), wire.CodeInvalidName},
		{"a direct message to no peer name", payloadRequest(rawPayload(id, "alice/laptop", "notes", "direct", `1`)), wire.CodeInvalidName},
		{"a malformed topic", messageRequest(`{"kind":"topic","to":"no spaces","body":1}`), wire.CodeInvalidName},
		{"a malformed id", payloadRequest(rawPayload("short", "alice/laptop", topicName, "topic", `1`)), wire.CodeInvalidName},
		{"a malformed id, message form", messageRequest(`{"kind":"topic","to":"notes","body":1,"id":"short"}`), wire.CodeInvalidName},
		{"a malformed source, message form", messageRequest(`{"kind":"topic","to":"notes","body":1,"source":"a b"}`), wire.CodeInvalidName},

		{"a topic addressed to everybody", payloadRequest(rawPayload(id, "alice/laptop", "*", "topic", `1`)), wire.CodeInvalidPayload},
		{"a direct message addressed to everybody", messageRequest(`{"kind":"direct","to":"*","body":1}`), wire.CodeInvalidPayload},
		{"a broadcast addressed to a topic", payloadRequest(rawPayload(id, "alice/laptop", topicName, "broadcast", `1`)), wire.CodeInvalidPayload},
		{"a broadcast addressed to a topic, message form", messageRequest(`{"kind":"broadcast","to":"notes","body":1}`), wire.CodeInvalidPayload},
		{"an unknown kind", payloadRequest(rawPayload(id, "alice/laptop", topicName, "shout", `1`)), wire.CodeInvalidPayload},
		{"no kind, message form", messageRequest(`{"to":"notes","body":1}`), wire.CodeInvalidPayload},
		{"a payload that is no JSON", payloadRequest(`{"protocol_version":`), wire.CodeInvalidPayload},
		{"a payload that is no object", payloadRequest(`["v2"]`), wire.CodeInvalidPayload},
		{"a payload without a body", payloadRequest(strings.Replace(valid, `,"body":{"text":"x"}`, "", 1)), wire.CodeInvalidPayload},
		{"a payload with a member too many", payloadRequest(strings.Replace(valid, `{"protocol`, `{"extra":1,"protocol`, 1)), wire.CodeInvalidPayload},
		{"a payload with a repeated from", payloadRequest(strings.Replace(valid, `"to":`, `"from":"alice/laptop","to":`, 1)), wire.CodeInvalidPayload},
		{"a payload of another version", payloadRequest(strings.Replace(valid, `"v2"`, `"v1"`, 1)), wire.CodeInvalidPayload},
		{"a payload with a time that is none", payloadRequest(strings.Replace(valid, sentAt, "yesterday", 1)), wire.CodeInvalidPayload},

		{"a direct message to a session that does not exist", payloadRequest(rawPayload(id, "alice/laptop", "bob/nosuch", "direct", `1`)), wire.CodeUnknownRecipient},
		{"a direct message to a login that does not exist", messageRequest(`{"kind":"direct","to":"carol/desk","body":1}`), wire.CodeUnknownRecipient},

		{"an unsupported algorithm", sigRequest(`{"alg":"ed25519","value":"` + hexValue + `"}`), wire.CodeUnsupportedSig},
		{"no algorithm", sigRequest(`{"value":"` + hexValue + `"}`), wire.CodeUnsupportedSig},
		{"an algorithm in another case", sigRequest(`{"alg":"HMAC-SHA256","value":"` + hexValue + `"}`), wire.CodeUnsupportedSig},
		{"an empty signature value", sigRequest(`{"alg":"hmac-sha256","value":""}`), wire.CodeBadRequest},
		{"a signature value that is no hex", sigRequest(`{"alg":"hmac-sha256","value":"not hex at all"}`), wire.CodeBadRequest},
		{"a signature value of half a byte", sigRequest(`{"alg":"hmac-sha256","value":"abc"}`), wire.CodeBadRequest},
		{"a signature value that is too long", sigRequest(`{"alg":"hmac-sha256","value":"` + strings.Repeat("ab", wire.MaxSigValueLen/2+1) + `"}`), wire.CodeBadRequest},
		{"a signature that is no object", sigRequest(`"` + hexValue + `"`), wire.CodeBadRequest},
	}

	tb := twoPeers(t)
	header := authHeader(tb.token(t, "alice"))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			apiErr := errorOf(t, tb.send(t, http.MethodPost, wire.PathSend, header, []byte(tc.request)), tc.code)
			if apiErr.Message == "" || strings.Contains(apiErr.Message, "wire: ") {
				t.Errorf("message = %q, want a text without the name of a Go error", apiErr.Message)
			}
		})
	}

	if posts := tb.posts(t); len(posts) != 0 {
		t.Errorf("post events = %v, want none", posts)
	}
	for _, ref := range []wire.LogRef{topicLog(topicName), topicLog("notes"), inboxLog("bob/desk"), broadcastLog} {
		if head := tb.head(t, ref); head != 0 {
			t.Errorf("head of %s %q = %d, want 0", ref.Kind, ref.Name, head)
		}
	}
	if _, err := tb.store.GetLog(topicLog(topicName)); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("a refused send created the topic: %v", err)
	}
	if spent := tb.tokensSpent(); spent != 0 {
		t.Errorf("the refused sends cost %v tokens of the rate limit, want none", spent)
	}
	// The payload most of the cases start from is a good one.
	decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", valid, nil))
}

// TestSend_LongestSignature: a signature value at the limit is accepted and
// comes back as it was sent.
func TestSend_LongestSignature(t *testing.T) {
	tb := twoPeers(t)
	payload := payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic})
	sig := &wire.Sig{Alg: wire.AlgHMAC, Value: strings.Repeat("AB", wire.MaxSigValueLen/2)}
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig))
	got := decodeReply[wire.Message](t, tb.getMessage(t, "bob", sent.ID))
	if got.Sig == nil || *got.Sig != *sig || got.Attestation.SigCheck != wire.SigCheckUnverified {
		t.Errorf("sig = %+v, sig_check = %q", got.Sig, got.Attestation.SigCheck)
	}
}

// TestSend_Direct: a direct message to a session nobody follows waits in its
// inbox, and a session that is gone takes none.
func TestSend_Direct(t *testing.T) {
	tb := twoPeers(t)
	tb.ensureSession(t, "bob", "phone")

	sent := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop",
		wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("ping")}))
	if sent.Log != inboxLog("bob/desk") || sent.Seq != 1 {
		t.Errorf("reply = %+v", sent)
	}
	wantDesk := []wire.Subscription{{Log: inboxLog("bob/desk"), Head: 1, Unread: 1}, {Log: broadcastLog}}
	if subs := tb.subscriptions(t, "bob", "desk"); !sameSubscriptions(subs, wantDesk) {
		t.Errorf("subscriptions of the recipient = %+v, want %+v", subs, wantDesk)
	}
	// The other session of the recipient's login and the sender get nothing.
	for _, peer := range []struct{ login, session string }{{"bob", "phone"}, {"alice", "laptop"}} {
		want := []wire.Subscription{{Log: inboxLog(peer.login + "/" + peer.session)}, {Log: broadcastLog}}
		if subs := tb.subscriptions(t, peer.login, peer.session); !sameSubscriptions(subs, want) {
			t.Errorf("subscriptions of %s/%s = %+v, want %+v", peer.login, peer.session, subs, want)
		}
	}

	// A session may write to itself; it never reads its own messages.
	self := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop",
		wire.SendMessage{Kind: wire.KindDirect, To: "alice/laptop", Body: textBody("note")}))
	wantSelf := []wire.Subscription{{Log: inboxLog("alice/laptop"), Head: 1}, {Log: broadcastLog}}
	if subs := tb.subscriptions(t, "alice", "laptop"); self.Seq != 1 || !sameSubscriptions(subs, wantSelf) {
		t.Errorf("after a message to itself: seq %d, subscriptions %+v, want %+v", self.Seq, subs, wantSelf)
	}

	// Once the session is deleted its inbox is gone, the message with it.
	if r := tb.post(t, wire.PathSessionDelete, tb.token(t, "bob"), wire.SessionRequest{Session: "desk"}); r.status != http.StatusOK {
		t.Fatalf("session/delete = %d: %s", r.status, r.body)
	}
	wantError(t, tb.sendMessage(t, "alice", "laptop",
		wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("ping")}), wire.CodeUnknownRecipient)
	wantError(t, tb.getMessage(t, "alice", sent.ID), wire.CodeUnknownMessage)
}

// TestSend_CreatesTopic: a send to a topic that does not exist creates it,
// with an audit row of its own before the row of the post.
func TestSend_CreatesTopic(t *testing.T) {
	tb := twoPeers(t)
	first := tb.sendText(t, "alice", "laptop", topicName, "one")
	second := tb.sendText(t, "bob", "desk", topicName, "two")
	if first.Seq != 1 || second.Seq != 2 {
		t.Errorf("seqs = %d, %d, want 1, 2", first.Seq, second.Seq)
	}

	info := decodeReply[wire.TopicInfoReply](t, tb.post(t, wire.PathTopicInfo, tb.token(t, "bob"), wire.TopicRequest{Topic: topicName}))
	want := wire.TopicInfo{Name: topicName, CreatedAt: tb.clock.Now(), CreatedBy: "alice/laptop", Head: 2, LastActivityAt: tb.clock.Now()}
	if info.Topic != want {
		t.Errorf("topic = %+v, want %+v", info.Topic, want)
	}

	// A topic that exists already is not created again.
	decodeReply[wire.TopicEnsureReply](t, tb.post(t, wire.PathTopicEnsure, tb.token(t, "bob"), wire.TopicRequest{Topic: "notes"}))
	tb.sendText(t, "alice", "laptop", "notes", "three")

	events := tb.auditEvents(t)
	wantCreated := []string{
		`{"event":"topic_create","topic":"` + topicName + `","by":"alice/laptop"}`,
		`{"event":"topic_create","topic":"notes","by":"bob"}`,
	}
	if created := eventsOf(events, auditTopicCreate); !reflect.DeepEqual(created, wantCreated) {
		t.Errorf("topic_create rows = %v, want %v", created, wantCreated)
	}
	var kinds []string
	for _, event := range events {
		kinds = append(kinds, strings.SplitN(event, `"`, 5)[3])
	}
	wantKinds := []string{"session_create", "session_create", "topic_create", "post", "post", "topic_create", "post"}
	if !reflect.DeepEqual(kinds, wantKinds) {
		t.Errorf("audit kinds = %v, want %v", kinds, wantKinds)
	}
}

// TestSend_TouchesSession: a send is a use of the session.
func TestSend_TouchesSession(t *testing.T) {
	tb := twoPeers(t)
	tb.clock.Advance(time.Hour)
	tb.sendText(t, "alice", "laptop", topicName, "still here")
	if got := tb.lastSeen(t, "alice", "laptop"); !got.Equal(tb.clock.Now()) {
		t.Errorf("last_seen = %v, want %v", got, tb.clock.Now())
	}
}

// TestSend_SizeLimit: the limit counts the bytes of the payload. A payload
// of exactly the limit passes even when every byte of it has to be escaped
// in the request, and one byte more is "too_large".
func TestSend_SizeLimit(t *testing.T) {
	tb := twoPeers(t)
	limit := tb.svc.cfg.MaxMessageBytes
	if limit != wire.DefaultMaxMessageBytes {
		t.Fatalf("limit = %d, want the default", limit)
	}
	// payloadOf returns a payload of exactly size bytes whose body is a
	// string of filler.
	payloadOf := func(id string, size int, filler func(n int) string) string {
		empty := rawPayload(id, "alice/laptop", topicName, "topic", `""`)
		payload := rawPayload(id, "alice/laptop", topicName, "topic", `"`+filler(size-len(empty))+`"`)
		if len(payload) != size {
			t.Fatalf("payload of %d bytes, want %d", len(payload), size)
		}
		return payload
	}
	// Angle brackets grow six times in a request written by encoding/json,
	// and an escaped quote twice.
	awkward := func(n int) string {
		const quotes = 16
		return strings.Repeat("<", n-2*quotes) + strings.Repeat(`\"`, quotes)
	}
	letters := func(n int) string { return strings.Repeat("a", n) }

	atLimit := payloadOf("size-limit-0001", limit, awkward)
	request, err := json.Marshal(wire.SendRequest{Session: "laptop", Payload: atLimit})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(request) < 5*limit || len(request) > wire.BodyLimit(limit) {
		t.Fatalf("the request is %d bytes, want between %d and %d", len(request), 5*limit, wire.BodyLimit(limit))
	}
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", atLimit, nil))
	if got := string(tb.storedMessage(t, sent.ID).Payload); got != atLimit {
		t.Errorf("the stored payload of %d bytes is not the %d bytes that were sent", len(got), len(atLimit))
	}
	if got := decodeReply[wire.Message](t, tb.getMessage(t, "bob", sent.ID)); got.Payload != atLimit {
		t.Errorf("message/get returned a payload of %d bytes, want the %d bytes that were sent", len(got.Payload), len(atLimit))
	}

	over := payloadOf("size-limit-0002", limit+1, letters)
	apiErr := errorOf(t, tb.sendPayload(t, "alice", "laptop", over, nil), wire.CodeTooLarge)
	if !strings.Contains(apiErr.Message, fmt.Sprint(limit)) {
		t.Errorf("message = %q, want the limit in it", apiErr.Message)
	}

	// The broker's own payload has the same limit. The built payload is the
	// reference encoding, so its size is the size of rawPayload.
	bodyOf := func(id string, size int) json.RawMessage {
		payload := strings.Replace(payloadOf(id, size, letters), sentAt, "2026-11-27T10:00:00Z", 1)
		_, body, _ := strings.Cut(strings.TrimSuffix(payload, "}"), `"body":`)
		return json.RawMessage(body)
	}
	message := func(id string, size int) wire.SendMessage {
		return wire.SendMessage{Kind: wire.KindTopic, To: topicName, ID: id, Body: bodyOf(id, size)}
	}
	built := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", message("size-limit-0003", limit)))
	if got := len(tb.storedMessage(t, built.ID).Payload); got != limit {
		t.Errorf("the built payload is %d bytes, want %d", got, limit)
	}
	wantError(t, tb.sendMessage(t, "alice", "laptop", message("size-limit-0004", limit+1)), wire.CodeTooLarge)

	if head := tb.head(t, topicLog(topicName)); head != 2 {
		t.Errorf("head = %d, want 2", head)
	}
}

// TestSend_KeepsPayloadBytes: the broker stores and returns the payload text
// byte for byte, whatever its member order, its whitespace and its escapes,
// and the audit log commits to exactly those bytes.
func TestSend_KeepsPayloadBytes(t *testing.T) {
	const id = "odd-bytes-0001"
	payload := " \t\r\n{\n\t\"body\" : { \"z\" : [ 1 ,\t2.50 , 1e3 ] , \"a\" : \"caf\\u00e9 \\/ <b>&amp;</b> é\\n\" , \"z\" : null } ,\r\n" +
		"  \"source\":\"\",  \"ts\" : \"2026-11-27T09:59:00.123456789+02:00\" ,\n" +
		"  \"kind\":\"topic\" , \"to\":\"" + topicName + "\",\n" +
		"  \"fr\\u006fm\" : \"alice/laptop\" , \"id\" : \"" + id + "\" ,\n" +
		"  \"protocol_version\" :\"v2\"\n}\n\n  "
	tb := twoPeers(t)
	sig := sign(t, payload)

	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig))
	if want := (wire.SendReply{ID: id, Log: topicLog(topicName), Seq: 1}); sent != want {
		t.Errorf("reply = %+v, want %+v", sent, want)
	}
	if got := string(tb.storedMessage(t, id).Payload); got != payload {
		t.Errorf("stored payload = %q, want %q", got, payload)
	}
	got := decodeReply[wire.Message](t, tb.getMessage(t, "bob", id))
	if got.Payload != payload {
		t.Errorf("message/get payload = %q, want %q", got.Payload, payload)
	}
	verifier, err := trust.NewHMACVerifier(testSecret)
	if err != nil {
		t.Fatalf("NewHMACVerifier: %v", err)
	}
	if res := trust.Classify(got, "", verifier); res.Tier != trust.TierSigned {
		t.Errorf("tier = %s (%s), want signed", res.Tier, res.Note)
	}
	wantPosts := []string{postEventOf(id, topicLog(topicName), 1, "alice/laptop", payload, sig)}
	if posts := tb.posts(t); !reflect.DeepEqual(posts, wantPosts) {
		t.Errorf("post events = %v, want %v", posts, wantPosts)
	}
}

// TestSend_SamePayloadAgain: sending the same payload bytes again returns
// the reply of the first send and posts nothing, writes no audit row and
// costs no token of the rate limit.
func TestSend_SamePayloadAgain(t *testing.T) {
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit = 2 }))
	first := payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic, Body: textBody("one")})
	second := payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic, Body: textBody("two")})
	third := payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic, Body: textBody("three")})
	sig := sign(t, first)

	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", first, sig))
	tb.clock.Advance(time.Second)
	for i := range 3 {
		if again := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", first, sig)); again != sent {
			t.Errorf("retry %d = %+v, want %+v", i+1, again, sent)
		}
	}
	// The same payload with another signature, or with none, is another
	// message under the same id.
	other := &wire.Sig{Alg: wire.AlgHMAC, Value: strings.Repeat("00", 32)}
	wantError(t, tb.sendPayload(t, "alice", "laptop", first, other), wire.CodeIDConflict)
	wantError(t, tb.sendPayload(t, "alice", "laptop", first, nil), wire.CodeIDConflict)
	if row := tb.storedMessage(t, sent.ID); row.SigValue != sig.Value || !row.Received.Equal(tb.clock.Now().Add(-time.Second)) {
		t.Errorf("a retry changed the stored row: %+v", row)
	}
	if head := tb.head(t, topicLog(topicName)); head != 1 {
		t.Errorf("head = %d, want 1", head)
	}
	if posts := tb.posts(t); len(posts) != 1 {
		t.Errorf("post events = %v, want one", posts)
	}

	// The five sends cost one token of two: one more message passes, the
	// next one does not.
	decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", second, nil))
	wantError(t, tb.sendPayload(t, "alice", "laptop", third, nil), wire.CodeRateLimited)
	// A retry posts nothing, so the limit does not refuse it either.
	if again := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", first, sig)); again != sent {
		t.Errorf("retry at the limit = %+v, want %+v", again, sent)
	}
	if head := tb.head(t, topicLog(topicName)); head != 2 {
		t.Errorf("head = %d, want 2", head)
	}
}

// TestSend_IDConflict: an id that is in use with other content is refused,
// whoever sends it and in whichever form, and the stored message stays.
func TestSend_IDConflict(t *testing.T) {
	const id = "conflict-id-0001"
	original := wire.SendMessage{
		Kind: wire.KindTopic, To: topicName, ID: id, Source: "my-tool", Body: json.RawMessage(`{"text":"one","n":1}`),
	}
	with := func(edit func(*wire.SendMessage)) wire.SendMessage {
		m := original
		edit(&m)
		return m
	}
	payload := func(from, body string) string {
		return rawPayload(id, from, topicName, "topic", body)
	}
	tests := []struct {
		name string
		send func(tb *testBroker, t *testing.T) reply
	}{
		{"payload form, other bytes", func(tb *testBroker, t *testing.T) reply {
			return tb.sendPayload(t, "alice", "laptop", payload("alice/laptop", `{"text":"one","n":1}`), nil)
		}},
		{"payload form, another sender", func(tb *testBroker, t *testing.T) reply {
			return tb.sendPayload(t, "bob", "desk", payload("bob/desk", `{"text":"one","n":1}`), nil)
		}},
		{"message form, another body", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "laptop", with(func(m *wire.SendMessage) { m.Body = textBody("two") }))
		}},
		{"message form, the members of the body in another order", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "laptop", with(func(m *wire.SendMessage) {
				m.Body = json.RawMessage(`{"n":1,"text":"one"}`)
			}))
		}},
		{"message form, another topic", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "laptop", with(func(m *wire.SendMessage) { m.To = "notes" }))
		}},
		{"message form, another kind", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "laptop", with(func(m *wire.SendMessage) {
				m.Kind, m.To = wire.KindBroadcast, wire.BroadcastTo
			}))
		}},
		{"message form, another source", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "laptop", with(func(m *wire.SendMessage) { m.Source = "" }))
		}},
		{"message form, another sender", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "bob", "desk", original)
		}},
		{"message form, another session of the sender's login", func(tb *testBroker, t *testing.T) reply {
			return tb.sendMessage(t, "alice", "other", original)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := twoPeers(t)
			tb.ensureSession(t, "alice", "other")
			sent := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", original))
			stored := tb.storedMessage(t, id)

			apiErr := errorOf(t, tc.send(tb, t), wire.CodeIDConflict)
			if !strings.Contains(apiErr.Message, id) {
				t.Errorf("message = %q, want the id in it", apiErr.Message)
			}
			if after := tb.storedMessage(t, id); !reflect.DeepEqual(after, stored) {
				t.Errorf("the stored message changed: %+v, was %+v", after, stored)
			}
			if posts := tb.posts(t); len(posts) != 1 {
				t.Errorf("post events = %v, want one", posts)
			}
			for _, ref := range []wire.LogRef{topicLog("notes"), broadcastLog} {
				if head := tb.head(t, ref); head != 0 {
					t.Errorf("head of %s %q = %d, want 0", ref.Kind, ref.Name, head)
				}
			}
			// The original sender still gets the original reply, and the one
			// stored message is the one token that was spent.
			if again := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", original)); again != sent {
				t.Errorf("retry of the original = %+v, want %+v", again, sent)
			}
			if spent := tb.tokensSpent(); spent != 1 {
				t.Errorf("%v tokens of the rate limit are spent, want 1", spent)
			}
		})
	}
}

// TestSend_SameMessageAgain: the message form with an id is idempotent
// although the broker stamps another time on every call: the same peer
// sending the same content gets the reply of the first send.
func TestSend_SameMessageAgain(t *testing.T) {
	const id = "message-again-0001"
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit = 2 }))
	message := wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", ID: id, Body: json.RawMessage(`{"text":"one","n":[1,2]}`)}

	sent := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", message))
	stored := tb.storedMessage(t, id)

	// At the same instant the built payload has the same bytes.
	if again := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", message)); again != sent {
		t.Errorf("retry at the same instant = %+v, want %+v", again, sent)
	}
	// Later it has not, and the content decides. Whitespace is no content,
	// and the default source is the source of a request that names none.
	tb.clock.Advance(time.Second)
	spaced := message
	spaced.Body = json.RawMessage(" {\n\t\"text\" : \"one\",\n\t\"n\" : [ 1, 2 ]\n} ")
	spaced.Source = wire.DefaultSource
	for name, m := range map[string]wire.SendMessage{"the same request": message, "another spelling of it": spaced} {
		if again := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", m)); again != sent {
			t.Errorf("%s, a second later = %+v, want %+v", name, again, sent)
		}
	}
	// The payload form of the stored bytes is the same message too.
	if again := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", string(stored.Payload), nil)); again != sent {
		t.Errorf("the stored payload sent again = %+v, want %+v", again, sent)
	}

	if after := tb.storedMessage(t, id); !reflect.DeepEqual(after, stored) {
		t.Errorf("a retry changed the stored message: %+v, was %+v", after, stored)
	}
	if !strings.Contains(string(stored.Payload), `"ts":"2026-11-27T10:00:00Z"`) {
		t.Errorf("stored payload = %s, want the time of the first send", stored.Payload)
	}
	if head := tb.head(t, inboxLog("bob/desk")); head != 1 {
		t.Errorf("head = %d, want 1", head)
	}
	if posts := tb.posts(t); len(posts) != 1 {
		t.Errorf("post events = %v, want one", posts)
	}

	// The five sends cost one token of two.
	other := wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("two")}
	decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", other))
	wantError(t, tb.sendMessage(t, "alice", "laptop", other), wire.CodeRateLimited)
	if again := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop", message)); again != sent {
		t.Errorf("retry at the limit = %+v, want %+v", again, sent)
	}
}

// TestSend_ConcurrentSameID sends one id from many goroutines at once: one
// message is stored, every caller gets its seq, and one token is spent.
func TestSend_ConcurrentSameID(t *testing.T) {
	const callers = 8
	payload := payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic, Body: textBody("once")})
	requests := map[string]wire.SendRequest{
		"payload form": {Session: "laptop", Payload: payload},
		"message form": {Session: "laptop", Message: &wire.SendMessage{
			Kind: wire.KindTopic, To: topicName, ID: "concurrent-id-0001", Body: textBody("once"),
		}},
	}
	for name, req := range requests {
		t.Run(name, func(t *testing.T) {
			tb := twoPeers(t)
			alice := Caller{Login: "alice"}

			type result struct {
				reply wire.SendReply
				err   error
			}
			results := make(chan result, callers)
			start := make(chan struct{})
			for range callers {
				go func() {
					<-start
					reply, err := tb.svc.Send(alice, req, sigBinding{})
					results <- result{reply, err}
				}()
			}
			close(start)
			var first wire.SendReply
			for i := range callers {
				select {
				case res := <-results:
					if res.err != nil {
						t.Fatalf("Send: %v", res.err)
					}
					if i == 0 {
						first = res.reply
					}
					if res.reply != first || res.reply.Seq != 1 {
						t.Errorf("reply = %+v, want %+v with seq 1", res.reply, first)
					}
				case <-time.After(requestTimeout):
					t.Fatal("a send did not return")
				}
			}
			if head := tb.head(t, topicLog(topicName)); head != 1 {
				t.Errorf("head = %d, want 1", head)
			}
			if posts := tb.posts(t); len(posts) != 1 {
				t.Errorf("post events = %v, want one", posts)
			}

			if spent := tb.tokensSpent(); spent != 1 {
				t.Errorf("%v tokens of the rate limit are spent, want 1", spent)
			}
		})
	}
}

// TestSend_ConcurrentSenders: messages sent to one log at once get the seqs
// 1..n, each exactly once.
func TestSend_ConcurrentSenders(t *testing.T) {
	const perSender = 10
	tb := twoPeers(t)
	senders := []struct {
		caller  Caller
		session string
	}{{Caller{Login: "alice"}, "laptop"}, {Caller{Login: "bob"}, "desk"}}

	seqs := make(chan int64, len(senders)*perSender)
	errs := make(chan error, len(senders)*perSender)
	for _, sender := range senders {
		for range perSender {
			go func() {
				reply, err := tb.svc.Send(sender.caller, wire.SendRequest{Session: sender.session, Message: &wire.SendMessage{
					Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody("hello"),
				}}, sigBinding{})
				if err != nil {
					errs <- err
					return
				}
				seqs <- reply.Seq
			}()
		}
	}
	seen := make(map[int64]bool)
	for range len(senders) * perSender {
		select {
		case seq := <-seqs:
			if seen[seq] || seq < 1 || seq > int64(len(senders)*perSender) {
				t.Errorf("seq %d was handed out twice or is out of range", seq)
			}
			seen[seq] = true
		case err := <-errs:
			t.Fatalf("Send: %v", err)
		case <-time.After(requestTimeout):
			t.Fatal("a send did not return")
		}
	}
	if posts := tb.posts(t); len(posts) != len(senders)*perSender {
		t.Errorf("%d post events, want %d", len(posts), len(senders)*perSender)
	}
}

// TestMessageGet: a message of a topic or of the broadcast log is open to
// everybody, a direct message to the logins of its two ends.
func TestMessageGet(t *testing.T) {
	tb := twoPeers(t, withStatic("alice", "bob", "carol"))
	topic := tb.sendText(t, "alice", "laptop", topicName, "for everybody")
	broadcast := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop",
		wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody("hello")}))
	direct := decodeReply[wire.SendReply](t, tb.sendMessage(t, "alice", "laptop",
		wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: textBody("between us")}))

	tests := []struct {
		name  string
		login string
		id    string
		code  string // empty: the record
	}{
		{"topic message, its sender", "alice", topic.ID, ""},
		{"topic message, a subscriber-to-be", "bob", topic.ID, ""},
		{"topic message, a login without a session", "carol", topic.ID, ""},
		{"broadcast, another login", "carol", broadcast.ID, ""},
		{"direct message, the sender's login", "alice", direct.ID, ""},
		{"direct message, the recipient's login", "bob", direct.ID, ""},
		{"direct message, a third login", "carol", direct.ID, wire.CodeUnknownMessage},
		{"an id that does not exist", "alice", "no-such-message-0001", wire.CodeUnknownMessage},
		{"a malformed id", "alice", "no such id", wire.CodeInvalidName},
		{"no id", "alice", "", wire.CodeInvalidName},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tb.getMessage(t, tc.login, tc.id)
			if tc.code != "" {
				wantError(t, r, tc.code)
				return
			}
			got := decodeReply[wire.Message](t, r)
			row := tb.storedMessage(t, tc.id)
			if !reflect.DeepEqual(got, record(row)) || got.ID != tc.id || got.Attestation.From != "alice/laptop" {
				t.Errorf("record = %+v, want the record of %+v", got, row)
			}
		})
	}

	// A third login learns nothing from the answer: it is the answer for an
	// id that does not exist, word for word.
	hidden := errorOf(t, tb.getMessage(t, "carol", direct.ID), wire.CodeUnknownMessage)
	if !strings.Contains(hidden.Message, direct.ID) || strings.Contains(hidden.Message, "bob") {
		t.Errorf("message = %q", hidden.Message)
	}
	absent := strings.Repeat("0", len(direct.ID))
	missing := errorOf(t, tb.getMessage(t, "carol", absent), wire.CodeUnknownMessage)
	if strings.Replace(missing.Message, absent, direct.ID, 1) != hidden.Message {
		t.Errorf("a hidden message reads %q, a missing one %q", hidden.Message, missing.Message)
	}

	// The record on the wire, member by member.
	payload, _ := json.Marshal(string(tb.storedMessage(t, topic.ID).Payload))
	want := `{"id":"` + topic.ID + `","log":{"kind":"topic","name":"` + topicName + `"},"seq":1,"payload":` + string(payload) +
		`,"sig":null,"attestation":{"from":"alice/laptop","sig_check":"none","key_fp":"","received_at":"2026-11-27T10:00:00Z"}}`
	if got := strings.TrimSpace(string(tb.getMessage(t, "bob", topic.ID).body)); got != want {
		t.Errorf("body = %s\nwant   %s", got, want)
	}
	// Reading a message is not an event of the audit log.
	if events := tb.auditEvents(t); len(eventsOf(events, auditPost)) != 3 || len(events) != 6 {
		t.Errorf("audit = %v, want two sessions, a topic and three posts", events)
	}
}

// TestSendRoutes checks what the HTTP layer enforces on the routes of this
// file: a token and the POST method.
func TestSendRoutes(t *testing.T) {
	tb := newTestBroker(t)
	for _, path := range []string{wire.PathSend, wire.PathMessageGet} {
		t.Run(path, func(t *testing.T) {
			wantError(t, tb.send(t, http.MethodPost, path, jsonHeader(), []byte(`{}`)), wire.CodeUnauthorized)
			wantError(t, tb.send(t, http.MethodPost, path, authHeader("pbt_unknown"), []byte(`{}`)), wire.CodeUnauthorized)
			r := tb.send(t, http.MethodGet, path, authHeader(tb.token(t, "alice")), nil)
			wantError(t, r, wire.CodeMethodNotAllowed)
			if got := r.header.Get("Allow"); got != http.MethodPost {
				t.Errorf("Allow = %q, want POST", got)
			}
			wantError(t, tb.send(t, http.MethodPost, path, authHeader(tb.token(t, "alice")),
				[]byte(`{"no_such_member":1}`)), wire.CodeBadRequest)
		})
	}
	if events := tb.auditEvents(t); len(events) != 0 {
		t.Errorf("audit = %v, want nothing", events)
	}
}

// TestSend_StoreFailure: a store that fails is a failure of the broker, not
// an error of the API, and a send that failed keeps its token.
func TestSend_StoreFailure(t *testing.T) {
	tb := twoPeers(t)
	alice := Caller{Login: "alice"}
	sent := tb.sendText(t, "alice", "laptop", topicName, "before")
	if err := tb.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	calls := map[string]func() error{
		"Send, message form": func() error {
			_, err := tb.svc.Send(alice, wire.SendRequest{Session: "laptop", Message: &wire.SendMessage{
				Kind: wire.KindTopic, To: topicName, Body: textBody("after"),
			}}, sigBinding{})
			return err
		},
		"Send, payload form": func() error {
			_, err := tb.svc.Send(alice, wire.SendRequest{Session: "laptop", Payload: payloadText(t,
				wire.Payload{From: "alice/laptop", To: "bob/desk", Kind: wire.KindDirect})}, sigBinding{})
			return err
		},
		"MessageGet": func() error {
			_, err := tb.svc.MessageGet(alice, wire.MessageGetRequest{ID: sent.ID})
			return err
		},
		// The steps of a send behind the first one that reads the store.
		"checkRecipient": func() error { return tb.svc.checkRecipient("bob/desk") },
		"post": func() error {
			_, _, err := tb.svc.post("alice/laptop", topicLog(topicName), outgoing{
				payload: wire.Payload{ID: "store-failure-0001"}, raw: []byte(`{}`),
			}, sigBinding{})
			return err
		},
		"sentBefore": func() error {
			_, _, err := tb.svc.sentBefore("alice/laptop", outgoing{payload: wire.Payload{ID: sent.ID}})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			var apiErr *wire.Error
			if !errors.Is(err, store.ErrClosed) || errors.As(err, &apiErr) {
				t.Errorf("%s on a closed store = %v, want store.ErrClosed and no API error", name, err)
			}
		})
	}
	r := tb.sendMessage(t, "alice", "laptop", wire.SendMessage{Kind: wire.KindTopic, To: topicName, Body: textBody("after")})
	if apiErr := errorOf(t, r, wire.CodeInternal); apiErr.Message != "internal error" {
		t.Errorf("message = %q", apiErr.Message)
	}
}

// TestSend_RecipientDeletedMeanwhile: a recipient whose session goes away
// between the lookup and the append is an unknown recipient.
func TestSend_RecipientDeletedMeanwhile(t *testing.T) {
	tb := twoPeers(t)
	out := outgoing{
		payload: wire.Payload{ID: "late-recipient-0001"},
		raw:     []byte(rawPayload("late-recipient-0001", "alice/laptop", "bob/gone", "direct", `1`)),
	}
	_, posted, err := tb.svc.post("alice/laptop", inboxLog("bob/gone"), out, sigBinding{})
	var apiErr *wire.Error
	if posted || !errors.As(err, &apiErr) || apiErr.Code != wire.CodeUnknownRecipient {
		t.Errorf("post to a missing inbox = posted %v, %v, want unknown_recipient", posted, err)
	}
	if posts := tb.posts(t); len(posts) != 0 {
		t.Errorf("post events = %v, want none", posts)
	}
}

func TestSameMessage(t *testing.T) {
	stored := store.MessageRow{
		ID: "same-message-0001", Sender: "alice/laptop",
		Payload: []byte(rawPayload("same-message-0001", "alice/laptop", topicName, "topic", `{"text":"x"}`)),
	}
	built := func(edit func(*wire.Payload)) outgoing {
		p := wire.Payload{ID: stored.ID, To: topicName, Kind: wire.KindTopic, Source: wire.DefaultSource, Body: json.RawMessage(`{ "text": "x" }`)}
		if edit != nil {
			edit(&p)
		}
		return outgoing{payload: p, built: true}
	}
	tests := []struct {
		name   string
		stored store.MessageRow
		peer   string
		out    outgoing
		want   bool
	}{
		{"the same bytes", stored, "alice/laptop", outgoing{raw: stored.Payload}, true},
		{"other bytes", stored, "alice/laptop", outgoing{raw: append([]byte(" "), stored.Payload...)}, false},
		{"the same bytes of another peer", stored, "bob/desk", outgoing{raw: stored.Payload}, false},
		{"the same content, built", stored, "alice/laptop", built(nil), true},
		{"the same content of another peer, built", stored, "bob/desk", built(nil), false},
		{"another body, built", stored, "alice/laptop", built(func(p *wire.Payload) { p.Body = json.RawMessage(`{"text":"y"}`) }), false},
		{"a body that is no JSON, built", stored, "alice/laptop", built(func(p *wire.Payload) { p.Body = json.RawMessage(`{`) }), false},
		{"another source, built", stored, "alice/laptop", built(func(p *wire.Payload) { p.Source = "other" }), false},
		{"another target, built", stored, "alice/laptop", built(func(p *wire.Payload) { p.To = "notes" }), false},
		{"another kind, built", stored, "alice/laptop", built(func(p *wire.Payload) { p.Kind = wire.KindDirect }), false},
		{
			"a stored payload that does not parse, built",
			store.MessageRow{ID: stored.ID, Sender: "alice/laptop", Payload: []byte(`{"n":1}`)},
			"alice/laptop", built(nil), false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameMessage(tc.stored, tc.peer, tc.out); got != tc.want {
				t.Errorf("sameMessage = %v, want %v", got, tc.want)
			}
		})
	}
}
