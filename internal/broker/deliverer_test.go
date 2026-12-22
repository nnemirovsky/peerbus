package broker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/seal"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// waitUntil polls cond until it holds, and fails the test after streamTimeout.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(streamTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// withFastBackoff makes the workers wait two milliseconds wherever they would
// back off.
func withFastBackoff() brokerOption {
	return withOption(WithDeliveryBackoff(2 * time.Millisecond))
}

// withPostTimeout shortens the time one POST may take.
func withPostTimeout(d time.Duration) brokerOption {
	return withOption(func(s *Service) { s.deliver.postTimeout = d })
}

// hookBroker is twoPeers with webhooks on for the loopback network, a short
// keep-alive and a fast backoff. The workers run once the test calls
// runBackground.
func hookBroker(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	fast := withFastBackoff()
	all := append([]brokerOption{withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), fast}, opts...)
	return twoPeers(t, all...)
}

// waitRequests waits until the receiver got n requests, and returns them.
func (r *receiver) waitRequests(t *testing.T, n int) []hookRequest {
	t.Helper()
	waitUntil(t, fmt.Sprintf("%d webhook requests", n), func() bool { return len(r.requests()) >= n })
	return r.requests()
}

// blockRequests makes the receiver hold every request until the returned
// function is called (and at the end of the test), and returns the channel
// that gets a note per request that arrived.
func (r *receiver) blockRequests(t *testing.T) (entered <-chan struct{}, unblock func()) {
	t.Helper()
	enter := make(chan struct{}, 1024)
	release := make(chan struct{})
	r.mu.Lock()
	r.entered, r.release = enter, release
	r.mu.Unlock()
	var once sync.Once
	unblock = func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	return enter, unblock
}

// waitEntered waits until a request arrived at a receiver that blocks them.
func waitEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(streamTimeout):
		t.Fatal("the POST never arrived")
	}
}

// deliveredBody is the body of a message delivery.
type deliveredBody struct {
	Type        string            `json:"type"`
	DeliveryID  string            `json:"delivery_id"`
	SentAt      string            `json:"sent_at"`
	Session     string            `json:"session"`
	Message     wire.Message      `json:"message"`
	BrokerCheck map[string]string `json:"broker_check"`
	Text        string            `json:"text"`
}

// decode decodes a delivery and checks its signature, which is the github
// format with the default header.
func (h hookRequest) decode(t *testing.T) deliveredBody {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write(h.body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := h.header.Get("X-Peerbus-Signature"); got != want {
		t.Fatalf("signature = %q, want %q", got, want)
	}
	var b deliveredBody
	if err := json.Unmarshal(h.body, &b); err != nil {
		t.Fatalf("delivery body %s: %v", h.body, err)
	}
	if got := h.header.Get(wire.HeaderDelivery); got != b.DeliveryID {
		t.Fatalf("%s = %q, the body says %q", wire.HeaderDelivery, got, b.DeliveryID)
	}
	return b
}

// hookIDs returns the message ids of the deliveries, in order.
func hookIDs(t *testing.T, reqs []hookRequest) []string {
	t.Helper()
	ids := make([]string, 0, len(reqs))
	for _, r := range reqs {
		ids = append(ids, r.decode(t).Message.ID)
	}
	return ids
}

// hookRow reads the stored webhook of a session.
func (tb *testBroker) hookRow(t *testing.T, login, session string) store.Webhook {
	t.Helper()
	row, err := tb.store.GetWebhook(store.SessionKey{Login: login, Name: session})
	if err != nil {
		t.Fatalf("GetWebhook(%s/%s): %v", login, session, err)
	}
	return row
}

// hookInfo shows the webhook of a static login's session through the API.
func (tb *testBroker) hookInfo(t *testing.T, login, session string) wire.WebhookInfo {
	t.Helper()
	r := tb.hookOp(t, wire.PathWebhookShow, tb.token(t, login), session)
	return decodeReply[wire.WebhookReply](t, r).Webhook
}

// assertNoURLLeak checks that no text a webhook failure leaves behind holds
// the token of the URL, the secret or the body a receiver answered with.
func (tb *testBroker) assertNoURLLeak(t *testing.T, login, session string) {
	t.Helper()
	row := tb.hookRow(t, login, session)
	text := tb.log.String() + strings.Join(tb.auditEvents(t), "\n") + row.LastError + row.DisabledReason
	assertNoSecret(t, "the log, the audit and the stored errors", text,
		"TOKENINPATH", "TOKENINQUERY", webhookSecret, "response body that must stay")
}

// mailTo sends a direct message from bob/desk to alice/laptop and returns its
// id.
func (tb *testBroker) mailTo(t *testing.T, text string) string {
	t.Helper()
	return tb.sendDirect(t, "bob", "desk", "alice/laptop", text).ID
}

// waitWorkersGone waits until no webhook worker of the broker runs.
func waitWorkersGone(t *testing.T, tb *testBroker) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		tb.svc.hub.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(streamTimeout):
		t.Fatal("a webhook worker is still running")
	}
}

// sessionBorn returns the creation time of a session on the broker's clock, in
// Unix nanoseconds, as the delivery id takes it.
func (tb *testBroker) sessionBorn(t *testing.T, login, session string) int64 {
	t.Helper()
	sess, err := tb.store.GetSession(store.SessionKey{Login: login, Name: session})
	if err != nil {
		t.Fatalf("GetSession(%s/%s): %v", login, session, err)
	}
	return sess.Created.UnixNano()
}

func TestDeliveryID_Vector(t *testing.T) {
	// Pinned: a change to the derivation changes every id a receiver has seen.
	const born = 1764583200000000000
	if got, want := deliveryID("alice/laptop", born, 7, 3, 0), "d_dc438e7570c6f1efd998baf61dd94be3"; got != want {
		t.Errorf("deliveryID(n=0) = %s, want %s", got, want)
	}
	if got, want := deliveryID("alice/laptop", born, 7, 3, 2), "d_2ef39d770eb9ab4ae9b3fdc8135a48d8"; got != want {
		t.Errorf("deliveryID(n=2) = %s, want %s", got, want)
	}
	seen := map[string]bool{}
	for _, id := range []string{
		deliveryID("alice/laptop", born, 7, 3, 0), deliveryID("alice/desk", born, 7, 3, 0),
		deliveryID("alice/laptop", born+1, 7, 3, 0),
		deliveryID("alice/laptop", born, 8, 3, 0), deliveryID("alice/laptop", born, 7, 4, 0),
	} {
		if seen[id] || strings.Contains(id, ".") {
			t.Errorf("delivery id %q repeats or holds a dot", id)
		}
		seen[id] = true
	}
}

func TestWorker_BackoffDoublesToTheCeiling(t *testing.T) {
	tb := newTestBroker(t)
	tb.svc.deliver.jitter = func(ceiling time.Duration) time.Duration { return ceiling }
	w := &worker{s: tb.svc}
	var got []time.Duration
	for w.fails = 1; w.fails <= 12; w.fails++ {
		got = append(got, w.backoff())
	}
	want := []time.Duration{
		time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
		32 * time.Second, 64 * time.Second, 128 * time.Second, 256 * time.Second,
		5 * time.Minute, 5 * time.Minute, 5 * time.Minute,
	}
	if !slices.Equal(got, want) {
		t.Errorf("backoff ceilings = %v, want %v", got, want)
	}
	w.fails = 500
	if got := w.backoff(); got != 5*time.Minute {
		t.Errorf("backoff after 500 failures = %v", got)
	}
	// With the real jitter the pause is anywhere in [0, ceiling].
	prod := defaultDeliverTiming()
	for range 200 {
		if d := prod.jitter(time.Second); d < 0 || d > time.Second {
			t.Fatalf("jitter(1s) = %v", d)
		}
	}
}

func TestWithDeliveryBackoff(t *testing.T) {
	var s Service
	s.deliver = defaultDeliverTiming()
	// a stand-in for the default, which zero and a negative pause leave alone
	s.deliver.jitter = func(ceiling time.Duration) time.Duration { return ceiling + time.Nanosecond }
	WithDeliveryBackoff(0)(&s)
	WithDeliveryBackoff(-time.Second)(&s)
	if got := s.deliver.jitter(time.Minute); got != time.Minute+time.Nanosecond {
		t.Fatalf("jitter after a zero and a negative pause = %v, want the one before", got)
	}
	WithDeliveryBackoff(3 * time.Millisecond)(&s)
	for _, ceiling := range []time.Duration{time.Second, 5 * time.Minute} {
		if got := s.deliver.jitter(ceiling); got != 3*time.Millisecond {
			t.Errorf("jitter(%v) = %v, want the fixed pause", ceiling, got)
		}
	}
}

func TestDeliverer_InOrderAcrossLogs(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	tb.sendText(t, "bob", "desk", topicName, "topic one")
	tb.mailTo(t, "direct one")
	tb.sendBroadcast(t, "bob", "desk", "broadcast one")
	tb.sendText(t, "bob", "desk", topicName, "topic two")
	tb.mailTo(t, "direct two")
	want := tb.unread(t, "alice", "laptop")
	if len(want) != 5 {
		t.Fatalf("unread = %v, want 5 records", want)
	}

	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	reqs := rcv.waitRequests(t, 5)
	waitUntil(t, "every record acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	// The audit event of an ack is written after the ack is applied.
	waitUntil(t, "every ack audited", func() bool { return len(eventsOf(tb.auditEvents(t), auditAck)) >= 5 })
	if got := hookIDs(t, rcv.requests()); !slices.Equal(got, want) {
		t.Errorf("delivered ids = %v, want the order of a pull: %v", got, want)
	}
	for _, req := range reqs {
		b := req.decode(t)
		if b.Type != "message" || b.Session != "alice/laptop" || !strings.HasPrefix(b.DeliveryID, "d_") ||
			b.BrokerCheck[framing.BrokerCheckSig] != wire.SigCheckNone || !strings.Contains(b.Text, "broker check: none") {
			t.Errorf("delivery = %+v", b)
		}
		if req.path != "/api/hooks/TOKENINPATH/deliver" || req.header.Get("X-Peerbus-Session") != "alice/laptop" {
			t.Errorf("request path %q, session header %q", req.path, req.header.Get("X-Peerbus-Session"))
		}
	}
	info := tb.hookInfo(t, "alice", "laptop")
	if info.State != wire.WebhookStateActive || info.LastOKAt == nil || info.Failures != 0 {
		t.Errorf("webhook after delivery = %+v", info)
	}
	events := tb.auditEvents(t)
	var viaHook int
	for _, ev := range eventsOf(events, auditDeliver) {
		if strings.Contains(ev, `"via":"webhook"`) && strings.Contains(ev, `"to":"alice/laptop"`) {
			viaHook++
		}
	}
	if viaHook != 5 || len(eventsOf(events, auditAck)) != 5 {
		t.Errorf("audit: %d webhook deliveries and %d acks, want 5 and 5", viaHook, len(eventsOf(events, auditAck)))
	}
	if n := len(rcv.requests()); n != 5 {
		t.Errorf("the receiver got %d requests, want 5", n)
	}
	tb.assertNoURLLeak(t, "alice", "laptop")
}

func TestDeliverer_LiveMessageWakesAnIdleWorker(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	id := tb.mailTo(t, "later")
	reqs := rcv.waitRequests(t, 1)
	if got := hookIDs(t, reqs); !slices.Equal(got, []string{id}) {
		t.Errorf("delivered %v, want %s", got, id)
	}
}

func TestDeliverer_SetBeforeRunBackgroundStartsWithIt(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	id := tb.mailTo(t, "waiting")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	tb.svc.hub.mu.Lock()
	started := tb.svc.hub.webhooks[store.SessionKey{Login: "alice", Name: "laptop"}].started
	tb.svc.hub.mu.Unlock()
	if started {
		t.Fatal("a worker started before the background work did")
	}
	tb.runBackground(t)
	if got := hookIDs(t, rcv.waitRequests(t, 1)); !slices.Equal(got, []string{id}) {
		t.Errorf("delivered %v, want %s", got, id)
	}
}

func TestDeliverer_AckOnlyAfter2xxAndRetryKeepsTheDeliveryID(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	rcv.setStatus(http.StatusInternalServerError)
	tb.runBackground(t)
	id := tb.mailTo(t, "retried")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())

	rcv.waitRequests(t, 2)
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{id}) {
		t.Errorf("unread while the receiver fails = %v, want the record", got)
	}
	waitUntil(t, "the failure to be recorded", func() bool { return tb.hookInfo(t, "alice", "laptop").Failures >= 2 })
	info := tb.hookInfo(t, "alice", "laptop")
	if info.State != wire.WebhookStateFailing || info.LastError != "status 500" {
		t.Errorf("webhook while failing = %+v", info)
	}

	rcv.setStatus(http.StatusOK)
	waitUntil(t, "the record to be acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	reqs := rcv.requests()
	first := reqs[0].decode(t).DeliveryID
	for _, r := range reqs {
		if got := r.decode(t).DeliveryID; got != first {
			t.Fatalf("delivery id changed on a retry: %s then %s", first, got)
		}
	}
	if got := tb.hookInfo(t, "alice", "laptop"); got.State != wire.WebhookStateActive || got.Failures != 0 || got.LastError != "" {
		t.Errorf("webhook after recovery = %+v", got)
	}
	tb.assertNoURLLeak(t, "alice", "laptop")
}

func TestDeliverer_RestartResumesWithTheSameDeliveryID(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	rcv.setStatus(http.StatusInternalServerError)
	stop := tb.runBackground(t)
	tb.mailTo(t, "across a restart")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	first := rcv.waitRequests(t, 1)[0].decode(t).DeliveryID
	stop()

	fast := withFastBackoff()
	again := newTestBroker(t, rebuiltFrom(tb), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), fast)
	rcv.setStatus(http.StatusOK)
	before := len(rcv.requests())
	again.runBackground(t)
	waitUntil(t, "the record to be acked after the restart", func() bool { return len(again.unread(t, "alice", "laptop")) == 0 })
	reqs := rcv.requests()
	if len(reqs) <= before {
		t.Fatal("the restarted broker posted nothing")
	}
	if got := reqs[before].decode(t).DeliveryID; got != first {
		t.Errorf("delivery id after the restart = %s, want %s", got, first)
	}
}

func TestDeliverer_RewindDeliversUnderANewDeliveryID(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	ids := []string{
		tb.sendText(t, "bob", "desk", topicName, "one").ID,
		tb.sendText(t, "bob", "desk", topicName, "two").ID,
	}
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	rcv.waitRequests(t, 2)
	waitUntil(t, "both acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })

	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	reqs := rcv.waitRequests(t, 4)
	first, second := reqs[:2], reqs[2:4]
	if got := hookIDs(t, second); !slices.Equal(got, ids) {
		t.Fatalf("redelivered %v, want %v", got, ids)
	}
	log, err := tb.store.GetLog(topicLog(topicName))
	if err != nil {
		t.Fatalf("GetLog: %v", err)
	}
	born := tb.sessionBorn(t, "alice", "laptop")
	for i := range ids {
		was, now := first[i].decode(t).DeliveryID, second[i].decode(t).DeliveryID
		if was != deliveryID("alice/laptop", born, log.ID, int64(i+1), 0) {
			t.Errorf("first delivery id of record %d = %s", i+1, was)
		}
		if now == was || now != deliveryID("alice/laptop", born, log.ID, int64(i+1), 1) {
			t.Errorf("delivery id after the rewind of record %d = %s (was %s), want the one for n = 1", i+1, now, was)
		}
	}
	waitUntil(t, "the replay acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
}

// TestDeliverer_RecreatedSessionDeliversUnderNewDeliveryIDs: a session that is
// deleted and created again under the same name starts its rewind counts over
// (its placements go with it), so a replay of records its earlier incarnation
// was given still comes under new delivery ids: the creation time of the
// session is part of the id.
func TestDeliverer_RecreatedSessionDeliversUnderNewDeliveryIDs(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	id := tb.sendText(t, "bob", "desk", topicName, "one").ID
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	first := rcv.waitRequests(t, 1)[0].decode(t)
	waitUntil(t, "the record acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })

	decodeReply[wire.Empty](t, tb.post(t, wire.PathSessionDelete, tb.token(t, "alice"), wire.SessionRequest{Session: "laptop"}))
	tb.clock.Advance(time.Second)
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	again := rcv.waitRequests(t, 2)[1].decode(t)
	if again.Message.ID != id {
		t.Fatalf("the recreated session got %s, want the replay of %s", again.Message.ID, id)
	}
	if again.DeliveryID == first.DeliveryID {
		t.Errorf("the replay to the recreated session reused delivery id %s", first.DeliveryID)
	}
}

func TestDeliverer_PostFailures(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, rcv *receiver) brokerOption
		want  string
	}{
		{
			name: "timeout",
			setup: func(t *testing.T, rcv *receiver) brokerOption {
				rcv.blockRequests(t)
				return withPostTimeout(100 * time.Millisecond)
			},
			want: "timeout",
		},
		{
			name: "redirect",
			setup: func(_ *testing.T, rcv *receiver) brokerOption {
				rcv.setStatus(http.StatusFound)
				return withPostTimeout(time.Second)
			},
			want: "redirect not followed",
		},
		{
			name: "status",
			setup: func(_ *testing.T, rcv *receiver) brokerOption {
				rcv.setStatus(http.StatusBadRequest)
				return withPostTimeout(time.Second)
			},
			want: "status 400",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rcv := newReceiver(t)
			tb := hookBroker(t, tt.setup(t, rcv))
			tb.runBackground(t)
			id := tb.mailTo(t, "refused")
			tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
			waitUntil(t, "the failure class", func() bool { return tb.hookRow(t, "alice", "laptop").LastError == tt.want })
			if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{id}) {
				t.Errorf("unread = %v, want the record to stay unacked", got)
			}
			for _, r := range rcv.requests() {
				if r.path != "/api/hooks/TOKENINPATH/deliver" {
					t.Errorf("a request went to %q: the redirect was followed", r.path)
				}
			}
			tb.assertNoURLLeak(t, "alice", "laptop")
		})
	}
}

func TestDeliverer_GoneDisablesAndSetEnablesAgain(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	rcv.setStatus(http.StatusGone)
	tb.runBackground(t)
	id := tb.mailTo(t, "to a gone endpoint")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())

	key := store.SessionKey{Login: "alice", Name: "laptop"}
	waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
	row := tb.hookRow(t, "alice", "laptop")
	if row.DisabledReason != "status 410" {
		t.Errorf("disabled reason = %q", row.DisabledReason)
	}
	if got := tb.hookInfo(t, "alice", "laptop"); got.State != wire.WebhookStateDisabled || got.DisabledReason != "status 410" {
		t.Errorf("webhook = %+v", got)
	}
	waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })
	if n := len(rcv.requests()); n != 1 {
		t.Errorf("the receiver got %d requests, want 1: a disabled webhook is not posted to", n)
	}
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{id}) {
		t.Errorf("unread = %v, want the record to stay for a pull", got)
	}
	disables := eventsOf(tb.auditEvents(t), auditWebhookDisable)
	if want := []string{`{"event":"webhook_disable","session":"alice/laptop","reason":"status 410"}`}; !slices.Equal(disables, want) {
		t.Errorf("webhook_disable events = %v, want %v", disables, want)
	}

	rcv.setStatus(http.StatusOK)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	waitUntil(t, "delivery after set", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	if got := tb.hookInfo(t, "alice", "laptop"); got.State != wire.WebhookStateActive {
		t.Errorf("webhook after set = %+v", got)
	}
}

func TestDeliverer_DisableRule(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	rcv.setStatus(http.StatusInternalServerError)
	tb.runBackground(t)
	tb.mailTo(t, "never accepted")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())

	// Twenty failures in a row are not enough while the run spans no time.
	waitUntil(t, "25 failures", func() bool { return tb.hookRow(t, "alice", "laptop").Failures >= 25 })
	if row := tb.hookRow(t, "alice", "laptop"); !row.Disabled.IsZero() {
		t.Fatalf("disabled after %d failures within one instant", row.Failures)
	}
	tb.clock.Advance(time.Hour)
	waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
	row := tb.hookRow(t, "alice", "laptop")
	if row.DisabledReason != "status 500" {
		t.Errorf("disabled reason = %q, want the class of the failures", row.DisabledReason)
	}

	rcv.setStatus(http.StatusOK)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	waitUntil(t, "delivery after set", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	if got := tb.hookInfo(t, "alice", "laptop"); got.State != wire.WebhookStateActive || got.Failures != 0 {
		t.Errorf("webhook after set = %+v", got)
	}
}

func TestDeliverer_SetDuringAPostThatGets410(t *testing.T) {
	tb := hookBroker(t)
	old, fresh := newReceiver(t), newReceiver(t)
	old.setStatus(http.StatusGone)
	entered, unblock := old.blockRequests(t)
	tb.runBackground(t)
	id := tb.mailTo(t, "in flight")
	tb.mustSetHook(t, "alice", "laptop", old.hookURL())
	waitEntered(t, entered)

	tb.mustSetHook(t, "alice", "laptop", fresh.hookURL())
	unblock()
	if got := hookIDs(t, fresh.waitRequests(t, 1)); !slices.Equal(got, []string{id}) {
		t.Errorf("the new webhook got %v, want %s", got, id)
	}
	waitUntil(t, "the record acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	row := tb.hookRow(t, "alice", "laptop")
	if !row.Disabled.IsZero() || tb.hookInfo(t, "alice", "laptop").State != wire.WebhookStateActive {
		t.Errorf("the late 410 of the replaced webhook disabled the new one: %+v", row)
	}
	if got := eventsOf(tb.auditEvents(t), auditWebhookDisable); len(got) != 0 {
		t.Errorf("webhook_disable events = %v, want none", got)
	}
}

// TestDeliverer_SetBetweenTheCheckAndTheAck: a set of the session's webhook
// that comes after the worker found the row of its generation, and before it
// acked the record it posted, waits until the record is acked. When the set
// returns, the replaced generation acks nothing more: a record still unread
// then is the new webhook's, never acked behind its back.
func TestDeliverer_SetBetweenTheCheckAndTheAck(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	var tb *testBroker
	var fresh *receiver
	var armed atomic.Bool
	var once sync.Once
	waits := make(chan struct{}, 1)
	setDone := make(chan struct{})
	unreadAtSet := -1
	hooks := streamHooks{
		webhookWaits: func(store.SessionKey) {
			select {
			case waits <- struct{}{}:
			default:
			}
		},
		settling: func(store.SessionKey) {
			if !armed.Load() {
				return
			}
			once.Do(func() {
				go func() {
					defer close(setDone)
					caller := Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
					req := wire.WebhookSetRequest{Session: key.Name, URL: fresh.hookURL(), Secret: webhookSecret}
					if _, err := tb.svc.WebhookSet(caller, req); err != nil {
						t.Errorf("WebhookSet: %v", err)
						return
					}
					rows, _, err := tb.store.Unread(key, wire.MaxPullLimit, 1<<20, nil)
					if err != nil {
						t.Errorf("Unread: %v", err)
						return
					}
					unreadAtSet = len(rows)
				}()
				// The worker goes on once the set waits for the change lock,
				// or once it went through without waiting.
				select {
				case <-waits:
				case <-setDone:
				case <-time.After(streamTimeout):
					t.Error("the set neither waited nor returned")
				}
			})
		},
	}
	tb = hookBroker(t, withStreamHooks(hooks))
	old := newReceiver(t)
	fresh = newReceiver(t)
	tb.runBackground(t)
	tb.mustSetHook(t, key.Login, key.Name, old.hookURL())

	armed.Store(true)
	id := tb.mailTo(t, "settled while the webhook is replaced")
	select {
	case <-setDone:
	case <-time.After(streamTimeout):
		t.Fatal("the set did not return")
	}
	if unreadAtSet != 0 {
		t.Fatalf("%d records unread when the set returned, want 0: the replaced generation acked after the set", unreadAtSet)
	}
	if got := hookIDs(t, old.requests()); !slices.Equal(got, []string{id}) {
		t.Errorf("the replaced webhook got %v, want %s", got, id)
	}
	after := tb.mailTo(t, "after the set")
	if got := hookIDs(t, fresh.waitRequests(t, 1)); !slices.Equal(got, []string{after}) {
		t.Errorf("the new webhook got %v, want only %s", got, after)
	}
}

// deleteAs deletes a session the way the API does, under the caller's hold. It
// does not use t, so a hook or a goroutine of a test can call it.
func (tb *testBroker) deleteAs(caller Caller, session string) error {
	release, err := tb.svc.hold(caller)
	if err != nil {
		return err
	}
	defer release()
	_, err = tb.svc.SessionDelete(caller, wire.SessionRequest{Session: session})
	return err
}

// TestWebhook_SetForANewSessionOutlivesTheDelete: a session ensure and a
// webhook set for a new session of the same name, between the store delete of
// the old session and the hub update, keep their sink. The hub removes only
// the generation the store deleted, so the new webhook is not left active
// with nothing delivering to it.
func TestWebhook_SetForANewSessionOutlivesTheDelete(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	tests := []struct {
		name   string
		remove func(t *testing.T, tb *testBroker, alice Caller)
	}{
		{"delete", func(t *testing.T, tb *testBroker, alice Caller) {
			if err := tb.deleteAs(alice, key.Name); err != nil {
				t.Fatalf("SessionDelete: %v", err)
			}
		}},
		{"expiry", func(t *testing.T, tb *testBroker, _ Caller) {
			tb.clock.Advance(2 * time.Hour)
			tb.sweep(t)
			tb.ensureSession(t, "bob", "desk")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tb *testBroker
			var alice Caller
			var fresh *receiver
			var armed atomic.Bool
			var once sync.Once
			hooks := streamHooks{
				sessionDeleted: func(k store.SessionKey) {
					if k != key || !armed.Load() {
						return
					}
					once.Do(func() {
						if _, err := tb.svc.SessionEnsure(alice, wire.SessionEnsureRequest{Session: key.Name}); err != nil {
							t.Errorf("SessionEnsure: %v", err)
							return
						}
						req := wire.WebhookSetRequest{Session: key.Name, URL: fresh.hookURL(), Secret: webhookSecret}
						if _, err := tb.svc.WebhookSet(alice, req); err != nil {
							t.Errorf("WebhookSet: %v", err)
						}
					})
				},
			}
			tb = hookBroker(t, withStreamHooks(hooks), withConfig(func(c *Config) { c.SessionTTL = time.Hour }))
			alice = Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
			old := newReceiver(t)
			fresh = newReceiver(t)
			tb.mustSetHook(t, key.Login, key.Name, old.hookURL())

			armed.Store(true)
			tc.remove(t, tb, alice)
			if !tb.hookRow(t, key.Login, key.Name).Disabled.IsZero() {
				t.Fatal("the new webhook is disabled")
			}
			if got := tb.svc.hub.sink(key); got != wire.SinkWebhook {
				t.Fatalf("sink of the new session = %q, want %q: the delete removed the new webhook's sink", got, wire.SinkWebhook)
			}
			tb.runBackground(t)
			id := tb.mailTo(t, "for the new session")
			if got := hookIDs(t, fresh.waitRequests(t, 1)); !slices.Equal(got, []string{id}) {
				t.Errorf("the new webhook got %v, want %s", got, id)
			}
			if got := old.requests(); len(got) != 0 {
				t.Errorf("the deleted webhook got %d requests", len(got))
			}
		})
	}
}

// TestWebhook_DeleteWaitsForASetInFlight: a set that stored its row before a
// session delete and has not told the hub yet finishes before the delete
// tells the hub, so the sink of the generation the delete removed goes with
// its row instead of staying behind with no row and no session.
func TestWebhook_DeleteWaitsForASetInFlight(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	var tb *testBroker
	var alice Caller
	var armed atomic.Bool
	var once sync.Once
	waits := make(chan struct{}, 1)
	deleted := make(chan error, 1)
	hooks := streamHooks{
		webhookWaits: func(store.SessionKey) {
			select {
			case waits <- struct{}{}:
			default:
			}
		},
		webhookStored: func(k store.SessionKey) {
			if k != key || !armed.Load() {
				return
			}
			once.Do(func() {
				go func() { deleted <- tb.deleteAs(alice, key.Name) }()
				// The set goes on once the delete waits for the change lock,
				// or once it went through without waiting.
				select {
				case <-waits:
				case err := <-deleted:
					deleted <- err
				case <-time.After(streamTimeout):
					t.Error("the delete neither waited nor returned")
				}
			})
		},
	}
	tb = hookBroker(t, withStreamHooks(hooks))
	alice = Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
	rcv := newReceiver(t)

	armed.Store(true)
	tb.mustSetHook(t, key.Login, key.Name, rcv.hookURL())
	select {
	case err := <-deleted:
		if err != nil {
			t.Fatalf("SessionDelete: %v", err)
		}
	case <-time.After(streamTimeout):
		t.Fatal("the delete did not return")
	}
	if _, err := tb.store.GetWebhook(key); !errors.Is(err, store.ErrUnknownWebhook) {
		t.Fatalf("GetWebhook after the delete = %v, want ErrUnknownWebhook", err)
	}
	if got := tb.svc.hub.sink(key); got != "" {
		t.Fatalf("sink after the delete = %q, want none: the sink of the deleted webhook stayed", got)
	}
}

// TestDeliverer_RecreatedSessionGetsNoStalePage: a set for a new session of
// the same name, between the store delete of the old session and the hub
// update, reuses the sink of the old webhook while its worker holds a page
// read for the deleted session. The worker drops that page: the new webhook
// gets only what the new session receives, never the inbox the delete
// removed.
func TestDeliverer_RecreatedSessionGetsNoStalePage(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	var tb *testBroker
	var alice Caller
	var fresh *receiver
	var armed atomic.Bool
	var once sync.Once
	hooks := streamHooks{
		sessionDeleted: func(k store.SessionKey) {
			if k != key || !armed.Load() {
				return
			}
			once.Do(func() {
				if _, err := tb.svc.SessionEnsure(alice, wire.SessionEnsureRequest{Session: key.Name}); err != nil {
					t.Errorf("SessionEnsure: %v", err)
					return
				}
				req := wire.WebhookSetRequest{Session: key.Name, URL: fresh.hookURL(), Secret: webhookSecret}
				if _, err := tb.svc.WebhookSet(alice, req); err != nil {
					t.Errorf("WebhookSet: %v", err)
				}
			})
		},
	}
	tb = hookBroker(t, withStreamHooks(hooks))
	alice = Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
	old := newReceiver(t)
	fresh = newReceiver(t)
	entered, _ := old.blockRequests(t)
	tb.mailTo(t, "one, for the deleted session")
	tb.mailTo(t, "two, for the deleted session")
	tb.mustSetHook(t, key.Login, key.Name, old.hookURL())
	tb.runBackground(t)
	// The worker holds the page of both records and posts the first.
	waitEntered(t, entered)

	armed.Store(true)
	if err := tb.deleteAs(alice, key.Name); err != nil {
		t.Fatalf("SessionDelete: %v", err)
	}
	if got := tb.svc.hub.sink(key); got != wire.SinkWebhook {
		t.Fatalf("sink of the new session = %q, want %q", got, wire.SinkWebhook)
	}
	id := tb.mailTo(t, "three, for the new session")
	if got := fresh.waitRequests(t, 1)[0].decode(t).Message.ID; got != id {
		t.Fatalf("the new webhook got %s first, want %s: the worker posted a record of the deleted session", got, id)
	}
	waitUntil(t, "the new session drained", func() bool { return len(tb.unread(t, key.Login, key.Name)) == 0 })
	if got := hookIDs(t, fresh.requests()); !slices.Equal(got, []string{id}) {
		t.Errorf("the new webhook got %v, want only %s", got, id)
	}
}

// rawDB opens the database of a test broker a second time, for a test that
// makes the store fail in a way no API reaches.
func rawDB(t *testing.T, tb *testBroker) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+tb.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestDeliverer_DisableThatIsNotStoredIsTriedAgain: a disable whose store write
// fails keeps the sink and its worker, which backs off and comes to the
// disable again, so the webhook is never left active with nothing delivering
// to it. Once the store takes the write, the webhook is disabled once.
func TestDeliverer_DisableThatIsNotStoredIsTriedAgain(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	tests := []struct {
		name   string
		reason string
		// start sets the webhook so that the worker comes to a disable, and
		// returns the id of the record waiting.
		start func(t *testing.T, tb *testBroker, rcv *receiver) string
	}{
		{"a 410", "status 410", func(t *testing.T, tb *testBroker, rcv *receiver) string {
			rcv.setStatus(http.StatusGone)
			id := tb.mailTo(t, "to a gone endpoint")
			tb.mustSetHook(t, key.Login, key.Name, rcv.hookURL())
			return id
		}},
		{"a token that no longer works", reasonTokenGone, func(t *testing.T, tb *testBroker, rcv *receiver) string {
			token, _, err := tb.svc.IssueToken(key.Login, labelLogin)
			if err != nil {
				t.Fatalf("IssueToken: %v", err)
			}
			decodeReply[wire.WebhookReply](t, tb.setHook(t, token, key.Name, func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() }))
			if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
				t.Fatalf("RevokeToken: %v", err)
			}
			return tb.mailTo(t, "for a revoked owner")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := hookBroker(t)
			rcv := newReceiver(t)
			db := rawDB(t, tb)
			if _, err := db.Exec(`CREATE TRIGGER refuse_disable BEFORE UPDATE OF disabled ON webhooks
				WHEN NEW.disabled != 0 BEGIN SELECT RAISE(ABORT, 'disk is full'); END`); err != nil {
				t.Fatalf("create the trigger: %v", err)
			}
			tb.runBackground(t)
			id := tt.start(t, tb, rcv)

			waitUntil(t, "three failed disables", func() bool { return strings.Count(tb.log.String(), "webhook not disabled") >= 3 })
			if got := tb.svc.hub.sink(key); got != wire.SinkWebhook {
				t.Fatalf("sink after a disable that was not stored = %q, want the webhook still", got)
			}
			if row := tb.hookRow(t, key.Login, key.Name); !row.Disabled.IsZero() {
				t.Fatalf("the row is disabled although the store refused: %+v", row)
			}
			if got := eventsOf(tb.auditEvents(t), auditWebhookDisable); len(got) != 0 {
				t.Errorf("webhook_disable events before the disable was stored = %v", got)
			}

			if _, err := db.Exec(`DROP TRIGGER refuse_disable`); err != nil {
				t.Fatalf("drop the trigger: %v", err)
			}
			waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, key.Login, key.Name).Disabled.IsZero() })
			waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })
			if got := tb.hookRow(t, key.Login, key.Name).DisabledReason; got != tt.reason {
				t.Errorf("disabled reason = %q, want %q", got, tt.reason)
			}
			if got := eventsOf(tb.auditEvents(t), auditWebhookDisable); len(got) != 1 {
				t.Errorf("webhook_disable events = %v, want one", got)
			}
			if got := tb.unread(t, key.Login, key.Name); !slices.Equal(got, []string{id}) {
				t.Errorf("unread = %v, want the record to stay for a pull", got)
			}
		})
	}
}

func TestDeliverer_InvalidRecordIsAckedAndNotPosted(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	bad := tb.appendMessages(t, topicLog(topicName), "bob/desk", 2)
	tb.runBackground(t)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	good := tb.sendText(t, "bob", "desk", topicName, "fine").ID

	if got := hookIDs(t, rcv.waitRequests(t, 1)); !slices.Equal(got, []string{good}) {
		t.Fatalf("delivered %v, want only %s", got, good)
	}
	waitUntil(t, "everything acked", func() bool { return len(tb.unread(t, "alice", "laptop")) == 0 })
	if n := len(rcv.requests()); n != 1 {
		t.Errorf("the receiver got %d requests, want 1", n)
	}
	for _, id := range bad {
		if !strings.Contains(tb.log.String(), id) {
			t.Errorf("the log does not mention the dropped record %s", id)
		}
	}
	if viaHook := strings.Count(strings.Join(eventsOf(tb.auditEvents(t), auditDeliver), "\n"), `"via":"webhook"`); viaHook != 1 {
		t.Errorf("%d webhook deliveries in the audit log, want 1", viaHook)
	}
}

// TestDeliverer_OwnerGone: every way the token that set a webhook can stop
// working disables it with the same reason, and nothing more is posted.
func TestDeliverer_OwnerGone(t *testing.T) {
	var denied bool
	var deniedMu sync.Mutex
	deny := stubProvider{name: identity.ProviderStatic, allowed: func(id identity.Identity) error {
		deniedMu.Lock()
		defer deniedMu.Unlock()
		if denied && id.Login == "alice" {
			return identity.ErrNotAllowed
		}
		return nil
	}}
	tests := []struct {
		name  string
		opts  []brokerOption
		after func(t *testing.T, tb *testBroker, token string)
	}{
		{"the token is revoked", nil, func(t *testing.T, tb *testBroker, token string) {
			if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
				t.Fatalf("RevokeToken: %v", err)
			}
		}},
		{"logout", nil, func(t *testing.T, tb *testBroker, token string) {
			if r := tb.post(t, wire.PathLogout, token, wire.Empty{}); r.status != http.StatusOK {
				t.Fatalf("logout = %d: %s", r.status, r.body)
			}
		}},
		{"the membership is revoked", nil, func(t *testing.T, tb *testBroker, _ string) {
			if _, err := tb.store.RevokeTokensOf(tb.identityOf(t, "alice"), store.RevokedLeftOrg, ""); err != nil {
				t.Fatalf("RevokeTokensOf: %v", err)
			}
		}},
		{
			"the token expires",
			[]brokerOption{withConfig(func(c *Config) { c.TokenTTL = time.Hour })},
			func(_ *testing.T, tb *testBroker, _ string) { tb.clock.Advance(time.Hour + time.Second) },
		},
		{"the login is denied", []brokerOption{withProvider(deny)}, func(*testing.T, *testBroker, string) {
			deniedMu.Lock()
			defer deniedMu.Unlock()
			denied = true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deniedMu.Lock()
			denied = false
			deniedMu.Unlock()
			rcv := newReceiver(t)
			tb := hookBroker(t, tt.opts...)
			tb.runBackground(t)
			token, _, err := tb.svc.IssueToken("alice", labelLogin)
			if err != nil {
				t.Fatalf("IssueToken: %v", err)
			}
			r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() })
			decodeReply[wire.WebhookReply](t, r)

			tt.after(t, tb, token)
			waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
			// The sink goes last, after the disable is audited.
			key := store.SessionKey{Login: "alice", Name: "laptop"}
			waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })
			if got := tb.hookRow(t, "alice", "laptop").DisabledReason; got != "token no longer works" {
				t.Errorf("disabled reason = %q", got)
			}
			// The worker has returned, so nothing can post the message.
			waitWorkersGone(t, tb)
			tb.mailTo(t, "after the owner is gone")
			if n := len(rcv.requests()); n != 0 {
				t.Errorf("the receiver got %d requests after the owner's token stopped", n)
			}
			want := `{"event":"webhook_disable","session":"alice/laptop","reason":"token no longer works"}`
			if got := eventsOf(tb.auditEvents(t), auditWebhookDisable); !slices.Equal(got, []string{want}) {
				t.Errorf("webhook_disable events = %v", got)
			}
		})
	}
}

func TestDeliverer_StaticLoginRemoved(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	tb.mailTo(t, "for a login that is gone")

	fast := withFastBackoff()
	again := newTestBroker(t, rebuiltFrom(tb), withStatic("bob"), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), fast)
	again.runBackground(t)
	waitUntil(t, "the webhook to be disabled", func() bool { return !again.hookRow(t, "alice", "laptop").Disabled.IsZero() })
	if got := again.hookRow(t, "alice", "laptop").DisabledReason; got != "token no longer works" {
		t.Errorf("disabled reason = %q", got)
	}
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("the receiver got %d requests", n)
	}
}

func TestDeliverer_WebhookOnlySessionOutlivesTheSessionTTL(t *testing.T) {
	tb := hookBroker(t, withConfig(func(c *Config) { c.SessionTTL = time.Hour }))
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "idle")
	tb.runBackground(t)
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())

	// The worker touches the session on its keep-alive, with the clock the
	// store reads, so each step of the clock stays inside the lifetime.
	for range 3 {
		tb.clock.Advance(40 * time.Minute)
		now := tb.clock.Now()
		waitUntil(t, "the worker to touch its session", func() bool { return !tb.lastSeen(t, "alice", "laptop").Before(now) })
		tb.sweep(t)
	}
	got := tb.sessionNames(t)
	if !slices.Contains(got, "alice/laptop") {
		t.Errorf("sessions = %v: the webhook's session expired", got)
	}
	if slices.Contains(got, "alice/idle") {
		t.Errorf("sessions = %v: a session with no sink should have expired", got)
	}
}

func TestDeliverer_HandOverBetweenReadAndPost(t *testing.T) {
	reached := make(chan struct{}, 1)
	proceed := make(chan struct{})
	var once sync.Once
	hooks := streamHooks{posting: func(store.SessionKey) {
		reached <- struct{}{}
		once.Do(func() { <-proceed })
	}}
	fast := withFastBackoff()
	tb := newTestBroker(t, withGitHub(allowAlice), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), fast, withStreamHooks(hooks))
	rcv := newReceiver(t)
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	for _, session := range []string{"laptop", "desk"} {
		decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token, wire.SessionEnsureRequest{Session: session}))
	}
	stop := tb.runBackground(t)
	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() })
	decodeReply[wire.WebhookReply](t, r)
	decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, token, wire.SendRequest{Session: "desk", Message: &wire.SendMessage{
		Kind: wire.KindDirect, To: "alice/laptop", Body: textBody("for the former holder"),
	}}))
	select {
	case <-reached:
	case <-time.After(streamTimeout):
		t.Fatal("the worker never got to the POST")
	}

	newToken := tb.handOverAlice(t)
	close(proceed)
	stop()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("the receiver got %d requests after the hand-over, want none", n)
	}
	if _, err := tb.store.GetWebhook(store.SessionKey{Login: "alice", Name: "laptop"}); err == nil {
		t.Error("the former holder's webhook survived the hand-over")
	}
	events := tb.auditEvents(t)
	for _, kind := range []string{auditWebhookDisable, auditAck} {
		if got := eventsOf(events, kind); len(got) != 0 {
			t.Errorf("%s events after the hand-over: %v", kind, got)
		}
	}
	for _, ev := range eventsOf(events, auditDeliver) {
		if strings.Contains(ev, `"via":"webhook"`) {
			t.Errorf("a webhook delivery was recorded: %s", ev)
		}
	}
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, newToken, wire.SessionEnsureRequest{Session: "laptop"}))
	if got := decodeReply[wire.PullReply](t, tb.post(t, wire.PathPull, newToken, wire.PullRequest{Session: "laptop"})); len(got.Messages) != 0 {
		t.Errorf("the new holder's inbox = %+v", got)
	}
}

func TestDeliverer_SlowReceiverDoesNotDelayAHandOver(t *testing.T) {
	fast := withFastBackoff()
	tb := newTestBroker(t, withGitHub(allowAlice), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), fast)
	rcv := newReceiver(t)
	entered, _ := rcv.blockRequests(t)
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	for _, session := range []string{"laptop", "desk"} {
		decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token, wire.SessionEnsureRequest{Session: session}))
	}
	tb.runBackground(t)
	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() })
	decodeReply[wire.WebhookReply](t, r)
	decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, token, wire.SendRequest{Session: "desk", Message: &wire.SendMessage{
		Kind: wire.KindDirect, To: "alice/laptop", Body: textBody("slow"),
	}}))
	waitEntered(t, entered)

	start := time.Now()
	tb.handOverAlice(t)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("the hand-over waited %v for a slow receiver", elapsed)
	}
}

func TestDeliverer_RunBackgroundReturnsWithAPostInFlight(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	entered, _ := rcv.blockRequests(t)
	stop := tb.runBackground(t)
	tb.mailTo(t, "stuck")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	waitEntered(t, entered)
	start := time.Now()
	stop()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("RunBackground took %v to return with a POST in flight", elapsed)
	}
	if row := tb.hookRow(t, "alice", "laptop"); row.Failures != 0 || row.LastError != "" {
		t.Errorf("a worker wrote after its context ended: %+v", row)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 1 {
		t.Errorf("unread = %v, want the record to stay", got)
	}
}

func TestHub_StopBound(t *testing.T) {
	h := newHub(nil, nil)
	release := make(chan struct{})
	h.workers.Add(1)
	go func() {
		defer h.workers.Done()
		<-release
	}()
	if h.stop(20 * time.Millisecond) {
		t.Error("stop reported success with a worker still running")
	}
	close(release)
	if !h.stop(streamTimeout) {
		t.Error("stop did not see the worker return")
	}
}

// TestDeliverer_RewindDuringAPostDropsTheKeptPage: a rewind that arrives while
// the first record of a page is in flight makes the worker read the log again
// from the placed cursor, so no record of the replay is skipped.
func TestDeliverer_RewindDuringAPostDropsTheKeptPage(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	entered, unblock := rcv.blockRequests(t)
	tb.runBackground(t)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	ids := []string{
		tb.sendText(t, "bob", "desk", topicName, "one").ID,
		tb.sendText(t, "bob", "desk", topicName, "two").ID,
		tb.sendText(t, "bob", "desk", topicName, "three").ID,
	}
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	waitEntered(t, entered)

	tb.mustSubscribe(t, "alice", "laptop", topicName, wire.FromStart)
	unblock()
	waitUntil(t, "the replay acked", func() bool {
		return len(rcv.requests()) >= 4 && len(tb.unread(t, "alice", "laptop")) == 0
	})
	reqs := rcv.requests()
	if len(reqs) != 4 {
		t.Errorf("the receiver got %d deliveries, want 4: the first record, then the replay of all three", len(reqs))
	}
	tail := reqs[len(reqs)-3:]
	if got := hookIDs(t, tail); !slices.Equal(got, ids) {
		t.Fatalf("the last three deliveries are %v, want the whole replay %v", got, ids)
	}
	log, err := tb.store.GetLog(topicLog(topicName))
	if err != nil {
		t.Fatalf("GetLog: %v", err)
	}
	born := tb.sessionBorn(t, "alice", "laptop")
	for i, req := range tail {
		if got, want := req.decode(t).DeliveryID, deliveryID("alice/laptop", born, log.ID, int64(i+1), 1); got != want {
			t.Errorf("delivery id of record %d = %s, want the one for n = 1", i+1, got)
		}
	}
}

// TestDeliverer_SetWhileTheWorkerLeaves: a set replaces the webhook while the
// worker, which found no row for the old generation (the new row is stored,
// the hub not told yet), is on its way out. The worker goes on with the new
// generation instead of leaving a sink that nobody serves.
func TestDeliverer_SetWhileTheWorkerLeaves(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	var tb *testBroker
	var armed, stored, left atomic.Bool
	leaving := make(chan struct{})
	setDone := make(chan struct{})
	hooks := streamHooks{
		webhookStored: func(store.SessionKey) {
			if !armed.Load() || !stored.CompareAndSwap(false, true) {
				return
			}
			// The new row is in the store: wake the worker, and let the set
			// tell the hub once the worker is about to leave.
			tb.svc.hub.wake(key)
			select {
			case <-leaving:
			case <-time.After(streamTimeout):
				t.Error("the worker did not leave the old generation")
			}
		},
		leaving: func(store.SessionKey) {
			if !armed.Load() || !left.CompareAndSwap(false, true) {
				return
			}
			close(leaving)
			select {
			case <-setDone:
			case <-time.After(streamTimeout):
				t.Error("the set did not return")
			}
		},
	}
	tb = hookBroker(t, withStreamHooks(hooks))
	old, fresh := newReceiver(t), newReceiver(t)
	tb.runBackground(t)
	tb.mustSetHook(t, key.Login, key.Name, old.hookURL())

	armed.Store(true)
	caller := Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
	req := wire.WebhookSetRequest{Session: key.Name, URL: fresh.hookURL(), Secret: webhookSecret}
	if _, err := tb.svc.WebhookSet(caller, req); err != nil {
		t.Fatalf("WebhookSet: %v", err)
	}
	close(setDone)
	if !left.Load() {
		t.Fatal("the worker never left the old generation")
	}

	id := tb.mailTo(t, "after the set")
	if got := hookIDs(t, fresh.waitRequests(t, 1)); !slices.Equal(got, []string{id}) {
		t.Errorf("the new webhook got %v, want %s", got, id)
	}
	if n := len(old.requests()); n != 0 {
		t.Errorf("the replaced webhook got %d requests", n)
	}
}

// TestDeliverer_NoWriteAfterTheContextEnded: a worker whose context ended while
// it waited for the owner's hold writes nothing once it gets the hold: no
// touch of the session, no hand-over of a record, no ack, no recorded result.
func TestDeliverer_NoWriteAfterTheContextEnded(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	tb.mustSetHook(t, key.Login, key.Name, rcv.hookURL())
	tb.mailTo(t, "never delivered")
	tb.svc.hub.mu.Lock()
	sink := tb.svc.hub.webhooks[key]
	tb.svc.hub.mu.Unlock()
	id, owner := sink.generation()
	w := &worker{s: tb.svc, sink: sink, key: key}

	// A live context: prepare reads the record, which settle takes back for
	// the cancelled one below.
	p, out := w.prepare(context.Background(), id, owner)
	if p == nil {
		t.Fatalf("prepare with a live context = %v, want a posting", out)
	}
	seen := func() time.Time {
		sess, err := tb.store.GetSession(key)
		if err != nil {
			t.Fatalf("GetSession: %v", err)
		}
		return sess.LastSeen
	}
	before := seen()
	tb.clock.Advance(time.Minute)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p, out := w.prepare(ctx, id, owner); p != nil || out != outStop {
		t.Errorf("prepare after the context ended = %v, %v, want nothing and stop", p, out)
	}
	if out := w.settle(ctx, p, http.StatusOK, nil); out != outStop {
		t.Errorf("settle after the context ended = %v, want stop", out)
	}
	if w.keepAlive(ctx) {
		t.Error("keepAlive after the context ended = go on, want stop")
	}
	if got := seen(); !got.Equal(before) {
		t.Errorf("the session was touched after the context ended: %v, was %v", got, before)
	}
	if row := tb.hookRow(t, key.Login, key.Name); row.Failures != 0 || !row.LastOK.IsZero() {
		t.Errorf("a result was recorded after the context ended: %+v", row)
	}
	if got := eventsOf(tb.auditEvents(t), auditDeliver); len(got) != 0 {
		t.Errorf("deliver events after the context ended = %v", got)
	}
	if got := tb.unread(t, key.Login, key.Name); len(got) != 1 {
		t.Errorf("unread after the context ended = %v, want the record", got)
	}
}

// TestDeliverer_TokenRevokedDuringThePost: the owner's token stops working
// while a POST is in flight. The receiver answers 200, but the hold taken after
// the POST fails: nothing is acked or recorded as delivered, and the webhook is
// disabled with the token reason.
func TestDeliverer_TokenRevokedDuringThePost(t *testing.T) {
	var tb *testBroker
	var token string
	var once sync.Once
	hooks := streamHooks{posting: func(store.SessionKey) {
		once.Do(func() {
			if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
				t.Errorf("RevokeToken: %v", err)
			}
		})
	}}
	tb = hookBroker(t, withStreamHooks(hooks))
	rcv := newReceiver(t)
	var err error
	token, _, err = tb.svc.IssueToken("alice", labelLogin)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	id := tb.mailTo(t, "in flight while the token goes")
	decodeReply[wire.WebhookReply](t, tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() }))
	tb.runBackground(t)

	waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })
	if n := len(rcv.requests()); n != 1 {
		t.Fatalf("the receiver got %d requests, want the one in flight", n)
	}
	row := tb.hookRow(t, "alice", "laptop")
	if row.DisabledReason != reasonTokenGone || !row.LastOK.IsZero() {
		t.Errorf("webhook after the revoke = reason %q, last ok %v", row.DisabledReason, row.LastOK)
	}
	events := tb.auditEvents(t)
	if got := eventsOf(events, auditAck); len(got) != 0 {
		t.Errorf("ack events: %v", got)
	}
	for _, ev := range eventsOf(events, auditDeliver) {
		if strings.Contains(ev, `"via":"webhook"`) {
			t.Errorf("a webhook delivery was recorded: %s", ev)
		}
	}
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{id}) {
		t.Errorf("unread after the revoke = %v, want the record", got)
	}
}

// TestDeliverer_SignsWithTheStoredSettings: a webhook set with its own header,
// prefix and encoding is signed with them on every POST, and the receiver's own
// check (base64 HMAC-SHA256 of the body behind the prefix) passes.
func TestDeliverer_SignsWithTheStoredSettings(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	id := tb.mailTo(t, "signed with the stored settings")
	r := tb.setHook(t, tb.token(t, "alice"), "laptop", func(req *wire.WebhookSetRequest) {
		req.URL, req.Header, req.Prefix, req.Encoding = rcv.hookURL(), "X-Hub-Signature-256", "v1=", "base64"
	})
	decodeReply[wire.WebhookReply](t, r)

	got := rcv.waitRequests(t, 1)[0]
	assertStoredSignature(t, got)
	var body deliveredBody
	if err := json.Unmarshal(got.body, &body); err != nil || body.Message.ID != id {
		t.Fatalf("delivery %s: %v, want message %s", got.body, err, id)
	}

	// The test delivery uses them too.
	before := len(rcv.requests())
	decodeReply[wire.WebhookTestReply](t, tb.hookOp(t, wire.PathWebhookTest, tb.token(t, "alice"), "laptop"))
	assertStoredSignature(t, rcv.requests()[before])
}

// assertStoredSignature checks a delivery signed with header
// X-Hub-Signature-256, prefix "v1=" and base64, as the receiver checks it, and
// that the default header is not sent.
func assertStoredSignature(t *testing.T, got hookRequest) {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write(got.body)
	want := "v1=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if sig := got.header.Get("X-Hub-Signature-256"); sig != want {
		t.Errorf("X-Hub-Signature-256 = %q, want %q", sig, want)
	}
	if sig := got.header.Get("X-Peerbus-Signature"); sig != "" {
		t.Errorf("the default header was sent too: %q", sig)
	}
}

// TestWorker_Branches drives the steps of a worker without its loop, for the
// branches a running delivery seldom reaches.
func TestWorker_Branches(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	setup := func(t *testing.T) (*testBroker, *worker, string, Caller) {
		t.Helper()
		tb := hookBroker(t)
		tb.mustSetHook(t, key.Login, key.Name, newReceiver(t).hookURL())
		tb.mailTo(t, "waiting")
		tb.svc.hub.mu.Lock()
		sink := tb.svc.hub.webhooks[key]
		tb.svc.hub.mu.Unlock()
		id, owner := sink.generation()
		return tb, &worker{s: tb.svc, sink: sink, key: key}, id, owner
	}
	disables := func(tb *testBroker) []string { return eventsOf(tb.auditEvents(t), auditWebhookDisable) }

	t.Run("a hold failure that decides nothing backs off", func(t *testing.T) {
		tb, w, id, _ := setup(t)
		if out := w.lost(id, errors.New("the store is busy")); out != outBackoff {
			t.Errorf("lost = %v, want a backoff", out)
		}
		if row := tb.hookRow(t, key.Login, key.Name); !row.Disabled.IsZero() || len(disables(tb)) != 0 {
			t.Errorf("an undecided hold failure disabled the webhook: %+v", row)
		}
		if got := tb.svc.hub.sink(key); got != wire.SinkWebhook {
			t.Errorf("sink = %q, want the webhook still", got)
		}
	})
	t.Run("a row found disabled stops the worker", func(t *testing.T) {
		tb, w, id, owner := setup(t)
		if _, err := tb.store.DisableWebhook(id, "status 500"); err != nil {
			t.Fatalf("DisableWebhook: %v", err)
		}
		if p, out := w.prepare(context.Background(), id, owner); p != nil || out != outStop {
			t.Errorf("prepare = %v, %v, want nothing and stop", p, out)
		}
		if got := tb.svc.hub.sink(key); got != "" {
			t.Errorf("sink = %q, want none", got)
		}
	})
	t.Run("a key that no longer opens the row stops the worker and writes nothing", func(t *testing.T) {
		tb, w, id, owner := setup(t)
		other, err := seal.ParseKey(webhookKeyText(9))
		if err != nil {
			t.Fatal(err)
		}
		tb.svc.webhooks.key = other
		if p, out := w.prepare(context.Background(), id, owner); p != nil || out != outStop {
			t.Errorf("prepare = %v, %v, want nothing and stop", p, out)
		}
		if row := tb.hookRow(t, key.Login, key.Name); !row.Disabled.IsZero() || row.Failures != 0 {
			t.Errorf("the row was written: %+v", row)
		}
		if got := tb.svc.hub.sink(key); got != "" {
			t.Errorf("sink = %q, want none", got)
		}
	})
	t.Run("a late disable of a replaced generation changes nothing", func(t *testing.T) {
		tb, _, id, _ := setup(t)
		tb.mustSetHook(t, key.Login, key.Name, newReceiver(t).hookURL())
		if err := tb.svc.disableWebhook(key, id, "status 410", ""); err != nil {
			t.Fatalf("disableWebhook: %v", err)
		}
		if row := tb.hookRow(t, key.Login, key.Name); !row.Disabled.IsZero() || row.ID == id {
			t.Errorf("the new generation was touched: %+v", row)
		}
		if got := disables(tb); len(got) != 0 {
			t.Errorf("webhook_disable events = %v", got)
		}
		if got := tb.svc.hub.sink(key); got != wire.SinkWebhook {
			t.Errorf("sink = %q, want the new webhook", got)
		}
	})
}
