package broker

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// webhookSecret is the signing secret of the tests, built so that the secret
// scanner finds no 32-character literal.
var webhookSecret = strings.Repeat("s", 20) + "-hook-secret"

// webhookSecretStandard is a secret of the standard format: whsec_ and the
// base64 of a 24-byte key.
var webhookSecretStandard = "whsec_" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 24))

// webhookKeyText returns a valid PEERBUS_WEBHOOK_KEY made of one repeated
// byte.
func webhookKeyText(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

// loopbackAllow is the allowlist of the tests: the loopback network, where
// the httptest receivers listen.
const loopbackAllow = "127.0.0.0/8"

// withWebhooks switches webhooks on with the given allowlist and key.
func withWebhooks(allow, key string) brokerOption {
	return withConfig(func(c *Config) { c.WebhookAllow, c.WebhookKey = allow, key })
}

// withLoopbackWebhooks switches webhooks on for the loopback network.
func withLoopbackWebhooks() brokerOption {
	return withWebhooks(loopbackAllow, webhookKeyText(7))
}

// hookRequest is what a receiver got.
type hookRequest struct {
	path   string
	header http.Header
	body   []byte
}

// receiver is a webhook destination under test.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	got    []hookRequest
	status int
	// queue holds statuses to answer first, one per request, before status.
	queue []int
	// entered is sent to when a request arrives, release is waited on when
	// it is not nil.
	entered chan struct{}
	release chan struct{}
}

// newReceiver starts a receiver that answers 200.
func newReceiver(t *testing.T) *receiver {
	t.Helper()
	r := &receiver{status: http.StatusOK}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.got = append(r.got, hookRequest{path: req.URL.Path, header: req.Header.Clone(), body: body})
		status, entered, release := r.status, r.entered, r.release
		if len(r.queue) > 0 {
			status, r.queue = r.queue[0], r.queue[1:]
		}
		r.mu.Unlock()
		if entered != nil {
			entered <- struct{}{}
		}
		if release != nil {
			// A test that fails before it releases the request must not
			// leave the handler blocked: the server's cleanup waits for it.
			select {
			case <-release:
			case <-time.After(streamTimeout):
				http.Error(w, "receiver: never released", http.StatusInternalServerError)
				return
			}
		}
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("response body that must stay out of every reply"))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) setStatus(status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = status
}

func (r *receiver) requests() []hookRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]hookRequest(nil), r.got...)
}

// hookURL is a URL of the receiver with a token in its path and query.
func (r *receiver) hookURL() string { return r.URL + "/api/hooks/TOKENINPATH/deliver?key=TOKENINQUERY" }

// setHook sets a webhook through the API.
func (tb *testBroker) setHook(t *testing.T, token, session string, edit func(*wire.WebhookSetRequest)) reply {
	t.Helper()
	req := wire.WebhookSetRequest{Session: session, Secret: webhookSecret}
	edit(&req)
	return tb.post(t, wire.PathWebhookSet, token, req)
}

// mustSetHook sets the webhook of a static login's session to url.
func (tb *testBroker) mustSetHook(t *testing.T, login, session, url string) wire.WebhookInfo {
	t.Helper()
	r := tb.setHook(t, tb.token(t, login), session, func(req *wire.WebhookSetRequest) { req.URL = url })
	return decodeReply[wire.WebhookReply](t, r).Webhook
}

// hookOp calls show, clear or test for a session.
func (tb *testBroker) hookOp(t *testing.T, path, token, session string) reply {
	t.Helper()
	return tb.post(t, path, token, wire.SessionRequest{Session: session})
}

func TestWebhook_SetShowClear(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	token := tb.token(t, "alice")

	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.hookURL() })
	assertNoSecret(t, "set reply", string(r.body), webhookSecret, "TOKENINPATH", "TOKENINQUERY")
	info := decodeReply[wire.WebhookReply](t, r).Webhook
	want := wire.WebhookInfo{
		URL:    rcv.URL + "/api/hooks/…?…",
		Format: "github", Header: "X-Peerbus-Signature", Prefix: "sha256=", Encoding: "hex",
		State: wire.WebhookStateActive,
	}
	if info != want {
		t.Fatalf("set reply = %+v, want %+v", info, want)
	}

	shown := tb.hookOp(t, wire.PathWebhookShow, token, "laptop")
	assertNoSecret(t, "show reply", string(shown.body), webhookSecret, "TOKENINPATH", "TOKENINQUERY")
	if got := decodeReply[wire.WebhookReply](t, shown).Webhook; got != want {
		t.Fatalf("show = %+v, want %+v", got, want)
	}

	// The store holds neither value in the clear.
	row, err := tb.store.GetWebhook(store.SessionKey{Login: "alice", Name: "laptop"})
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if bytes.Contains(row.URLEnc, []byte("TOKENINPATH")) || bytes.Contains(row.SecretEnc, []byte(webhookSecret)) {
		t.Fatal("the stored webhook is not sealed")
	}
	if row.TokenHash != identity.HashToken(token) {
		t.Errorf("token hash = %q, want the hash of the caller's token", row.TokenHash)
	}

	// Setting again replaces the row under a new generation.
	tb.mustSetHook(t, "alice", "laptop", rcv.URL+"/other")
	again, err := tb.store.GetWebhook(store.SessionKey{Login: "alice", Name: "laptop"})
	if err != nil || again.ID == row.ID {
		t.Fatalf("set again: id %q (was %q), err %v", again.ID, row.ID, err)
	}
	if _, err := tb.store.GetWebhookByID(row.ID); err == nil {
		t.Error("the replaced generation is still in the store")
	}

	wantStatus := func(r reply, code string) {
		t.Helper()
		wantError(t, r, code)
	}
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathWebhookClear, token, "laptop"))
	wantStatus(tb.hookOp(t, wire.PathWebhookShow, token, "laptop"), wire.CodeUnknownWebhook)
	// Clearing again is not an error.
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathWebhookClear, token, "laptop"))

	events := tb.auditEvents(t)
	var setEvents, clearEvents int
	for _, ev := range events {
		switch {
		case strings.Contains(ev, `"event":"webhook_set"`):
			setEvents++
			if !strings.Contains(ev, `"host":"127.0.0.1"`) || strings.Contains(ev, "TOKENINPATH") || strings.Contains(ev, "/api") {
				t.Errorf("webhook_set event = %s, want the host only", ev)
			}
		case strings.Contains(ev, `"event":"webhook_clear"`):
			clearEvents++
		}
	}
	if setEvents != 2 || clearEvents != 1 {
		t.Errorf("audit: %d webhook_set and %d webhook_clear, want 2 and 1 (%v)", setEvents, clearEvents, events)
	}
}

func TestWebhook_StandardFormat(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	r := tb.setHook(t, tb.token(t, "alice"), "laptop", func(req *wire.WebhookSetRequest) {
		req.URL, req.Format, req.Secret = rcv.URL+"/h", "standard", webhookSecretStandard
	})
	got := decodeReply[wire.WebhookReply](t, r).Webhook
	if got.Format != "standard" || got.Header != "" || got.Prefix != "" || got.Encoding != "" {
		t.Fatalf("standard webhook = %+v, want no github signature settings", got)
	}
}

func TestWebhook_Validation(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	tb.ensureSession(t, "alice", "laptop")
	token := tb.token(t, "alice")
	good := "http://127.0.0.1:9/p/SECRETPATH"
	cases := []struct {
		name string
		edit func(*wire.WebhookSetRequest)
		code string
	}{
		{"not a url", func(r *wire.WebhookSetRequest) { r.URL = "http://[::1" }, wire.CodeBadRequest},
		{"no url", func(r *wire.WebhookSetRequest) { r.URL = "" }, wire.CodeBadRequest},
		{"url too long", func(r *wire.WebhookSetRequest) { r.URL = good + strings.Repeat("a", 2100) }, wire.CodeBadRequest},
		{"scheme", func(r *wire.WebhookSetRequest) { r.URL = "ftp://127.0.0.1/SECRETPATH" }, wire.CodeBadRequest},
		{"userinfo", func(r *wire.WebhookSetRequest) { r.URL = "http://user:SECRETPATH@127.0.0.1/" }, wire.CodeBadRequest},
		{"fragment", func(r *wire.WebhookSetRequest) { r.URL = good + "#SECRETPATH" }, wire.CodeBadRequest},
		{"no host", func(r *wire.WebhookSetRequest) { r.URL = "http:///SECRETPATH" }, wire.CodeBadRequest},
		{"short secret", func(r *wire.WebhookSetRequest) { r.URL, r.Secret = good, "short-secret" }, wire.CodeBadRequest},
		{"long secret", func(r *wire.WebhookSetRequest) { r.URL, r.Secret = good, strings.Repeat("x", 513) }, wire.CodeBadRequest},
		{"standard raw secret", func(r *wire.WebhookSetRequest) {
			// a secret of the github format, which the standard one refuses
			r.URL, r.Format = good, "standard"
		}, wire.CodeBadRequest},
		{"standard hex secret without whsec_", func(r *wire.WebhookSetRequest) {
			// valid base64, so a Standard Webhooks receiver would decode it to another key
			r.URL, r.Format, r.Secret = good, "standard", strings.Repeat("ab", 32)
		}, wire.CodeBadRequest},
		{"standard whsec bad base64", func(r *wire.WebhookSetRequest) {
			r.URL, r.Format, r.Secret = good, "standard", "whsec_%%%%not-base64%%%%%%"
		}, wire.CodeBadRequest},
		{"standard whsec short key", func(r *wire.WebhookSetRequest) {
			// 18 bytes of text, a 9-byte key once decoded
			r.URL, r.Format, r.Secret = good, "standard", "whsec_"+base64.StdEncoding.EncodeToString([]byte("123456789"))
		}, wire.CodeBadRequest},
		{"format", func(r *wire.WebhookSetRequest) { r.URL, r.Format = good, "svix" }, wire.CodeBadRequest},
		{"header trailer", func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "Trailer" }, wire.CodeBadRequest},
		{"standard with header", func(r *wire.WebhookSetRequest) { r.URL, r.Format, r.Header = good, "standard", "X-Sig" }, wire.CodeBadRequest},
		{"standard with prefix", func(r *wire.WebhookSetRequest) { r.URL, r.Format, r.Prefix = good, "standard", "p=" }, wire.CodeBadRequest},
		{"standard with encoding", func(r *wire.WebhookSetRequest) { r.URL, r.Format, r.Encoding = good, "standard", "hex" }, wire.CodeBadRequest},
		{"header chars", func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "X Sig" }, wire.CodeBadRequest},
		{"header reserved", func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "content-TYPE" }, wire.CodeBadRequest},
		{"header webhook-id", func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "Webhook-ID" }, wire.CodeBadRequest},
		{"header x-peerbus", func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "x-peerbus-delivery" }, wire.CodeBadRequest},
		{"prefix long", func(r *wire.WebhookSetRequest) { r.URL, r.Prefix = good, strings.Repeat("p", 33) }, wire.CodeBadRequest},
		{"prefix control", func(r *wire.WebhookSetRequest) { r.URL, r.Prefix = good, "a\nb" }, wire.CodeBadRequest},
		{"prefix non-ascii", func(r *wire.WebhookSetRequest) { r.URL, r.Prefix = good, "é=" }, wire.CodeBadRequest},
		{"encoding", func(r *wire.WebhookSetRequest) { r.URL, r.Encoding = good, "base32" }, wire.CodeBadRequest},
		{"destination name", func(r *wire.WebhookSetRequest) { r.URL = "https://hooks.example/SECRETPATH" }, wire.CodeDestinationNotAllowed},
		{"destination address", func(r *wire.WebhookSetRequest) { r.URL = "http://10.0.0.1/SECRETPATH" }, wire.CodeDestinationNotAllowed},
		{"session name", func(r *wire.WebhookSetRequest) { r.URL, r.Session = good, "Bad Name" }, wire.CodeInvalidName},
		{"unknown session", func(r *wire.WebhookSetRequest) { r.URL, r.Session = good, "desk" }, wire.CodeUnknownSession},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tb.setHook(t, token, "laptop", tc.edit)
			wantError(t, r, tc.code)
			assertNoSecret(t, "error reply", string(r.body), "SECRETPATH", webhookSecret)
		})
	}
	// Nothing of that was stored.
	if _, err := tb.store.GetWebhook(store.SessionKey{Login: "alice", Name: "laptop"}); err == nil {
		t.Error("a refused request left a webhook")
	}
	// The broker names the field in front of the rule the webhook package
	// states, so a message reads the same whatever the package's wording.
	for _, tc := range []struct {
		edit func(*wire.WebhookSetRequest)
		want string
	}{
		{func(r *wire.WebhookSetRequest) { r.URL = "ftp://127.0.0.1/SECRETPATH" }, "url: scheme must be http or https"},
		{func(r *wire.WebhookSetRequest) { r.URL = "http:///SECRETPATH" }, "url: has no host"},
		{func(r *wire.WebhookSetRequest) { r.URL, r.Header = good, "content-TYPE" }, "header: is a name the delivery sets itself"},
		{func(r *wire.WebhookSetRequest) { r.URL, r.Format = good, "standard" }, "secret: the standard format takes a whsec_<base64> secret"},
	} {
		if got := errorOf(t, tb.setHook(t, token, "laptop", tc.edit), wire.CodeBadRequest).Message; got != tc.want {
			t.Errorf("message = %q, want %q", got, tc.want)
		}
	}
	// A prefix that is empty on purpose means the default; a good request
	// with every option set works.
	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) {
		req.URL, req.Header, req.Prefix, req.Encoding = good, "X-Hub-Signature-256", "sha256=", "base64"
	})
	info := decodeReply[wire.WebhookReply](t, r).Webhook
	if info.Header != "X-Hub-Signature-256" || info.Encoding != "base64" {
		t.Errorf("webhook = %+v", info)
	}
}

func TestWebhook_Disabled(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	token := tb.token(t, "alice")
	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = "http://127.0.0.1:9/h" })
	e := errorOf(t, r, wire.CodeWebhooksDisabled)
	for _, want := range []string{EnvWebhookAllow, EnvWebhookKey} {
		if !strings.Contains(e.Message, want) {
			t.Errorf("message %q does not name %s", e.Message, want)
		}
	}
	wantError(t, tb.hookOp(t, wire.PathWebhookTest, token, "laptop"), wire.CodeWebhooksDisabled)
	wantError(t, tb.hookOp(t, wire.PathWebhookShow, token, "laptop"), wire.CodeUnknownWebhook)
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathWebhookClear, token, "laptop"))
}

func TestWebhook_AnotherLoginCannotTouchIt(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	bob := tb.token(t, "bob")

	// Bob has no session of that name, so he cannot even tell Alice has one.
	for _, path := range []string{wire.PathWebhookShow, wire.PathWebhookClear, wire.PathWebhookTest} {
		wantError(t, tb.hookOp(t, path, bob, "laptop"), wire.CodeUnknownSession)
	}
	wantError(t, tb.setHook(t, bob, "laptop", func(r *wire.WebhookSetRequest) { r.URL = rcv.URL }), wire.CodeUnknownSession)

	// With a session of his own he sees only his own (no) webhook.
	tb.ensureSession(t, "bob", "laptop")
	wantError(t, tb.hookOp(t, wire.PathWebhookShow, bob, "laptop"), wire.CodeUnknownWebhook)
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathWebhookClear, bob, "laptop"))
	if _, err := tb.store.GetWebhook(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil {
		t.Errorf("alice's webhook is gone: %v", err)
	}
	if len(rcv.requests()) != 0 {
		t.Error("the receiver got a request")
	}
}

func TestWebhook_SinkRule(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	token := tb.token(t, "alice")

	stream := tb.attach(t, token, "laptop")
	stream.backlog(t)
	tb.wantAttached(t, "alice/laptop")
	if got := tb.ensureSession(t, "alice", "laptop").Session.Sink; got != wire.SinkStream {
		t.Errorf("sink = %q, want stream", got)
	}

	// Setting a webhook ends the stream with webhook_active.
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	_ = stream.errorEvent(t, wire.CodeWebhookActive)

	if got := tb.svc.hub.sink(store.SessionKey{Login: "alice", Name: "laptop"}); got != wire.SinkWebhook {
		t.Fatalf("sink = %q, want webhook", got)
	}
	ensured := tb.ensureSession(t, "alice", "laptop").Session
	if !ensured.Attached || ensured.Sink != wire.SinkWebhook {
		t.Errorf("session = %+v, want attached through the webhook", ensured)
	}
	list := decodeReply[wire.SessionListReply](t, tb.post(t, wire.PathSessionList, token, wire.SessionListRequest{}))
	if len(list.Sessions) != 1 || !list.Sessions[0].Attached || list.Sessions[0].Sink != wire.SinkWebhook {
		t.Errorf("session list = %+v, want one session attached through the webhook", list.Sessions)
	}

	// A stream cannot attach while the webhook is there; pull still works.
	wantError(t, tb.streamError(t, token, "laptop"), wire.CodeWebhookActive)
	tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})

	// Clearing the webhook brings the stream back.
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathWebhookClear, token, "laptop"))
	if got := tb.svc.hub.sink(store.SessionKey{Login: "alice", Name: "laptop"}); got != "" {
		t.Fatalf("sink after clear = %q", got)
	}
	tb.attach(t, token, "laptop").backlog(t)
}

// TestWebhook_SetDuringAttach: a webhook set after a stream joined the hub but
// before it wrote its backlog ends that stream, and one set before leaves the
// stream refused. Either way one sink is left.
func TestWebhook_SetDuringAttach(t *testing.T) {
	rcv := newReceiver(t)
	var tb *testBroker
	var once sync.Once
	hooks := streamHooks{backlogRead: func(key store.SessionKey) {
		once.Do(func() {
			tb.mustSetHook(t, key.Login, key.Name, rcv.hookURL())
		})
	}}
	tb = newTestBroker(t, withLoopbackWebhooks(), withStreamHooks(hooks))
	tb.ensureSession(t, "alice", "laptop")
	stream := tb.attach(t, tb.token(t, "alice"), "laptop")
	stream.expect(t, wire.EventHello)
	stream.expect(t, wire.EventCaughtUp)
	_ = stream.errorEvent(t, wire.CodeWebhookActive)
	if tb.svc.hub.size() != 0 {
		t.Errorf("the hub still holds %d streams", tb.svc.hub.size())
	}
	if got := tb.svc.hub.sink(store.SessionKey{Login: "alice", Name: "laptop"}); got != wire.SinkWebhook {
		t.Errorf("sink = %q, want webhook", got)
	}
}

// TestHub_OneSink: attach and setWebhook race for the same session, and the
// hub is left with a stream or a webhook, never both.
func TestHub_OneSink(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	owner := Caller{Login: "alice", TokenHash: "h"}
	for range 200 {
		h := newHub(nil, nil)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _, _ = h.attach(key) }()
		go func() { defer wg.Done(); h.setWebhook(key, "id-1", owner) }()
		go func() { defer wg.Done(); _, _ = h.attach(key) }()
		wg.Wait()
		h.mu.Lock()
		streams, hooks := len(h.streams), len(h.webhooks)
		h.mu.Unlock()
		if streams+hooks != 1 {
			t.Fatalf("hub holds %d streams and %d webhooks, want exactly one sink", streams, hooks)
		}
		if hooks == 1 && streams == 1 {
			t.Fatal("a session has both sinks")
		}
	}
}

func TestHub_WebhookSink(t *testing.T) {
	h := newHub(nil, nil)
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	owner := Caller{Login: "alice", TokenHash: "h1"}
	h.setWebhook(key, "id-1", owner)
	cancelled := 0
	sink := h.webhooks[key]
	sink.cancel = func() { cancelled++ }

	// A second set takes the new generation into the same sink and cancels the
	// delivery in flight.
	other := Caller{Login: "alice", TokenHash: "h2"}
	h.setWebhook(key, "id-2", other)
	if h.webhooks[key] != sink || sink.id != "id-2" || sink.owner != other || cancelled != 1 {
		t.Fatalf("sink = %+v after a second set (cancelled %d)", sink, cancelled)
	}
	// A clear for a replaced generation changes nothing; the current one, and
	// an empty id, remove the sink.
	h.clearWebhook(key, "id-1")
	if !h.attached(key) {
		t.Fatal("a clear of a replaced generation removed the sink")
	}
	h.clearWebhook(key, "id-2")
	if h.attached(key) || cancelled != 2 {
		t.Fatalf("attached %v, cancelled %d after clearing the current generation", h.attached(key), cancelled)
	}
	h.setWebhook(key, "id-3", owner)
	h.clearWebhook(key, "")
	if h.attached(key) {
		t.Fatal("a clear without an id left the sink")
	}

	// The sink is woken and reset like a stream, and goes with its session
	// and with the hub.
	h.setWebhook(key, "id-4", owner)
	sink = h.webhooks[key]
	h.wake(key)
	h.subscriptionChanged(key, 7, 3)
	if got := sink.takeResets(); got[7] != 3 {
		t.Errorf("resets = %v, want log 7 at 3", got)
	}
	select {
	case <-sink.wake:
	default:
		t.Error("the sink was not woken")
	}
	// A session deleted with another generation, or with none, leaves the
	// sink: it belongs to a set made after the delete.
	h.closeSession(key, "id-3", wire.UnknownSession("gone"))
	h.closeSession(key, "", wire.UnknownSession("gone"))
	if !h.attached(key) {
		t.Fatal("closeSession of another generation removed the sink")
	}
	h.closeSession(key, "id-4", wire.UnknownSession("gone"))
	if h.attached(key) || !h.idle() {
		t.Error("closeSession left the webhook sink")
	}
	h.setWebhook(key, "id-5", owner)
	h.shutdown()
	if !h.idle() {
		t.Error("shutdown left the webhook sink")
	}
	h.setWebhook(key, "id-6", owner)
	if !h.idle() {
		t.Error("a hub that was shut down took a webhook")
	}
}

func TestWebhook_StreamsAndInactiveRows(t *testing.T) {
	rcv := newReceiver(t)
	tb := newTestBroker(t, withLoopbackWebhooks())
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	token := tb.token(t, "alice")
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	row, err := tb.store.GetWebhook(key)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}

	// A broker that starts again with the same configuration runs the webhook
	// at once, before any request.
	same := newTestBroker(t, rebuiltFrom(tb), withLoopbackWebhooks())
	if got := same.svc.hub.sink(key); got != wire.SinkWebhook {
		t.Fatalf("sink after a restart = %q, want webhook", got)
	}

	// With webhooks off, a wrong key or an allowlist that refuses the URL the
	// row stays, inactive and unwritten, and does not block a stream.
	cases := []struct {
		name   string
		opt    brokerOption
		reason string
	}{
		{"webhooks off", withWebhooks("", ""), wire.InactiveWebhooksOff},
		{"key without allowlist", withWebhooks("", webhookKeyText(7)), wire.InactiveWebhooksOff},
		{"wrong key", withWebhooks(loopbackAllow, webhookKeyText(8)), wire.InactiveKey},
		{"allowlist changed", withWebhooks("203.0.113.0/24", webhookKeyText(7)), wire.InactiveDestination},
	}
	prev := same
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := newTestBroker(t, rebuiltFrom(prev), tc.opt)
			prev = next
			if got := next.svc.hub.sink(key); got != "" {
				t.Fatalf("sink = %q, want none", got)
			}
			r := next.hookOp(t, wire.PathWebhookShow, token, "laptop")
			assertNoSecret(t, "show reply", string(r.body), "TOKENINPATH", "TOKENINQUERY", webhookSecret)
			info := decodeReply[wire.WebhookReply](t, r).Webhook
			if info.State != wire.WebhookStateInactive || info.InactiveReason != tc.reason {
				t.Fatalf("webhook = %+v, want inactive for %s", info, tc.reason)
			}
			if tc.reason == wire.InactiveKey {
				if info.URL != "" {
					t.Errorf("url = %q, want none when the key cannot open it", info.URL)
				}
				// a test needs the URL and the secret, which the key cannot
				// open: the broker cannot run this webhook
				r := next.hookOp(t, wire.PathWebhookTest, token, "laptop")
				wantError(t, r, wire.CodeWebhooksDisabled)
				if len(rcv.requests()) != 0 {
					t.Error("a test the key could not open was posted")
				}
			}
			now, err := next.store.GetWebhook(key)
			if err != nil || !now.Disabled.IsZero() || now.ID != row.ID || now.Failures != 0 {
				t.Fatalf("stored row = %+v, %v: inactive must write nothing", now, err)
			}
			next.attach(t, token, "laptop").backlog(t)
		})
	}
}

// TestWebhook_DisabledDoesNotBlockStream: a disabled webhook shows as such and
// leaves the session free for an event stream.
func TestWebhook_DisabledDoesNotBlockStream(t *testing.T) {
	rcv := newReceiver(t)
	tb := newTestBroker(t, withLoopbackWebhooks())
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	token := tb.token(t, "alice")
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	row, err := tb.store.GetWebhook(key)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if ok, err := tb.store.DisableWebhook(row.ID, "status 410"); err != nil || !ok {
		t.Fatalf("DisableWebhook: %v, %v", ok, err)
	}
	tb.svc.hub.clearWebhook(key, row.ID)
	info := decodeReply[wire.WebhookReply](t, tb.hookOp(t, wire.PathWebhookShow, token, "laptop")).Webhook
	if info.State != wire.WebhookStateDisabled || info.DisabledReason != "status 410" || info.DisabledAt == nil {
		t.Fatalf("webhook = %+v, want disabled", info)
	}
	tb.attach(t, token, "laptop").backlog(t)
}

func TestWebhook_FailingState(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	row, _ := tb.store.GetWebhook(key)
	if _, _, err := tb.store.RecordWebhookFailure(row.ID, "status 500"); err != nil {
		t.Fatalf("RecordWebhookFailure: %v", err)
	}
	info := decodeReply[wire.WebhookReply](t, tb.hookOp(t, wire.PathWebhookShow, tb.token(t, "alice"), "laptop")).Webhook
	if info.State != wire.WebhookStateFailing || info.Failures != 1 || info.LastError != "status 500" {
		t.Fatalf("webhook = %+v, want failing with one failure", info)
	}
}

func TestWebhook_Test(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	token := tb.token(t, "alice")
	key := store.SessionKey{Login: "alice", Name: "laptop"}

	got := decodeReply[wire.WebhookTestReply](t, tb.hookOp(t, wire.PathWebhookTest, token, "laptop"))
	if got.Status != 200 || got.Error != "" {
		t.Fatalf("test reply = %+v, want 200", got)
	}
	reqs := rcv.requests()
	if len(reqs) != 1 {
		t.Fatalf("receiver got %d requests, want 1", len(reqs))
	}
	var body struct {
		Type       string `json:"type"`
		DeliveryID string `json:"delivery_id"`
		SentAt     string `json:"sent_at"`
		Session    string `json:"session"`
	}
	if err := json.Unmarshal(reqs[0].body, &body); err != nil {
		t.Fatalf("test body %s: %v", reqs[0].body, err)
	}
	if body.Type != "test" || body.Session != "alice/laptop" || !strings.HasPrefix(body.DeliveryID, "test_") {
		t.Errorf("test body = %+v", body)
	}
	mac := hmac.New(sha256.New, []byte(webhookSecret))
	mac.Write(reqs[0].body)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); reqs[0].header.Get("X-Peerbus-Signature") != want {
		t.Errorf("signature = %q, want %q", reqs[0].header.Get("X-Peerbus-Signature"), want)
	}
	for name, want := range map[string]string{
		"Content-Type": wire.ContentTypeJSON, wire.HeaderSession: "alice/laptop", wire.HeaderDelivery: body.DeliveryID,
	} {
		if got := reqs[0].header.Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}
	if !strings.HasPrefix(reqs[0].header.Get("User-Agent"), "peerbus/") {
		t.Errorf("User-Agent = %q", reqs[0].header.Get("User-Agent"))
	}

	// A failing receiver is a classified answer, and counts for nothing.
	for _, tc := range []struct {
		status int
		class  string
	}{{500, "status 500"}, {404, "status 404"}, {302, "redirect not followed"}} {
		rcv.setStatus(tc.status)
		r := tb.hookOp(t, wire.PathWebhookTest, token, "laptop")
		assertNoSecret(t, "test reply", string(r.body), "response body", "TOKENINPATH", webhookSecret)
		got := decodeReply[wire.WebhookTestReply](t, r)
		if got.Status != tc.status || got.Error != tc.class {
			t.Errorf("test reply = %+v, want %d %q", got, tc.status, tc.class)
		}
	}
	row, err := tb.store.GetWebhook(key)
	if err != nil || row.Failures != 0 || row.LastError != "" || !row.LastOK.IsZero() {
		t.Fatalf("row after tests = %+v, %v: a test must write nothing", row, err)
	}

	// A receiver that is gone has no status, only a class.
	rcv.Close()
	r := tb.hookOp(t, wire.PathWebhookTest, token, "laptop")
	assertNoSecret(t, "test reply", string(r.body), "127.0.0.1", "TOKENINPATH")
	if got := decodeReply[wire.WebhookTestReply](t, r); got.Status != 0 || got.Error != "connection refused" {
		t.Errorf("test reply = %+v, want connection refused", got)
	}

	wantError(t, tb.hookOp(t, wire.PathWebhookTest, token, "desk"), wire.CodeUnknownSession)
	tb.ensureSession(t, "alice", "desk")
	wantError(t, tb.hookOp(t, wire.PathWebhookTest, token, "desk"), wire.CodeUnknownWebhook)
}

// TestWebhook_TestHoldsNothingWhilePosting: a test whose receiver does not
// answer must not stop a hand-over of a login, which waits for every hold.
func TestWebhook_TestHoldsNothingWhilePosting(t *testing.T) {
	tb := newTestBroker(t, withGitHub(identity.Policy{AllowedUsers: []string{"alice", "bob"}}), withLoopbackWebhooks())
	rcv := newReceiver(t)
	rcv.entered, rcv.release = make(chan struct{}, 1), make(chan struct{})
	tb.gh.AddUser("alice", 1001)
	tb.gh.AddUser("bob", 1002)
	alice := tb.login(t, "alice")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, alice, wire.SessionEnsureRequest{Session: "laptop"}))
	decodeReply[wire.WebhookReply](t, tb.setHook(t, alice, "laptop", func(r *wire.WebhookSetRequest) { r.URL = rcv.hookURL() }))

	done := make(chan reply, 1)
	go func() {
		body, _ := json.Marshal(wire.SessionRequest{Session: "laptop"})
		done <- tb.send(t, http.MethodPost, wire.PathWebhookTest, authHeader(alice), body)
	}()
	select {
	case <-rcv.entered:
	case <-time.After(streamTimeout):
		t.Fatal("the receiver got no test delivery")
	}

	// The test request is in the receiver now. A login completes: it takes
	// every hold exclusively, so it would wait for a test that held one.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tb.login(t, "bob")
	}()
	select {
	case <-finished:
	case <-time.After(streamTimeout):
		t.Fatal("a login did not complete while a webhook test was posting")
	}
	close(rcv.release)
	if got := decodeReply[wire.WebhookTestReply](t, <-done); got.Status != 200 {
		t.Errorf("test reply = %+v", got)
	}
}

func TestWebhook_RateLimits(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	token := tb.token(t, "alice")
	for i := range webhookChangeLimit {
		r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.URL })
		if r.status != http.StatusOK {
			t.Fatalf("set %d: %d %s", i+1, r.status, r.body)
		}
	}
	r := tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.URL })
	e := errorOf(t, r, wire.CodeRateLimited)
	if e.RetryAfterSeconds <= 0 || r.header.Get("Retry-After") == "" {
		t.Errorf("rate limit = %+v, Retry-After %q, want a wait", e, r.header.Get("Retry-After"))
	}
	// Tests have their own budget, and a refused set did not take it.
	for i := range webhookChangeLimit {
		if r := tb.hookOp(t, wire.PathWebhookTest, token, "laptop"); r.status != http.StatusOK {
			t.Fatalf("test %d: %d %s", i+1, r.status, r.body)
		}
	}
	wantError(t, tb.hookOp(t, wire.PathWebhookTest, token, "laptop"), wire.CodeRateLimited)
	// Another login has budgets of its own, and time refills them.
	tb.ensureSession(t, "bob", "laptop")
	decodeReply[wire.WebhookReply](t, tb.setHook(t, tb.token(t, "bob"), "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.URL }))
	tb.clock.Advance(webhookChangeWindow)
	decodeReply[wire.WebhookReply](t, tb.setHook(t, token, "laptop", func(req *wire.WebhookSetRequest) { req.URL = rcv.URL }))
}

func TestWebhook_DeletedWithSession(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	decodeReply[wire.Empty](t, tb.hookOp(t, wire.PathSessionDelete, tb.token(t, "alice"), "laptop"))
	if _, err := tb.store.GetWebhook(key); err == nil {
		t.Error("the webhook outlived its session")
	}
	if tb.svc.hub.attached(key) {
		t.Error("the webhook sink outlived its session")
	}
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://hooks.example/":                   "https://hooks.example/",
		"https://hooks.example":                    "https://hooks.example",
		"https://hooks.example/a":                  "https://hooks.example/a",
		"https://hooks.example/a/b":                "https://hooks.example/a/b",
		"https://hooks.example/a/b/":               "https://hooks.example/a/b/",
		"https://hooks.example/a/b/c":              "https://hooks.example/a/b/…",
		"https://hooks.example/a/b/c/d/e":          "https://hooks.example/a/b/…",
		"https://hooks.example:8443/a/b/c?token=x": "https://hooks.example:8443/a/b/…?…",
		"https://hooks.example/a?token=x":          "https://hooks.example/a?…",
		"https://hooks.example/a?":                 "https://hooks.example/a?…",
		"http://127.0.0.1:9/hook/SECRET?a=1&b=2":   "http://127.0.0.1:9/hook/SECRET?…",
		"://nonsense":                              "",
		"":                                         "",
		"/relative/path":                           "",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogURL(t *testing.T) {
	cases := map[string]string{
		"https://hooks.example/":                   "https://hooks.example",
		"https://hooks.example":                    "https://hooks.example",
		"https://hooks.example/a":                  "https://hooks.example/…",
		"https://hooks.example/a/b/c":              "https://hooks.example/…",
		"https://hooks.example:8443/a/b/c?token=x": "https://hooks.example:8443/…?…",
		"https://hooks.example?token=x":            "https://hooks.example?…",
		"https://hooks.example/?":                  "https://hooks.example?…",
		"http://127.0.0.1:9/hook/SECRET?a=1&b=2":   "http://127.0.0.1:9/…?…",
		"://nonsense":                              "",
		"":                                         "",
		"/relative/path":                           "",
	}
	for in, want := range cases {
		if got := logURL(in); got != want {
			t.Errorf("logURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestWebhook_LogsNoPartOfThePath: a token in the first or the second path
// segment, or in the query, of a webhook URL reaches no log line or audit row,
// on the set and on the disable; the log names the scheme and the host only.
// The owner's show still has the two segments, as section 16 says.
func TestWebhook_LogsNoPartOfThePath(t *testing.T) {
	tb := hookBroker(t)
	rcv := newReceiver(t)
	rcv.setStatus(http.StatusGone)
	tb.runBackground(t)
	tb.mailTo(t, "to a gone endpoint")
	hookURL := rcv.URL + "/SEGONETOKEN/SEGTWOTOKEN?key=QUERYTOKEN"
	info := tb.mustSetHook(t, "alice", "laptop", hookURL)
	if want := rcv.URL + "/SEGONETOKEN/SEGTWOTOKEN?…"; info.URL != want {
		t.Errorf("the owner sees %q, want %q", info.URL, want)
	}
	waitUntil(t, "the webhook to be disabled", func() bool { return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero() })
	// The disable is logged after the row is written; the sink goes after
	// the log line.
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })

	logs := tb.log.String()
	for _, line := range []string{"webhook set", "webhook disabled"} {
		if !strings.Contains(logs, line) {
			t.Fatalf("the log has no %q line:\n%s", line, logs)
		}
	}
	if want := "url=" + rcv.URL + "/…?…"; strings.Count(logs, want) != 2 {
		t.Errorf("the log names the URL other than %q on the set and the disable:\n%s", want, logs)
	}
	assertNoSecret(t, "the log and the audit", logs+strings.Join(tb.auditEvents(t), "\n"),
		"SEGONETOKEN", "SEGTWOTOKEN", "QUERYTOKEN")
}

func TestWebhookDisableEventEncoding(t *testing.T) {
	got, err := encodeAuditEvent(webhookDisableEvent{Session: "alice/laptop", Reason: "status 410"})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if want := `{"event":"webhook_disable","session":"alice/laptop","reason":"status 410"}`; string(got) != want {
		t.Errorf("event = %s, want %s", got, want)
	}
}

func TestLoadConfig_Webhooks(t *testing.T) {
	base := map[string]string{EnvStaticTokens: configStaticTokens}
	with := func(extra map[string]string) map[string]string {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}
	key := webhookKeyText(1)

	setEnv(t, with(map[string]string{EnvWebhookAllow: "hooks.example,*.example.org,203.0.113.0/24", EnvWebhookKey: key}))
	cfg, err := LoadConfig(Config{})
	if err != nil || cfg.WebhookAllow == "" || cfg.WebhookKey != key {
		t.Fatalf("LoadConfig = %+v, %v", cfg, err)
	}
	setEnv(t, base)
	if cfg, err := LoadConfig(Config{}); err != nil || cfg.WebhookAllow != "" || cfg.WebhookKey != "" {
		t.Fatalf("LoadConfig without webhooks = %+v, %v", cfg, err)
	}
	// The struct is a base the environment overrides.
	setEnv(t, with(map[string]string{EnvWebhookAllow: "hooks.example"}))
	if _, err := LoadConfig(Config{WebhookKey: key}); err != nil {
		t.Fatalf("LoadConfig with the key in the struct: %v", err)
	}

	errs := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"allowlist without key", map[string]string{EnvWebhookAllow: "hooks.example"}, EnvWebhookKey},
		{"bad allowlist", map[string]string{EnvWebhookAllow: "hooks.example,,x", EnvWebhookKey: key}, "entry 2"},
		{"literal address", map[string]string{EnvWebhookAllow: "10.0.0.1", EnvWebhookKey: key}, EnvWebhookAllow},
		{"key not base64", map[string]string{EnvWebhookAllow: "hooks.example", EnvWebhookKey: "%%%not-base64%%%"}, EnvWebhookKey},
		{"key too short", map[string]string{EnvWebhookKey: base64.StdEncoding.EncodeToString([]byte("short"))}, EnvWebhookKey},
	}
	for _, tc := range errs {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, with(tc.env))
			_, err := LoadConfig(Config{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadConfig error = %v, want one that names %q", err, tc.want)
			}
			for _, secret := range []string{key, "%%%not-base64%%%", base64.StdEncoding.EncodeToString([]byte("short"))} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error repeats the key: %v", err)
				}
			}
		})
	}
}

func TestNewService_WebhookConfigErrors(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/peerbus.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	provider := identity.NewStatic(map[string]string{"alice": staticToken("alice")})
	if _, err := NewService(Config{WebhookAllow: "hooks.example"}, st, provider, nil); err == nil {
		t.Error("NewService took an allowlist without a key")
	}
	if _, err := NewService(Config{WebhookKey: "nope"}, st, provider, nil); err == nil {
		t.Error("NewService took a key that is no key")
	}
	svc, err := NewService(Config{}, st, provider, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.Shutdown()
}

// interleaveChanges returns stream hooks that, once armed, run second on a
// goroutine of its own when a webhook change has written the store and not
// told the hub yet, and let that first change go on once second has returned
// or waits for the change lock of the session. A broker that orders the
// changes of a session makes second wait for the first; one that does not
// runs it to the end in the middle of the first. The returned wait blocks
// until second has returned.
func interleaveChanges(t *testing.T, second func()) (hooks streamHooks, arm func(), wait func()) {
	t.Helper()
	var armed, fired atomic.Bool
	waiting := make(chan struct{}, 1)
	done := make(chan struct{})
	hooks = streamHooks{
		webhookWaits: func(store.SessionKey) {
			if fired.Load() {
				select {
				case waiting <- struct{}{}:
				default:
				}
			}
		},
		webhookStored: func(store.SessionKey) {
			if !armed.Load() || !fired.CompareAndSwap(false, true) {
				return
			}
			go func() {
				defer close(done)
				second()
			}()
			select {
			case <-waiting:
			case <-done:
			case <-time.After(streamTimeout):
				t.Error("the second webhook change neither ran nor waited")
			}
		},
	}
	wait = func() {
		t.Helper()
		select {
		case <-done:
		case <-time.After(streamTimeout):
			t.Fatal("the second webhook change did not return")
		}
	}
	return hooks, func() { armed.Store(true) }, wait
}

// sinkGeneration returns the generation id the session's webhook sink
// serves, or "" when it has none.
func (tb *testBroker) sinkGeneration(key store.SessionKey) string {
	tb.svc.hub.mu.Lock()
	sink := tb.svc.hub.webhooks[key]
	tb.svc.hub.mu.Unlock()
	if sink == nil {
		return ""
	}
	id, _ := sink.generation()
	return id
}

// TestWebhook_ChangesOfASessionAreOrdered: a set that comes in the middle of a
// clear or of another set of the same session, between its store write and
// its hub update, leaves the sink serving the row the store holds at the end.
func TestWebhook_ChangesOfASessionAreOrdered(t *testing.T) {
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	for _, first := range []string{"clear", "set"} {
		t.Run(first+" then set", func(t *testing.T) {
			rcv := newReceiver(t)
			var tb *testBroker
			var caller Caller
			set := func() {
				req := wire.WebhookSetRequest{Session: key.Name, URL: rcv.hookURL(), Secret: webhookSecret}
				if _, err := tb.svc.WebhookSet(caller, req); err != nil {
					t.Errorf("WebhookSet: %v", err)
				}
			}
			hooks, arm, wait := interleaveChanges(t, set)
			tb = newTestBroker(t, withLoopbackWebhooks(), withStreamHooks(hooks))
			tb.ensureSession(t, key.Login, key.Name)
			caller = Caller{Login: key.Login, TokenHash: identity.HashToken(tb.token(t, key.Login))}
			tb.mustSetHook(t, key.Login, key.Name, rcv.hookURL())

			arm()
			switch first {
			case "clear":
				if _, err := tb.svc.WebhookClear(caller, wire.SessionRequest{Session: key.Name}); err != nil {
					t.Fatalf("WebhookClear: %v", err)
				}
			case "set":
				set()
			}
			wait()

			row := tb.hookRow(t, key.Login, key.Name)
			if got := tb.sinkGeneration(key); got != row.ID {
				t.Errorf("the sink serves generation %q, the store holds %q", got, row.ID)
			}
		})
	}
}

// TestHub_Retire: a worker that leaves a generation removes its sink only
// while the sink serves that generation, and stops only when the sink is gone.
func TestHub_Retire(t *testing.T) {
	h := newHub(nil, nil)
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	owner := Caller{Login: "alice", TokenHash: "h"}
	h.setWebhook(key, "id-1", owner)
	sink := h.webhooks[key]
	h.setWebhook(key, "id-2", owner)
	if h.retire(sink, "id-1") || h.webhooks[key] != sink {
		t.Fatal("retiring a replaced generation stopped the worker or removed the sink")
	}
	if !h.retire(sink, "id-2") || h.attached(key) {
		t.Fatal("retiring the current generation kept the sink or the worker")
	}
	h.setWebhook(key, "id-3", owner)
	if !h.retire(sink, "id-3") || h.webhooks[key] == nil {
		t.Fatal("a worker of a removed sink went on, or touched the sink that replaced it")
	}
}
