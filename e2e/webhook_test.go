//go:build e2e

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
)

// hookSecret is the secret the receivers of this file share with the broker,
// built so that no literal secret stands in the source.
var hookSecret = strings.Repeat("s", 20) + "-hook-secret"

// hookCall is one request a receiver got.
type hookCall struct {
	kind       string
	deliveryID string
	messageID  string
	status     int
	verified   bool
}

// hookServer is a webhook endpoint that verifies the signature of the github
// format with its own code and answers from a queue of statuses, 200 once
// the queue is empty. A request that does not verify gets 401.
type hookServer struct {
	srv *httptest.Server

	mu     sync.Mutex
	script []int
	calls  []hookCall
}

func newHookServer(t testing.TB, script ...int) *hookServer {
	t.Helper()
	h := &hookServer{script: script}
	h.srv = httptest.NewServer(http.HandlerFunc(h.handle))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hookServer) url() string { return h.srv.URL + "/hook" }

func (h *hookServer) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	mac := hmac.New(sha256.New, []byte(hookSecret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	c := hookCall{verified: hmac.Equal([]byte(r.Header.Get("X-Peerbus-Signature")), []byte(want))}
	var d struct {
		Type       string `json:"type"`
		DeliveryID string `json:"delivery_id"`
		Message    struct {
			ID string `json:"id"`
		} `json:"message"`
	}
	if c.verified && json.Unmarshal(body, &d) == nil {
		c.kind, c.deliveryID, c.messageID = d.Type, d.DeliveryID, d.Message.ID
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case !c.verified:
		c.status = http.StatusUnauthorized
	case len(h.script) > 0 && c.kind == "message":
		c.status, h.script = h.script[0], h.script[1:]
	default:
		c.status = http.StatusOK
	}
	h.calls = append(h.calls, c)
	w.WriteHeader(c.status)
}

// seen returns the verified requests of a kind so far.
func (h *hookServer) seen(kind string) []hookCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []hookCall
	for _, c := range h.calls {
		if c.verified && c.kind == kind {
			out = append(out, c)
		}
	}
	return out
}

// unverified counts the requests whose signature did not verify.
func (h *hookServer) unverified() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.calls {
		if !c.verified {
			n++
		}
	}
	return n
}

// waitSeen waits until the receiver has n verified requests of a kind.
func (h *hookServer) waitSeen(t testing.TB, kind string, n int) []hookCall {
	t.Helper()
	brokertest.Eventually(t, waitTimeout, "the receiver to get a request", func() bool { return len(h.seen(kind)) >= n })
	return h.seen(kind)
}

// setWebhook registers the receiver as the webhook of the user's session,
// with the secret on stdin.
func (u *user) setWebhook(url string, flags ...string) result {
	u.t.Helper()
	s := u.spec(append([]string{"webhook", "set", url}, flags...)...)
	s.stdin, s.hasStdin = hookSecret+"\n", true
	res := runSpec(u.t, s)
	if res.code != 0 {
		u.t.Fatalf("webhook set (%s): exit %d: %s", u.login, res.code, res.stderr)
	}
	return res
}

// TestWebhookDeliversSignedMessages: a webhook set from the CLI receives
// every message sent to the session as a signed POST, the receiver verifies
// the signature with its own code, a 500 is retried under the same
// delivery_id, and `webhook test` reaches the receiver.
func TestWebhookDeliversSignedMessages(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob"), withWebhooks())
	alice := staticUser(t, b, "alice", "sender")
	bob := staticUser(t, b, "bob", "desk")
	rcv := newHookServer(t, http.StatusInternalServerError)
	bob.setWebhook(rcv.url())

	if out := bob.must("webhook", "show", "--json").stdout; !strings.Contains(out, `"state":"active"`) {
		t.Fatalf("webhook show = %s, want an active webhook", out)
	}
	if out := bob.must("webhook", "show").stdout; strings.Contains(out, hookSecret) {
		t.Fatalf("webhook show printed the secret:\n%s", out)
	}

	if res := bob.must("webhook", "test"); !strings.Contains(res.stdout, "accepted") {
		t.Fatalf("webhook test = %q, want an accepted test delivery", res.stdout)
	}
	if got := rcv.waitSeen(t, "test", 1); len(got) != 1 {
		t.Fatalf("the receiver got %d test deliveries, want 1", len(got))
	}

	id := sentID(t, alice.must("send", "--to", bob.peer(), "first-over-the-hook").stdout)
	calls := rcv.waitSeen(t, "message", 2)
	if calls[0].status != http.StatusInternalServerError || calls[1].status != http.StatusOK {
		t.Fatalf("statuses = %d then %d, want 500 then 200", calls[0].status, calls[1].status)
	}
	if calls[0].deliveryID == "" || calls[0].deliveryID != calls[1].deliveryID {
		t.Fatalf("delivery_id of the retry = %q, first %q: a retry must carry the same one", calls[1].deliveryID, calls[0].deliveryID)
	}
	if calls[0].messageID != id || calls[1].messageID != id {
		t.Fatalf("message ids %q, %q, want %q", calls[0].messageID, calls[1].messageID, id)
	}
	brokertest.Eventually(t, waitTimeout, "the broker to ack the delivered message", func() bool { return len(bob.unread()) == 0 })

	alice.must("send", "--to", bob.peer(), "second-over-the-hook")
	rcv.waitSeen(t, "message", 3)
	brokertest.Eventually(t, waitTimeout, "the second message to be acked", func() bool { return len(bob.unread()) == 0 })
	if n := rcv.unverified(); n != 0 {
		t.Fatalf("%d requests of the broker did not verify", n)
	}
	if n := len(rcv.seen("message")); n != 3 {
		t.Fatalf("the receiver got %d message deliveries, want 3 (a 500, its retry, the second message)", n)
	}
}

// TestWebhookWrongSecretIsRefusedByTheReceiver: a receiver that holds another
// secret answers 401 to every delivery and the message stays unread.
func TestWebhookWrongSecretIsRefusedByTheReceiver(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob"), withWebhooks())
	alice := staticUser(t, b, "alice", "sender")
	bob := staticUser(t, b, "bob", "desk")
	rcv := newHookServer(t)
	s := bob.spec("webhook", "set", rcv.url())
	s.stdin, s.hasStdin = strings.Repeat("w", 20)+"-other-secret\n", true
	if res := runSpec(t, s); res.code != 0 {
		t.Fatalf("webhook set: exit %d: %s", res.code, res.stderr)
	}
	alice.must("send", "--to", bob.peer(), "never-accepted")
	brokertest.Eventually(t, waitTimeout, "the receiver to refuse a delivery", func() bool { return rcv.unverified() > 0 })
	if got := bob.unread(); len(got) != 1 {
		t.Fatalf("unread = %s, want the refused message to stay", describe(got))
	}
}

// TestFollowStopsWhenTheSessionGetsAWebhook: a `pull --follow` on a session
// ends with the webhook notice when the session registers a webhook, and
// following works again after `webhook clear`.
func TestFollowStopsWhenTheSessionGetsAWebhook(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob"), withWebhooks())
	alice := staticUser(t, b, "alice", "sender")
	bob := staticUser(t, b, "bob", "desk")
	rcv := newHookServer(t)

	f := bob.follow()
	alice.must("send", "--to", bob.peer(), "before-the-hook")
	f.settled(bob, 1)

	bob.setWebhook(rcv.url())
	if code := f.p.wait(stopTimeout); code != 1 {
		t.Fatalf("the follow exited %d, want 1:\n%s", code, f.p.stderr.String())
	}
	for _, want := range []string{"pushes to a webhook", "peerbus webhook clear"} {
		if !strings.Contains(f.p.stderr.String(), want) {
			t.Fatalf("the follow said %q, want it to say %q", f.p.stderr.String(), want)
		}
	}
	if res := bob.run("pull", "--follow", "--json"); res.code != 1 || !strings.Contains(res.stderr, "pushes to a webhook") {
		t.Fatalf("a new follow: exit %d, stderr %q, want exit 1 and the webhook notice", res.code, res.stderr)
	}

	bob.must("webhook", "clear")
	g := bob.follow()
	alice.must("send", "--to", bob.peer(), "after-the-hook")
	requireTexts(t, "the follow after clear", g.settled(bob, 1), "after-the-hook")
	g.stop()
}
