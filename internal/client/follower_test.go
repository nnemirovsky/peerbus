package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// harness runs a Follower for alice's session "laptop" and collects what its
// handler saw, as the message text.
type harness struct {
	t         *testing.T
	f         *client.Follower
	got       chan string
	connected chan struct{}
	done      chan error
	cancel    context.CancelFunc
}

func newHarness(t *testing.T, c *client.Client, handler func(text string) error) *harness {
	t.Helper()
	h := &harness{
		t:         t,
		got:       make(chan string, 1000),
		connected: make(chan struct{}, 1000),
		done:      make(chan error, 1),
	}
	h.f = &client.Follower{
		Client:  c,
		Session: "laptop",
		Receiver: &client.Receiver{
			Self:   selfPeer,
			Dedupe: client.NewDedupe(),
			Logger: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
		},
		Handler: func(_ context.Context, s trust.Surfaced) error {
			var text string
			_ = json.Unmarshal(s.Payload.Body, &text)
			h.got <- text
			if handler != nil {
				return handler(text)
			}
			return nil
		},
		OnConnect:  func() { h.connected <- struct{}{} },
		MinBackoff: 5 * time.Millisecond,
		MaxBackoff: 40 * time.Millisecond,
		HeldPause:  5 * time.Millisecond,
	}
	return h
}

func (h *harness) start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(testTimeout):
			h.t.Error("the follower did not stop")
		}
	})
	go func() { h.done <- h.f.Run(ctx) }()
}

func (h *harness) next() string {
	h.t.Helper()
	select {
	case s := <-h.got:
		return s
	case <-time.After(testTimeout):
		h.t.Fatal("timed out waiting for the handler")
		return ""
	}
}

func (h *harness) waitConnected() {
	h.t.Helper()
	select {
	case <-h.connected:
	case <-time.After(testTimeout):
		h.t.Fatal("timed out waiting for the stream to attach")
	}
}

// expect reads len(want) texts and compares them.
func (h *harness) expect(want ...string) {
	h.t.Helper()
	var got []string
	for range want {
		got = append(got, h.next())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		h.t.Fatalf("handler saw %v, want %v", got, want)
	}
}

// expectNothing checks that no further text arrives within a short while.
func (h *harness) expectNothing() {
	h.t.Helper()
	select {
	case s := <-h.got:
		h.t.Fatalf("handler saw %q, want nothing", s)
	case <-time.After(150 * time.Millisecond):
	}
}

func (h *harness) wait() error {
	h.t.Helper()
	select {
	case err := <-h.done:
		h.done <- err
		return err
	case <-time.After(testTimeout):
		h.t.Fatal("the follower did not stop")
		return nil
	}
}

func sendText(t *testing.T, c *client.Client, session, peer, topic, text string) {
	t.Helper()
	s := &client.Sender{Client: c, Session: session, Peer: peer, RetryDelay: time.Millisecond}
	if _, err := s.Send(testContext(t), wire.KindTopic, topic, json.RawMessage(mustJSON(t, text))); err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
}

// unread is the number of unread records of alice's session.
func unread(t *testing.T, c *client.Client) int64 {
	t.Helper()
	reply, err := c.Subscriptions(testContext(t), wire.SessionRequest{Session: "laptop"})
	if err != nil {
		t.Fatalf("Subscriptions: %v", err)
	}
	var n int64
	for _, s := range reply.Subscriptions {
		n += s.Unread
	}
	return n
}

func waitUnread(t *testing.T, c *client.Client, want int64) {
	t.Helper()
	brokertest.Eventually(t, testTimeout, fmt.Sprintf("%d unread records", want), func() bool {
		return unread(t, c) == want
	})
}

// TestFollowerBacklogThenLive reads a backlog (in byte pages of the broker's
// own choosing) and then live records, each once and in order.
func TestFollowerBacklogThenLive(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pageBytes int
		size      int
	}{
		{"default pages", 0, 10},
		{"early page ends", 4000, 3000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []brokertest.Option{}
			if tc.pageBytes > 0 {
				opts = append(opts, brokertest.WithPageBytes(tc.pageBytes))
			}
			b := brokertest.New(t, opts...)
			alice, bob := pairOfSessions(t, b, topicName)
			pad := strings.Repeat("x", tc.size)
			var want []string
			for i := range 6 {
				text := fmt.Sprintf("backlog-%d-%s", i, pad)
				want = append(want, text)
				sendText(t, bob, "desk", "bob/desk", topicName, text)
			}

			h := newHarness(t, alice, nil)
			h.start()
			h.expect(want...)
			h.waitConnected()
			for i := range 3 {
				text := fmt.Sprintf("live-%d-%s", i, pad)
				sendText(t, bob, "desk", "bob/desk", topicName, text)
				h.expect(text)
			}
			h.expectNothing()
			waitUnread(t, alice, 0)
		})
	}
}

// failFirstAck fails the first ack call, as if the connection broke before
// the broker saw it.
type failFirstAck struct {
	next   http.RoundTripper
	failed atomic.Bool
}

func (f *failFirstAck) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == wire.PathAck && f.failed.CompareAndSwap(false, true) {
		return nil, errors.New("connection reset by peer")
	}
	return f.next.RoundTrip(req)
}

// TestFollowerAckAfterConsume stops the first ack: the record is delivered
// again, deduped (the handler runs once) and acked.
func TestFollowerAckAfterConsume(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	sendText(t, bob, "desk", "bob/desk", topicName, "once")
	if got := unread(t, alice); got != 1 {
		t.Fatalf("unread = %d, want 1", got)
	}

	c := client.New(b.URL(), b.Token("alice"))
	c.HTTP = &http.Client{Transport: &failFirstAck{next: http.DefaultTransport}}
	h := newHarness(t, c, nil)
	h.start()
	h.expect("once")
	h.waitConnected()
	h.waitConnected() // the second attach, after the failed ack
	waitUnread(t, alice, 0)
	h.expectNothing()
}

// TestFollowerSurfacesAReplayAfterARewind: a subscribe with an explicit from,
// made by another client of the same session while the follower is attached,
// makes the broker send acked records again. They are a replay somebody asked
// for, not a redelivery: the handler sees them again and they are acked again.
func TestFollowerSurfacesAReplayAfterARewind(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	for _, text := range []string{"m1", "m2", "m3"} {
		sendText(t, bob, "desk", "bob/desk", topicName, text)
	}
	h := newHarness(t, alice, nil)
	h.start()
	h.expect("m1", "m2", "m3")
	waitUnread(t, alice, 0)
	// the broker has the acks; the follower forgets an id when the reply
	// of its ack arrives, which is a moment later
	brokertest.Eventually(t, testTimeout, "the seen-id cache to be empty after every ack was confirmed", func() bool {
		return h.f.Receiver.Dedupe.Len() == 0
	})

	other := client.New(b.URL(), b.Token("alice"))
	for _, tc := range []struct {
		from string
		want []string
	}{
		{"start", []string{"m1", "m2", "m3"}},
		{"seq:1", []string{"m2", "m3"}},
	} {
		reply, err := other.Subscribe(testContext(t), wire.SubscribeRequest{Session: "laptop", Topic: topicName, From: tc.from})
		if err != nil {
			t.Fatalf("subscribe from %s: %v", tc.from, err)
		}
		if int(reply.Subscription.Unread) != len(tc.want) {
			t.Fatalf("from %s: unread = %d, want %d", tc.from, reply.Subscription.Unread, len(tc.want))
		}
		h.expect(tc.want...)
		waitUnread(t, alice, 0)
	}
	h.expectNothing()
}

// TestFollowerForgetsAnAckWhoseReplyWasLost: the broker applied an ack but
// the follower never saw the reply, so the id stays in the seen-id cache. The
// next attach does not bring the record back, and at caught-up the follower
// knows the ack went through and forgets the id. A replay that arrives later
// reaches the handler; before caught-up the same record is a redelivery and
// does not.
func TestFollowerForgetsAnAckWhoseReplyWasLost(t *testing.T) {
	const hello = "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":20}\n\n"
	one := record(t, strings.Repeat("a", 32), 1, "bob/desk", wire.KindTopic, topicName, nil)
	one.Payload = payloadFor(t, one.ID, "bob/desk", wire.KindTopic, topicName, `"one"`)
	two := record(t, strings.Repeat("b", 32), 2, "bob/desk", wire.KindTopic, topicName, nil)
	two.Payload = payloadFor(t, two.ID, "bob/desk", wire.KindTopic, topicName, `"two"`)
	event := func(m wire.Message) string { return "event: message\ndata: " + mustJSON(t, m) + "\n\n" }

	srv, acks := scriptedStream(t, 20, func(n int, w http.ResponseWriter, r *http.Request) {
		switch n {
		case 1:
			// both acks of this attach are lost on the way back
			emit(t, w, hello+event(one))
		case 2:
			// "one" comes back before caught-up: a redelivery
			emit(t, w, hello+event(one))
		case 3:
			// "two" was acked after all and does not come back; after
			// caught-up both arrive again: a replay
			emit(t, w, hello+event(two))
		default:
			emit(t, w, hello+"event: caught-up\ndata: {}\n\n"+event(one)+event(two))
		}
		if n < 4 {
			return
		}
		<-r.Context().Done()
	})
	c := client.New(srv.URL, "t")
	c.HTTP = &http.Client{Transport: &loseAckReplies{next: http.DefaultTransport, lose: map[int32]bool{1: true, 3: true}}}
	h := newHarness(t, c, nil)
	h.start()
	// attach 1: "one" is handled, its ack reply is lost
	// attach 2: "one" again, a duplicate: acked (reply 2 arrives), not handled
	// attach 3: "two" is handled, its ack reply is lost
	// attach 4: caught-up, then the replay of both reaches the handler
	h.expect("one", "two", "one", "two")
	h.expectNothing()
	brokertest.Eventually(t, testTimeout, "the fifth ack", func() bool { return acks.Load() >= 5 })
	if acks.Load() != 5 {
		t.Errorf("acks = %d, want 5", acks.Load())
	}
}

// loseAckReplies lets every ack reach the server and then drops the reply of
// the ack calls whose 1-based number is in lose, as if the connection broke
// after the broker had moved the cursor.
type loseAckReplies struct {
	next http.RoundTripper
	lose map[int32]bool
	n    atomic.Int32
}

func (l *loseAckReplies) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(req)
	if err != nil || req.URL.Path != wire.PathAck {
		return resp, err
	}
	if l.lose[l.n.Add(1)] {
		_ = resp.Body.Close()
		return nil, errors.New("connection reset by peer")
	}
	return resp, nil
}

// TestFollowerHandlerFailure fails on message 2 of 3 in one log: the follower
// does not ack it, does not process 3 behind it, attaches again, and 2 and 3
// are delivered.
func TestFollowerHandlerFailure(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	for _, text := range []string{"m1", "m2", "m3"} {
		sendText(t, bob, "desk", "bob/desk", topicName, text)
	}
	var failed atomic.Bool
	h := newHarness(t, alice, func(text string) error {
		if text == "m2" && failed.CompareAndSwap(false, true) {
			return errors.New("cannot consume")
		}
		return nil
	})
	h.start()
	h.expect("m1", "m2", "m2", "m3")
	waitUnread(t, alice, 0)
	h.expectNothing()
}

// TestFollowerBrokerRestart resumes after the broker process restarts.
func TestFollowerBrokerRestart(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	h := newHarness(t, alice, nil)
	h.start()
	h.waitConnected()
	sendText(t, bob, "desk", "bob/desk", topicName, "before")
	h.expect("before")

	b.Restart()
	sendText(t, bob, "desk", "bob/desk", topicName, "after")
	h.expect("after")
	waitUnread(t, alice, 0)
}

// TestFollowerReplaced stops without reconnecting when another stream takes
// the session.
func TestFollowerReplaced(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	h := newHarness(t, alice, nil)
	var replaced atomic.Bool
	h.f.OnReplaced = func() { replaced.Store(true) }
	h.start()
	h.waitConnected()

	second := newHarness(t, loginClient(b, "alice"), nil)
	second.start()
	if err := h.wait(); err != nil {
		t.Fatalf("Run after replaced = %v, want nil", err)
	}
	if !replaced.Load() {
		t.Error("OnReplaced was not called")
	}
	second.waitConnected()
	sendText(t, bob, "desk", "bob/desk", topicName, "to the new stream")
	second.expect("to the new stream")
	h.expectNothing()
}

// TestFollowerRevokedToken stops with unauthorized once the token is gone.
func TestFollowerRevokedToken(t *testing.T) {
	b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedUsers: []string{"alice"}}))
	b.GitHub().AddUser("alice", 1001)
	c := loginClient(b, "alice")
	if _, err := c.SessionEnsure(testContext(t), wire.SessionEnsureRequest{Session: "laptop"}); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, c, nil)
	h.start()
	h.waitConnected()
	if err := c.Logout(testContext(t)); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	err := h.wait()
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeUnauthorized {
		t.Fatalf("Run = %v, want unauthorized", err)
	}
}

// TestFollowerUnknownSession stops when the attach finds no such session.
func TestFollowerUnknownSession(t *testing.T) {
	b := brokertest.New(t)
	h := newHarness(t, loginClient(b, "alice"), nil)
	h.start()
	var we *wire.Error
	if err := h.wait(); !errors.As(err, &we) || we.Code != wire.CodeUnknownSession {
		t.Fatalf("Run = %v, want unknown_session", err)
	}
}

// TestFollowerWebhookActive stops without trying again when the session
// pushes to a webhook, in both forms: the attach is refused, or the stream
// that is attached is ended with an error event when the webhook is set.
func TestFollowerWebhookActive(t *testing.T) {
	check := func(t *testing.T, h *harness) {
		t.Helper()
		var we *wire.Error
		if err := h.wait(); !errors.As(err, &we) || we.Code != wire.CodeWebhookActive {
			t.Fatalf("Run = %v, want webhook_active", err)
		}
	}
	t.Run("refused attach", func(t *testing.T) {
		b := brokertest.New(t, brokertest.WithWebhooks())
		alice, _ := pairOfSessions(t, b, topicName)
		b.SetWebhook("alice", "laptop", "http://127.0.0.1:9/hook")
		h := newHarness(t, alice, nil)
		h.start()
		check(t, h)
		if len(h.connected) != 0 {
			t.Error("the follower connected to a session with a webhook")
		}
	})
	t.Run("error event", func(t *testing.T) {
		b := brokertest.New(t, brokertest.WithWebhooks())
		alice, _ := pairOfSessions(t, b, topicName)
		h := newHarness(t, alice, nil)
		h.start()
		h.waitConnected()
		b.SetWebhook("alice", "laptop", "http://127.0.0.1:9/hook")
		check(t, h)
		if n := len(h.connected); n != 0 {
			t.Errorf("the follower attached %d more times after the webhook was set", n)
		}
	})
}

// TestFollowerInvalidIsAcked drops a message that fails verification: the
// handler never sees it, it is acked, and the ones around it get through.
func TestFollowerInvalidIsAcked(t *testing.T) {
	b := brokertest.New(t)
	alice, bob := pairOfSessions(t, b, topicName)
	other, _ := trust.NewHMACSigner([]byte("fedcba9876543210fedcba9876543210"))
	verifier, _ := trust.NewHMACVerifier(testSecret)

	sendText(t, bob, "desk", "bob/desk", topicName, "plain-1")
	forged := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: other}
	if _, err := forged.Send(testContext(t), wire.KindTopic, topicName, json.RawMessage(`"forged"`)); err != nil {
		t.Fatal(err)
	}
	sendText(t, bob, "desk", "bob/desk", topicName, "plain-2")

	h := newHarness(t, alice, nil)
	h.f.Receiver.Verifiers = []trust.Verifier{verifier}
	h.start()
	h.expect("plain-1", "plain-2")
	waitUnread(t, alice, 0)
	h.expectNothing()
}

// scriptedStream serves a stream whose behaviour per attach the test
// scripts. attach is called with the 1-based attach number.
func scriptedStream(t *testing.T, keepalive int, attach func(n int, w http.ResponseWriter, r *http.Request)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var attaches, acks atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{
			ProtocolVersion: wire.ProtocolVersion, KeepaliveSeconds: keepalive,
			Limits: wire.InfoLimits{MaxMessageBytes: wire.DefaultMaxMessageBytes},
		})
	})
	mux.HandleFunc(wire.PathAck, func(w http.ResponseWriter, _ *http.Request) {
		acks.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"acked":1}`))
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		attach(int(attaches.Add(1)), w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &acks
}

// TestFollowerSilentStream detects a stream that goes silent after hello and
// attaches again.
func TestFollowerSilentStream(t *testing.T) {
	msg := record(t, strings.Repeat("a", 32), 1, "bob/desk", wire.KindTopic, topicName, nil)
	msg.Payload = payloadFor(t, msg.ID, "bob/desk", wire.KindTopic, topicName, `"after the silence"`)
	wireMsg, _ := json.Marshal(msg)

	srv, acks := scriptedStream(t, 1, func(n int, w http.ResponseWriter, r *http.Request) {
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":1}\n\n")
		if n == 1 {
			<-r.Context().Done() // accept the stream, then say nothing
			return
		}
		emit(t, w, "event: message\ndata: "+string(wireMsg)+"\n\nevent: caught-up\ndata: {}\n\n")
		<-r.Context().Done()
	})
	c := client.New(srv.URL, "t")
	c.StreamIdle = 150 * time.Millisecond
	h := newHarness(t, c, nil)
	h.start()
	h.waitConnected()
	h.waitConnected()
	h.expect("after the silence")
	brokertest.Eventually(t, testTimeout, "the ack", func() bool { return acks.Load() != 0 })
	if acks.Load() != 1 {
		t.Errorf("acks = %d, want 1", acks.Load())
	}
}

// TestFollowerAttachWithoutAnAnswer: the first attach request is accepted and
// never answered. The follower gives up on it after the idle limit and
// attaches again, instead of waiting for ever.
func TestFollowerAttachWithoutAnAnswer(t *testing.T) {
	msg := record(t, strings.Repeat("a", 32), 1, "bob/desk", wire.KindTopic, topicName, nil)
	msg.Payload = payloadFor(t, msg.ID, "bob/desk", wire.KindTopic, topicName, `"after the dead attach"`)

	var attaches atomic.Int32
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{ProtocolVersion: wire.ProtocolVersion})
	})
	mux.HandleFunc(wire.PathAck, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"acked":1}`))
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		if attaches.Add(1) == 1 {
			select { // hold the request without writing anything
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":20}\n\n"+
			"event: message\ndata: "+mustJSON(t, msg)+"\n\nevent: caught-up\ndata: {}\n\n")
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c := client.New(srv.URL, "t")
	c.StreamIdle = 150 * time.Millisecond
	h := newHarness(t, c, nil)
	h.start()
	h.expect("after the dead attach")
	if n := attaches.Load(); n != 2 {
		t.Errorf("attached %d times, want 2", n)
	}
}

// TestFollowerErrorEvents follows the rules for an error event: a transient
// one reconnects, forbidden stops.
func TestFollowerErrorEvents(t *testing.T) {
	srv, _ := scriptedStream(t, 1, func(n int, w http.ResponseWriter, _ *http.Request) {
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":1}\n\n")
		code := wire.CodeInternal
		if n >= 2 {
			code = wire.CodeForbidden
		}
		emit(t, w, "event: error\ndata: {\"code\":\""+code+"\",\"message\":\"no\"}\n\n")
	})
	h := newHarness(t, client.New(srv.URL, "t"), nil)
	h.start()
	var we *wire.Error
	if err := h.wait(); !errors.As(err, &we) || we.Code != wire.CodeForbidden {
		t.Fatalf("Run = %v, want forbidden", err)
	}
	if len(h.connected) != 2 {
		t.Errorf("attached %d times, want 2 (the transient error reconnects)", len(h.connected))
	}
}

// TestFollowerContextCancel returns the context's error.
func TestFollowerContextCancel(t *testing.T) {
	b := brokertest.New(t)
	alice, _ := pairOfSessions(t, b, "")
	h := newHarness(t, alice, nil)
	h.start()
	h.waitConnected()
	h.cancel()
	if err := h.wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}
