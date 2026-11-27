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
			Dedupe: client.NewDedupe(0),
			Log:    slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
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
	deadline := time.Now().Add(testTimeout)
	for time.Now().Before(deadline) {
		if unread(t, c) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("unread = %d, want %d", unread(t, c), want)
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
			Limits: wire.InfoLimits{MaxMessageBytes: wire.MaxMessageBytesDefault},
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
	deadline := time.Now().Add(testTimeout)
	for acks.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if acks.Load() != 1 {
		t.Errorf("acks = %d, want 1", acks.Load())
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
