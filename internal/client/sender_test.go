package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

// dropFirstReply lets the first request to path reach the broker and then
// loses the reply, the way a network does after the broker committed.
type dropFirstReply struct {
	next    http.RoundTripper
	path    string
	dropped atomic.Bool
	calls   atomic.Int32
}

func (d *dropFirstReply) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != d.path {
		return d.next.RoundTrip(req)
	}
	d.calls.Add(1)
	resp, err := d.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if d.dropped.CompareAndSwap(false, true) {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return nil, errors.New("connection reset by peer")
	}
	return resp, nil
}

// countCalls counts the requests to path.
type countCalls struct {
	next  http.RoundTripper
	path  string
	calls atomic.Int32
}

func (c *countCalls) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == c.path {
		c.calls.Add(1)
	}
	return c.next.RoundTrip(req)
}

// pairOfSessions makes alice's session "laptop" and bob's "desk", with alice
// reading the topic.
func pairOfSessions(t *testing.T, b *brokertest.Broker, topic string) (alice, bob *client.Client) {
	t.Helper()
	ctx := testContext(t)
	alice, bob = loginClient(b, "alice"), loginClient(b, "bob")
	if _, err := alice.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "laptop"}); err != nil {
		t.Fatalf("ensure laptop: %v", err)
	}
	if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
		t.Fatalf("ensure desk: %v", err)
	}
	if topic != "" {
		if _, err := alice.Subscribe(ctx, wire.SubscribeRequest{Session: "laptop", Topic: topic}); err != nil {
			t.Fatalf("subscribe: %v", err)
		}
	}
	return alice, bob
}

func pullAll(t *testing.T, c *client.Client, session string) []wire.Message {
	t.Helper()
	reply, err := c.Pull(testContext(t), wire.PullRequest{Session: session})
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	return reply.Messages
}

// TestSenderPaths sends signed and unsigned messages and checks what the
// receiver gets: both go through the payload form, and the signed one
// verifies.
func TestSenderPaths(t *testing.T) {
	const topic = "conflict/widgets/12+15"
	signer, err := trust.NewHMACSigner(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := trust.NewHMACVerifier(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		signer trust.Signer
		tier   trust.Tier
	}{
		{"unsigned", nil, trust.TierAttested},
		{"signed", signer, trust.TierSigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			alice, bob := pairOfSessions(t, b, topic)
			s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: tc.signer}

			reply, err := s.Send(testContext(t), wire.KindTopic, topic, json.RawMessage(`{"text":"hello <b>"}`))
			if err != nil {
				t.Fatalf("Send: %v", err)
			}
			if reply.Seq != 1 || reply.Log.Name != topic {
				t.Errorf("reply = %+v", reply)
			}
			msgs := pullAll(t, alice, "laptop")
			if len(msgs) != 1 {
				t.Fatalf("pulled %d messages, want 1", len(msgs))
			}
			if (msgs[0].Sig == nil) != (tc.signer == nil) {
				t.Errorf("sig = %+v with signer %v", msgs[0].Sig, tc.signer)
			}
			res := trust.Classify(msgs[0], "alice/laptop", verifier)
			if res.Tier != tc.tier {
				t.Errorf("tier = %s (%s), want %s", res.Tier, res.Note, tc.tier)
			}
			if res.Payload.From != "bob/desk" || res.Payload.Source != wire.DefaultSource {
				t.Errorf("payload = %+v", res.Payload)
			}
			if string(res.Payload.Body) != `{"text":"hello <b>"}` {
				t.Errorf("body = %s, want it verbatim", res.Payload.Body)
			}
		})
	}
}

// TestSenderLostReply drops the reply of the first send after the broker
// committed it: the retry carries the same bytes, so there is one message
// with the original seq, on the signed and the unsigned path.
func TestSenderLostReply(t *testing.T) {
	const topic = "conflict/widgets/12+15"
	signer, err := trust.NewHMACSigner(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		signer trust.Signer
	}{{"unsigned", nil}, {"signed", signer}} {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			alice, bob := pairOfSessions(t, b, topic)
			drop := &dropFirstReply{next: http.DefaultTransport, path: wire.PathSend}
			bob.HTTP = &http.Client{Transport: drop}
			s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: tc.signer, RetryDelay: time.Millisecond}

			reply, err := s.Send(testContext(t), wire.KindTopic, topic, json.RawMessage(`"once"`))
			if err != nil {
				t.Fatalf("Send: %v", err)
			}
			if drop.calls.Load() != 2 {
				t.Errorf("requests = %d, want 2 (one lost, one retry)", drop.calls.Load())
			}
			if reply.Seq != 1 {
				t.Errorf("seq = %d, want the original 1", reply.Seq)
			}
			if msgs := pullAll(t, alice, "laptop"); len(msgs) != 1 || msgs[0].Seq != 1 {
				t.Errorf("messages = %d, want exactly one with seq 1", len(msgs))
			}
		})
	}
}

// TestSenderRateLimited returns rate_limited at once, without a retry.
func TestSenderRateLimited(t *testing.T) {
	const topic = "conflict/widgets/12+15"
	b := brokertest.New(t, brokertest.WithConfig(func(c *broker.Config) {
		c.RateLimit, c.RateWindow = 1, time.Hour
	}))
	_, bob := pairOfSessions(t, b, topic)
	count := &countCalls{next: http.DefaultTransport, path: wire.PathSend}
	bob.HTTP = &http.Client{Transport: count}
	s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", RetryDelay: time.Millisecond}

	if _, err := s.Send(testContext(t), wire.KindTopic, topic, json.RawMessage(`1`)); err != nil {
		t.Fatalf("first Send: %v", err)
	}
	_, err := s.Send(testContext(t), wire.KindTopic, topic, json.RawMessage(`2`))
	we := asError(t, err, wire.CodeRateLimited)
	if we.RetryAfterSeconds <= 0 {
		t.Errorf("retry_after_seconds = %d", we.RetryAfterSeconds)
	}
	if got := count.calls.Load(); got != 2 {
		t.Errorf("requests = %d, want 2 (no retry of the limited send)", got)
	}
}

// TestSenderRetries uses a scripted server: 5xx replies are retried with the
// same bytes up to three times, a 4xx is not retried.
func TestSenderRetries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failures  int
		status    int
		wantCalls int
		wantErr   bool
	}{
		{"two failures then success", 2, http.StatusBadGateway, 3, false},
		{"three failures then success", 3, http.StatusInternalServerError, 4, false},
		{"gives up after three retries", 100, http.StatusInternalServerError, 4, true},
		{"client error is final", 100, http.StatusConflict, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var bodies []wire.SendRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req wire.SendRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode: %v", err)
				}
				mu.Lock()
				bodies = append(bodies, req)
				n := len(bodies)
				mu.Unlock()
				if n <= tc.failures {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_ = json.NewEncoder(w).Encode(wire.ErrorReply{Error: wire.Internal("boom")})
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(wire.SendReply{ID: "x", Seq: 1})
			}))
			t.Cleanup(srv.Close)

			s := &client.Sender{Client: client.New(srv.URL, "t"), Session: "desk", Peer: "bob/desk", RetryDelay: time.Millisecond}
			_, err := s.Send(testContext(t), wire.KindBroadcast, wire.BroadcastTo, nil)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(bodies) != tc.wantCalls {
				t.Fatalf("requests = %d, want %d", len(bodies), tc.wantCalls)
			}
			for i, req := range bodies {
				if req.Payload == "" || req.Payload != bodies[0].Payload || req.Message != nil {
					t.Errorf("request %d did not repeat the payload form: %+v", i, req)
				}
			}
		})
	}
}

// TestSenderRetryPauseIsJittered: the pause before a retry is not the same
// for every sender. Without jitter every sender that failed when a broker
// restarted comes back at the same moment. A pause that is not jittered is
// never shorter than RetryDelay, so one that is proves the jitter.
func TestSenderRetryPauseIsJittered(t *testing.T) {
	const delay = 200 * time.Millisecond
	var mu sync.Mutex
	var arrived []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		arrived = append(arrived, time.Now())
		first := len(arrived)%2 == 1
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if first {
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(wire.ErrorReply{Error: wire.Internal("boom")})
			return
		}
		_ = json.NewEncoder(w).Encode(wire.SendReply{ID: "x", Seq: 1})
	}))
	t.Cleanup(srv.Close)

	s := &client.Sender{Client: client.New(srv.URL, "t"), Session: "desk", Peer: "bob/desk", RetryDelay: delay}
	var pauses []time.Duration
	for range 20 {
		if _, err := s.Send(testContext(t), wire.KindBroadcast, wire.BroadcastTo, nil); err != nil {
			t.Fatalf("Send: %v", err)
		}
		mu.Lock()
		pause := arrived[len(arrived)-1].Sub(arrived[len(arrived)-2])
		mu.Unlock()
		if pause < delay/2 {
			t.Fatalf("the retry came after %v, sooner than half of RetryDelay (%v)", pause, delay)
		}
		if pause < delay {
			return
		}
		pauses = append(pauses, pause)
	}
	t.Fatalf("no retry came sooner than RetryDelay (%v): the pause is not jittered: %v", delay, pauses)
}

// TestSenderStopsOnCancel does not retry once the context is done.
func TestSenderStopsOnCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	ctx := testContext(t)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	s := &client.Sender{Client: client.New(srv.URL, "t"), Session: "desk", Peer: "bob/desk", RetryDelay: time.Hour}
	if _, err := s.Send(ctx, wire.KindBroadcast, wire.BroadcastTo, nil); err == nil {
		t.Fatal("Send with a cancelled context succeeded")
	}
}

// TestSenderRejectsBadInput fails before any request for a payload the wire
// would refuse.
func TestSenderRejectsBadInput(t *testing.T) {
	count := &countCalls{next: http.DefaultTransport, path: wire.PathSend}
	c := client.New("http://127.0.0.1:1", "t")
	c.HTTP = &http.Client{Transport: count}
	s := &client.Sender{Client: c, Session: "desk", Peer: "bob/desk"}
	if _, err := s.Send(testContext(t), wire.KindTopic, "bad topic name", nil); err == nil {
		t.Fatal("Send accepted a malformed topic")
	}
	if count.calls.Load() != 0 {
		t.Errorf("a request was made for an invalid payload")
	}
}
