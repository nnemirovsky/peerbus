package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// testTimeout bounds every wait of these tests.
const testTimeout = 10 * time.Second

// testSecret is an HMAC secret of more than the minimum length, and
// otherSecret another one.
var (
	testSecret  = strings.Repeat("shared-secret-", 3)
	otherSecret = strings.Repeat("another-secret-", 3)
)

// cfgFor returns the configuration of an adapter for login on b, with a
// logger that goes to the test log.
func cfgFor(t testing.TB, b *brokertest.Broker, login, session string) Config {
	t.Helper()
	return Config{
		Client:  client.New(b.URL(), b.Token(login)),
		Session: session,
		Login:   login,
		Log:     slog.New(slog.NewTextHandler(testWriter{t}, nil)),
	}
}

// withSecret adds the HMAC signer and verifier of testSecret to cfg.
func withSecret(t testing.TB, cfg Config, secret string) Config {
	t.Helper()
	s, err := trust.NewHMACSigner([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	v, err := trust.NewHMACVerifier([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Signer, cfg.Verifiers = s, []trust.Verifier{v}
	return cfg
}

// testWriter sends the lines of a logger to the test log.
type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// rpcMessage is one JSON-RPC message from the adapter.
type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// host is a fake MCP host: it speaks JSON-RPC over pipes to a mode running in
// a goroutine, and collects the notifications the mode pushes.
type host struct {
	t      testing.TB
	stdin  *io.PipeWriter
	cancel context.CancelFunc
	done   chan error
	once   sync.Once

	mu      sync.Mutex
	nextID  int
	waiting map[string]chan rpcMessage
	notes   chan rpcMessage
}

// startHost builds the mode for cfg through newMode, runs it against pipes and
// returns the host that drives it. The mode is stopped when the test ends.
func startHost(t testing.TB, newMode Constructor, cfg Config) *host {
	t.Helper()
	return startHostWith(t, newMode, cfg, nil)
}

// startHostWith is startHost with wrapOut applied to the writer the mode
// writes to, so a test can make the writes fail.
func startHostWith(t testing.TB, newMode Constructor, cfg Config, wrapOut func(io.Writer) io.Writer) *host {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg.Stdin, cfg.Stdout = inR, outW
	if wrapOut != nil {
		cfg.Stdout = wrapOut(outW)
	}
	mode, err := newMode(cfg)
	if err != nil {
		t.Fatalf("build the mode: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &host{
		t: t, stdin: inW, cancel: cancel, done: make(chan error, 1),
		waiting: make(map[string]chan rpcMessage), notes: make(chan rpcMessage, 256),
	}
	go func() {
		h.done <- mode.Run(ctx)
		_ = outW.Close()
	}()
	go h.read(outR)
	t.Cleanup(h.stop)
	return h
}

// read dispatches what the adapter writes: responses to the caller waiting
// for the id, everything else to the notification queue.
func (h *host) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var m rpcMessage
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			h.t.Errorf("the adapter wrote something that is not JSON: %q", sc.Text())
			continue
		}
		if len(m.ID) > 0 && m.Method == "" {
			h.mu.Lock()
			ch := h.waiting[string(m.ID)]
			delete(h.waiting, string(m.ID))
			h.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		h.notes <- m
	}
}

// request sends one request and waits for its response.
func (h *host) request(method string, params any) rpcMessage {
	h.t.Helper()
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	ch := make(chan rpcMessage, 1)
	key, _ := json.Marshal(id)
	h.waiting[string(key)] = ch
	h.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if _, err := h.stdin.Write(append(req, '\n')); err != nil {
		h.t.Fatalf("write %s: %v", method, err)
	}
	select {
	case m := <-ch:
		return m
	case <-time.After(testTimeout):
		h.t.Fatalf("no response to %s", method)
		return rpcMessage{}
	}
}

// notify sends a notification of the host.
func (h *host) notify(method string) {
	h.t.Helper()
	req, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := h.stdin.Write(append(req, '\n')); err != nil {
		h.t.Fatalf("write %s: %v", method, err)
	}
}

// handshake runs initialize and notifications/initialized.
func (h *host) handshake() {
	h.t.Helper()
	res := h.request("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if res.Error != nil {
		h.t.Fatalf("initialize: %s", res.Error.Message)
	}
	h.notify("notifications/initialized")
}

// toolResult is the decoded result of a tools/call.
type toolResult struct {
	IsError bool
	Text    string
	Data    json.RawMessage
}

// call calls a tool and decodes the result.
func (h *host) call(tool string, args any) toolResult {
	h.t.Helper()
	res := h.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if res.Error != nil {
		h.t.Fatalf("%s: JSON-RPC error %d %s", tool, res.Error.Code, res.Error.Message)
	}
	var out struct {
		IsError    bool                    `json:"isError"`
		Content    []struct{ Text string } `json:"content"`
		Structured json.RawMessage         `json:"structuredContent"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		h.t.Fatalf("%s: decode the result: %v", tool, err)
	}
	r := toolResult{IsError: out.IsError, Data: out.Structured}
	if len(out.Content) > 0 {
		r.Text = out.Content[0].Text
	}
	return r
}

// mustCall is call that fails the test on a tool error.
func (h *host) mustCall(tool string, args any) toolResult {
	h.t.Helper()
	r := h.call(tool, args)
	if r.IsError {
		h.t.Fatalf("%s failed: %s", tool, r.Text)
	}
	return r
}

// drained is one message of a bus_drain result, as much of it as the tests
// look at.
type drained struct {
	ID       string          `json:"id"`
	From     string          `json:"from"`
	Kind     string          `json:"kind"`
	Topic    string          `json:"topic"`
	Tier     string          `json:"tier"`
	TierNote string          `json:"tier_note"`
	Body     json.RawMessage `json:"body"`
	Text     string          `json:"text"`
}

// drain calls bus_drain and returns the messages.
func (h *host) drain() []drained {
	h.t.Helper()
	r := h.mustCall("bus_drain", map[string]any{})
	var out struct{ Messages []drained }
	if err := json.Unmarshal(r.Data, &out); err != nil {
		h.t.Fatalf("decode the drain: %v", err)
	}
	return out.Messages
}

// stop cancels the mode and waits for Run to return. It is safe to call more
// than once.
func (h *host) stop() {
	h.once.Do(func() {
		h.cancel()
		_ = h.stdin.Close()
		select {
		case err := <-h.done:
			h.done <- err
		case <-time.After(testTimeout):
			h.t.Error("the adapter did not stop")
		}
	})
}

// closeStdin ends the host's side of the pipe, as a host that exits does, and
// returns what Run returned.
func (h *host) closeStdin() error {
	h.t.Helper()
	_ = h.stdin.Close()
	select {
	case err := <-h.done:
		h.done <- err
		return err
	case <-time.After(testTimeout):
		h.t.Fatal("Run did not return after stdin closed")
		return nil
	}
}

// sendAs sends a message of any kind as a session of login, creating the
// session when it does not exist.
func sendAs(t testing.TB, b *brokertest.Broker, login, session string, kind wire.Kind, to string, body any, signer trust.Signer) wire.SendReply {
	t.Helper()
	c := client.New(b.URL(), b.Token(login))
	ctx := context.Background()
	if _, err := c.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: session}); err != nil {
		t.Fatalf("ensure the session of %s: %v", login, err)
	}
	raw, _ := json.Marshal(body)
	s := &client.Sender{Client: c, Session: session, Peer: wire.PeerName(login, session), Signer: signer}
	reply, err := s.Send(ctx, kind, to, raw)
	if err != nil {
		t.Fatalf("send to %s: %v", to, err)
	}
	return reply
}

// post sends a topic message as a session of login.
func post(t testing.TB, b *brokertest.Broker, login, session, topic string, body any) wire.SendReply {
	t.Helper()
	return sendAs(t, b, login, session, wire.KindTopic, topic, body, nil)
}

// brokenAcks is a proxy in front of a test broker that fails the ack calls
// while fail is set, and passes everything else through.
type brokenAcks struct {
	srv  *httptest.Server
	fail atomic.Bool
}

// newBrokenAcks starts the proxy for b; it stops with the test.
func newBrokenAcks(t testing.TB, b *brokertest.Broker) *brokenAcks {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	p := &brokenAcks{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.fail.Load() && r.URL.Path == wire.PathAck {
			http.Error(w, "ack refused by the test", http.StatusBadGateway)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// cursorOf returns the cursor of the session's subscription to a log.
func cursorOf(t testing.TB, b *brokertest.Broker, login, session string, log wire.LogRef) int64 {
	t.Helper()
	c := client.New(b.URL(), b.Token(login))
	reply, err := c.Subscriptions(context.Background(), wire.SessionRequest{Session: session})
	if err != nil {
		t.Fatalf("subscriptions: %v", err)
	}
	for _, s := range reply.Subscriptions {
		if s.Log == log {
			return s.Cursor
		}
	}
	t.Fatalf("no subscription to %v", log)
	return 0
}

// newSigner returns an HMAC signer for secret.
func newSigner(secret string) (trust.Signer, error) {
	return trust.NewHMACSigner([]byte(secret))
}
