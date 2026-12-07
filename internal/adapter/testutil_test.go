package adapter

import (
	"bufio"
	"bytes"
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
	"github.com/nnemirovsky/peerbus/internal/mcptest"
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
		Logger:  slog.New(slog.NewTextHandler(testWriter{t}, nil)),
	}
}

// ccCfgFor is cfgFor for a cc adapter with push on, the mode of every cc test
// that is not about the mode.
func ccCfgFor(t testing.TB, b *brokertest.Broker, login, session string) Config {
	t.Helper()
	cfg := cfgFor(t, b, login, session)
	cfg.Push = true
	// a held log is read again soon, not after the real minute of the
	// default
	cfg.HeldPause = 20 * time.Millisecond
	return cfg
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

// logTo returns a logger that writes to w.
func logTo(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// testWriter sends the lines of a logger to the test log.
type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// host is a fake MCP host: it speaks JSON-RPC over pipes to a mode running in
// a goroutine, and collects the notifications the mode pushes.
type host struct {
	*mcptest.Host
	t      testing.TB
	stdin  *io.PipeWriter
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	notes  chan mcptest.Message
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
	h := &host{t: t, stdin: inW, cancel: cancel, done: make(chan error, 1), notes: make(chan mcptest.Message, 256)}
	ended := make(chan struct{})
	h.Host = mcptest.New(t, inW, mcptest.Options{
		Timeout: testTimeout,
		Ended:   ended,
		OnNote:  func(m mcptest.Message) { h.notes <- m },
	})
	go func() {
		h.done <- mode.Run(ctx)
		close(ended)
		_ = outW.Close()
	}()
	go h.Follow(outR)
	t.Cleanup(h.stop)
	return h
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
	KeyFP    string          `json:"key_fp"`
	Body     json.RawMessage `json:"body"`
	Text     string          `json:"text"`
}

// drain calls bus_drain and returns the messages.
func (h *host) drain() []drained {
	h.t.Helper()
	msgs, _ := h.drainMore()
	return msgs
}

// drainMore calls bus_drain and returns the messages and whether the adapter
// says more are waiting.
func (h *host) drainMore() ([]drained, bool) {
	h.t.Helper()
	return h.drainLimit(0)
}

// drainLimit is drainMore with the host's limit; 0 passes none.
func (h *host) drainLimit(limit int) ([]drained, bool) {
	h.t.Helper()
	args := map[string]any{}
	if limit != 0 {
		args["limit"] = limit
	}
	r := h.MustCall("bus_drain", args)
	var out struct {
		Messages []drained
		More     *bool
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		h.t.Fatalf("decode the drain: %v", err)
	}
	if out.More == nil {
		h.t.Fatalf("the drain result has no more member: %s", r.Data)
	}
	return out.Messages, *out.More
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

// faultProxy is a proxy in front of a test broker that answers a request with
// 502 when fail says so, and passes everything else through.
type faultProxy struct {
	srv *httptest.Server
}

// newFaultProxy starts the proxy for b; it stops with the test.
func newFaultProxy(t testing.TB, b *brokertest.Broker, fail func(r *http.Request) bool) *faultProxy {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	p := &faultProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail(r) {
			http.Error(w, "refused by the test", http.StatusBadGateway)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// brokenAcks is a faultProxy that fails the ack calls while fail is set.
type brokenAcks struct {
	*faultProxy
	fail atomic.Bool
}

// newBrokenAcks starts the proxy for b; it stops with the test.
func newBrokenAcks(t testing.TB, b *brokertest.Broker) *brokenAcks {
	t.Helper()
	p := &brokenAcks{}
	p.faultProxy = newFaultProxy(t, b, func(r *http.Request) bool {
		return p.fail.Load() && r.URL.Path == wire.PathAck
	})
	return p
}

// replayProxy is a proxy in front of a test broker that plays a broker which
// replays direct messages into a session they were not sent to: in every
// record it hands out (a pull reply, a message event of a stream) it rewrites
// the peer name from to the name to. The record that arrives is consistent in
// itself (payload, log and attestation agree); only its recipient is somebody
// else. The acks the adapter sends are recorded.
type replayProxy struct {
	srv *httptest.Server

	mu   sync.Mutex
	seen []wire.AckEntry
}

// newReplayProxy starts the proxy for b; it stops with the test.
func newReplayProxy(t testing.TB, b *brokertest.Broker, from, to string) *replayProxy {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	p := &replayProxy{}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1 // a stream is passed on event by event
	proxy.ModifyResponse = func(resp *http.Response) error {
		switch resp.Request.URL.Path {
		case wire.PathPull, wire.PathStream:
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
			resp.Body = &rewritingBody{src: bufio.NewReader(resp.Body), closer: resp.Body, from: []byte(from), to: []byte(to)}
		}
		return nil
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.PathAck {
			body, _ := io.ReadAll(r.Body)
			var req wire.AckRequest
			if json.Unmarshal(body, &req) == nil {
				p.mu.Lock()
				p.seen = append(p.seen, req.Acks...)
				p.mu.Unlock()
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// acks returns every ack entry the adapter has sent.
func (p *replayProxy) acks() []wire.AckEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]wire.AckEntry(nil), p.seen...)
}

// acked reports whether an ack for log was sent.
func (p *replayProxy) acked(log wire.LogRef) bool {
	for _, e := range p.acks() {
		if e.Log == log {
			return true
		}
	}
	return false
}

// rewritingBody passes a body on line by line and, in the lines that hold a
// record, replaces from by to.
type rewritingBody struct {
	src      *bufio.Reader
	closer   io.Closer
	from, to []byte
	pending  []byte
}

func (b *rewritingBody) Read(p []byte) (int, error) {
	if len(b.pending) == 0 {
		line, err := b.src.ReadBytes('\n')
		if len(line) == 0 {
			return 0, err
		}
		if bytes.Contains(line, []byte(`"payload"`)) {
			line = bytes.ReplaceAll(line, b.from, b.to)
		}
		b.pending = line
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

func (b *rewritingBody) Close() error { return b.closer.Close() }

// newSigner returns an HMAC signer for secret.
func newSigner(secret string) (trust.Signer, error) {
	return trust.NewHMACSigner([]byte(secret))
}
