package mcptest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/mcptest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// bus is a bus that records broadcasts and fails a publish.
type bus struct{ broadcasts chan string }

func (b *bus) Send(context.Context, string, json.RawMessage) error { return nil }

func (b *bus) Broadcast(_ context.Context, body json.RawMessage) error {
	b.broadcasts <- string(body)
	return nil
}

func (b *bus) Publish(context.Context, string, json.RawMessage) error {
	return errors.New("the topic is closed")
}
func (b *bus) Subscribe(context.Context, string, string) error { return nil }
func (b *bus) Unsubscribe(context.Context, string) error       { return nil }

func (b *bus) Topics(context.Context, string) ([]wire.TopicInfo, error) { return nil, nil }

func (b *bus) Peers(context.Context) (string, []wire.PeerInfo, error) {
	return "alice/laptop", nil, nil
}

// serve runs a real MCP server on pipes and returns the host for it, the
// server (for its notifications) and a channel that closes when it has ended.
func serve(t *testing.T, opts mcptest.Options) (*mcptest.Host, *mcp.Server, *bus, func()) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	b := &bus{broadcasts: make(chan string, 4)}
	srv := mcp.NewServer(b, inR, outW)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx)
		_ = outW.Close()
		close(ended)
	}()
	opts.Ended = ended
	h := mcptest.New(t, inW, opts)
	go h.Follow(outR)
	stop := func() {
		cancel()
		<-ended
	}
	t.Cleanup(func() {
		stop()
		_ = inW.Close()
	})
	return h, srv, b, stop
}

// TestHostTalksToAServer: the handshake, a tool call with its structured
// result, a tool that fails in-band, and a notification from the server.
func TestHostTalksToAServer(t *testing.T) {
	notes := make(chan mcptest.Message, 4)
	h, srv, b, _ := serve(t, mcptest.Options{OnNote: func(m mcptest.Message) { notes <- m }})

	res := h.Initialize()
	var init struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(res.Result, &init); err != nil || init.ProtocolVersion != mcptest.ProtocolVersion {
		t.Fatalf("initialize = %s (%v), want protocol version %s", res.Result, err, mcptest.ProtocolVersion)
	}
	select {
	case <-srv.Initialized():
		t.Fatal("Initialize told the server initialized: the two steps must be separate")
	default:
	}
	h.Initialized()
	select {
	case <-srv.Initialized():
	case <-time.After(5 * time.Second):
		t.Fatal("the server never got notifications/initialized")
	}

	r := h.MustCall("bus_peers", map[string]any{})
	var peers struct {
		Self string `json:"self"`
	}
	if err := json.Unmarshal(r.Data, &peers); err != nil || peers.Self != "alice/laptop" {
		t.Fatalf("bus_peers data = %s (%v)", r.Data, err)
	}
	if !strings.Contains(r.Text, `"self":"alice/laptop"`) {
		t.Fatalf("bus_peers text = %q", r.Text)
	}

	h.MustCall("bus_broadcast", map[string]any{"body": "hello"})
	if got := <-b.broadcasts; got != `"hello"` {
		t.Fatalf("the bus got %s", got)
	}

	if r := h.Call("bus_publish", map[string]any{"topic": "t", "body": "x"}); !r.IsError || !strings.Contains(r.Text, "the topic is closed") {
		t.Fatalf("a failing tool = %+v, want an in-band error with its text", r)
	}

	if err := srv.Notify("notifications/test", map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-notes:
		if m.Method != "notifications/test" || !strings.Contains(string(m.Params), `"k":"v"`) {
			t.Fatalf("notification = %+v", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the notification did not reach OnNote")
	}
}

// TestHostSendsABatch: a JSON-RPC batch reaches the server as one line, and
// the array it answers with is taken apart instead of being reported as
// something that is not JSON-RPC.
func TestHostSendsABatch(t *testing.T) {
	h, _, b, _ := serve(t, mcptest.Options{})
	h.Handshake()
	broadcast := func(id, body string) map[string]any {
		return map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": "bus_broadcast", "arguments": map[string]any{"body": body}},
		}
	}
	h.SendBatch(broadcast("b1", "one"), broadcast("b2", "two"))
	for _, want := range []string{`"one"`, `"two"`} {
		select {
		case got := <-b.broadcasts:
			if got != want {
				t.Fatalf("the bus got %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the bus never got %s", want)
		}
	}
	// The reply to the batch is read before the reply to this call is.
	h.MustCall("bus_peers", map[string]any{})
}

// failing is a testing.TB that records the first fatal failure instead of
// failing the test that runs it.
type failing struct {
	testing.TB
	fatal chan string
}

func (f *failing) Helper() {}

func (f *failing) Fatalf(format string, args ...any) {
	select {
	case f.fatal <- fmt.Sprintf(format, args...):
	default:
	}
	runtime.Goexit()
}

func (f *failing) Fatal(...any) { f.Fatalf("fatal") }

// expectFatal runs fn with a host whose failures are recorded and returns the
// failure, which must come.
func expectFatal(t *testing.T, fn func(tb testing.TB)) string {
	t.Helper()
	f := &failing{TB: t, fatal: make(chan string, 1)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(f)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the host kept waiting")
	}
	select {
	case msg := <-f.fatal:
		return msg
	default:
		t.Fatal("the host did not fail")
		return ""
	}
}

// TestHostFailsInsteadOfHanging: a host never waits for ever on a server that
// is gone. A write to a pipe nobody reads, a server that ended and a server
// that stays silent are each a failure with a reason.
func TestHostFailsInsteadOfHanging(t *testing.T) {
	t.Run("nobody reads the input", func(t *testing.T) {
		_, inW := io.Pipe() // no reader: a write blocks
		msg := expectFatal(t, func(tb testing.TB) {
			mcptest.New(tb, inW, mcptest.Options{Timeout: 50 * time.Millisecond}).Notify("notifications/initialized")
		})
		if !strings.Contains(msg, "does not read its input") {
			t.Fatalf("failure = %q", msg)
		}
	})

	t.Run("the server ended and took the request with it", func(t *testing.T) {
		ended := make(chan struct{})
		// the write goes through, as into the buffer of a pipe, and then the
		// server is gone
		w := writerFunc(func(p []byte) (int, error) {
			close(ended)
			return len(p), nil
		})
		msg := expectFatal(t, func(tb testing.TB) {
			mcptest.New(tb, w, mcptest.Options{Ended: ended}).Request("ping", nil)
		})
		if !strings.Contains(msg, "ended before it answered") {
			t.Fatalf("failure = %q", msg)
		}
	})

	t.Run("the server ended and nobody reads its input", func(t *testing.T) {
		ended := make(chan struct{})
		close(ended)
		_, inW := io.Pipe() // no reader: a write blocks
		msg := expectFatal(t, func(tb testing.TB) {
			mcptest.New(tb, inW, mcptest.Options{Ended: ended}).Notify("notifications/initialized")
		})
		if !strings.Contains(msg, "has ended and does not read its input") {
			t.Fatalf("failure = %q", msg)
		}
	})

	t.Run("the server stays silent", func(t *testing.T) {
		msg := expectFatal(t, func(tb testing.TB) {
			mcptest.New(tb, io.Discard, mcptest.Options{Timeout: 50 * time.Millisecond}).Request("ping", nil)
		})
		if !strings.Contains(msg, "gave no response") {
			t.Fatalf("failure = %q", msg)
		}
	})

	t.Run("a JSON-RPC error fails a tool call", func(t *testing.T) {
		msg := expectFatal(t, func(tb testing.TB) {
			w := &answering{line: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown tool"}}`}
			w.host = mcptest.New(tb, w, mcptest.Options{})
			w.host.Call("bus_nope", nil)
		})
		if !strings.Contains(msg, "JSON-RPC error") {
			t.Fatalf("failure = %q", msg)
		}
	})
}

// writerFunc is a function as an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// answering is a server input that answers whatever is written to it with one
// fixed line, after running before (when set).
type answering struct {
	host   *mcptest.Host
	line   string
	before func()
}

func (a *answering) Write(p []byte) (int, error) {
	if a.before != nil {
		a.before()
	}
	go a.host.Line([]byte(a.line))
	return len(p), nil
}

// TestAnswerWrittenJustBeforeTheEnd: a reply that the server wrote right
// before it ended still reaches the request that waits for it.
func TestAnswerWrittenJustBeforeTheEnd(t *testing.T) {
	ended := make(chan struct{})
	w := &answering{line: `{"jsonrpc":"2.0","id":1,"result":{}}`, before: func() { close(ended) }}
	w.host = mcptest.New(t, w, mcptest.Options{Ended: ended})
	if m := w.host.Request("ping", nil); m.Error != nil || string(m.ID) != "1" {
		t.Fatalf("reply = %+v", m)
	}
}
