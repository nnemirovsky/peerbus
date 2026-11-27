// Package mcptest is a minimal MCP host for tests. It speaks JSON-RPC to a
// stdio MCP server, an adapter of this repository, over whatever carries the
// server's stdin and stdout: pipes to a mode that runs in a goroutine, or the
// stdio of a `peerbus adapter` process.
//
// It is as much of a host as the adapters need, and it behaves like Claude
// Code in the one respect that matters to them: the two steps of the
// handshake are separate calls, so a test decides when the server is told
// notifications/initialized.
//
// Every wait has a deadline, a write to the server included: a server that
// has ended reads nothing, and a write to its pipe would block for ever.
package mcptest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"sync"
	"testing"
	"time"
)

// DefaultTimeout bounds a wait when Options.Timeout is not set.
const DefaultTimeout = 10 * time.Second

// endGrace is how long a request still waits for its answer, and a write for
// its end, once the server has ended: either may have happened just before.
const endGrace = time.Second

// ProtocolVersion is the MCP revision the host asks for.
const ProtocolVersion = "2025-06-18"

// Message is one JSON-RPC message from the server.
type Message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *Error          `json:"error"`
}

// Error is the error member of a JSON-RPC reply.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ToolResult is the decoded result of a tools/call.
type ToolResult struct {
	// IsError says the tool reported a failure in-band.
	IsError bool
	// Text is the text content, the JSON a model reads.
	Text string
	// Data is the structuredContent member.
	Data json.RawMessage
}

// Options configures a Host. The zero value works.
type Options struct {
	// Name names the server in a failure message.
	Name string
	// Timeout bounds every wait. Zero means DefaultTimeout.
	Timeout time.Duration
	// Ended, when set, is closed once the server has ended. A request that
	// is waiting then fails at once instead of running into the timeout.
	Ended <-chan struct{}
	// Detail, when set, returns text to add to a failure message, such as
	// what a server process wrote to stderr.
	Detail func() string
	// OnNote, when set, is called for every notification the server sends,
	// in order, before the next line is read.
	OnNote func(Message)
}

// Host is the test's end of the conversation with one MCP server.
type Host struct {
	t     testing.TB
	stdin io.Writer
	opts  Options

	mu      sync.Mutex
	nextID  int
	waiting map[string]chan Message
}

// New returns a host that writes its requests to stdin, the server's input.
// What the server writes reaches the host through Line or Follow.
func New(t testing.TB, stdin io.Writer, opts Options) *Host {
	if opts.Name == "" {
		opts.Name = "the adapter"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	return &Host{t: t, stdin: stdin, opts: opts, waiting: make(map[string]chan Message)}
}

// detail returns the extra text of a failure message, on a line of its own.
func (h *Host) detail() string {
	if h.opts.Detail == nil {
		return ""
	}
	if d := h.opts.Detail(); d != "" {
		return ":\n" + d
	}
	return ""
}

// Line takes one line the server wrote: a reply goes to the request that
// waits for its id, everything else to Options.OnNote. The reply to a batch,
// an array, is taken member by member.
func (h *Host) Line(line []byte) {
	if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 && trimmed[0] == '[' {
		var members []json.RawMessage
		if err := json.Unmarshal(trimmed, &members); err != nil {
			h.t.Errorf("%s wrote something that is not JSON-RPC: %q", h.opts.Name, line)
			return
		}
		for _, m := range members {
			h.Line(m)
		}
		return
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		h.t.Errorf("%s wrote something that is not JSON-RPC: %q", h.opts.Name, line)
		return
	}
	if len(m.ID) > 0 && m.Method == "" {
		h.mu.Lock()
		ch := h.waiting[string(m.ID)]
		delete(h.waiting, string(m.ID))
		h.mu.Unlock()
		if ch != nil {
			ch <- m
		}
		return
	}
	if h.opts.OnNote != nil {
		h.opts.OnNote(m)
	}
}

// Follow feeds every line of r, the server's output, to Line until r ends.
func (h *Host) Follow(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		h.Line(sc.Bytes())
	}
}

// Send writes one JSON-RPC message to the server. It fails the test when the
// write does not complete in time, which is what happens when the server has
// stopped reading.
func (h *Host) Send(v map[string]any) {
	h.t.Helper()
	h.write(v)
}

// SendBatch writes the messages to the server as one JSON-RPC batch, which
// MCP revision 2025-03-26 has. The replies come as one array; Line takes it
// apart, and a reply nobody waits for is dropped.
func (h *Host) SendBatch(batch ...map[string]any) {
	h.t.Helper()
	h.write(batch)
}

// write is Send for anything that encodes to one JSON-RPC line.
func (h *Host) write(v any) {
	h.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := h.stdin.Write(append(raw, '\n'))
		done <- err
	}()
	fail := func(err error) {
		h.t.Helper()
		if err != nil {
			h.t.Fatalf("write to %s: %v%s", h.opts.Name, err, h.detail())
		}
	}
	select {
	case err := <-done:
		fail(err)
	case <-h.opts.Ended: // a nil channel never fires
		// the write may have gone through just before the server ended
		select {
		case err := <-done:
			fail(err)
		case <-time.After(endGrace):
			h.t.Fatalf("%s has ended and does not read its input any more%s", h.opts.Name, h.detail())
		}
	case <-time.After(h.opts.Timeout):
		h.t.Fatalf("%s does not read its input (it has ended, or it is stuck)%s", h.opts.Name, h.detail())
	}
}

// Notify sends a notification, a message without an id.
func (h *Host) Notify(method string) {
	h.t.Helper()
	h.Send(map[string]any{"jsonrpc": "2.0", "method": method})
}

// Request sends one request and waits for its reply.
func (h *Host) Request(method string, params any) Message {
	h.t.Helper()
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	ch := make(chan Message, 1)
	h.waiting[strconv.Itoa(id)] = ch
	h.mu.Unlock()

	h.Send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	timeout := time.After(h.opts.Timeout)
	select {
	case m := <-ch:
		return m
	case <-h.opts.Ended: // a nil channel never fires
		select {
		case m := <-ch:
			return m
		case <-time.After(endGrace):
		}
		h.t.Fatalf("%s ended before it answered %s%s", h.opts.Name, method, h.detail())
	case <-timeout:
		h.t.Fatalf("%s gave no response to %s%s", h.opts.Name, method, h.detail())
	}
	return Message{}
}

// Initialize sends the initialize request and returns the reply, which must
// not be an error. The server is not told notifications/initialized yet.
func (h *Host) Initialize() Message {
	h.t.Helper()
	res := h.Request("initialize", map[string]any{"protocolVersion": ProtocolVersion})
	if res.Error != nil {
		h.t.Fatalf("%s: initialize: %s", h.opts.Name, res.Error.Message)
	}
	return res
}

// Initialized sends notifications/initialized, which completes the handshake.
// A channel server pushes nothing before it.
func (h *Host) Initialized() {
	h.t.Helper()
	h.Notify("notifications/initialized")
}

// Handshake runs Initialize and then Initialized.
func (h *Host) Handshake() {
	h.t.Helper()
	h.Initialize()
	h.Initialized()
}

// Call calls a tool and returns its result. A JSON-RPC error fails the test;
// a failure the tool reports in-band is a result with IsError set.
func (h *Host) Call(tool string, args any) ToolResult {
	h.t.Helper()
	res := h.Request("tools/call", map[string]any{"name": tool, "arguments": args})
	if res.Error != nil {
		h.t.Fatalf("%s: %s: JSON-RPC error %d %s", h.opts.Name, tool, res.Error.Code, res.Error.Message)
	}
	var out struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		h.t.Fatalf("%s: %s: decode the result: %v", h.opts.Name, tool, err)
	}
	r := ToolResult{IsError: out.IsError, Data: out.Structured}
	if len(out.Content) > 0 {
		r.Text = out.Content[0].Text
	}
	return r
}

// MustCall is Call that fails the test when the tool reports an error.
func (h *Host) MustCall(tool string, args any) ToolResult {
	h.t.Helper()
	r := h.Call(tool, args)
	if r.IsError {
		h.t.Fatalf("%s: %s failed: %s", h.opts.Name, tool, r.Text)
	}
	return r
}
