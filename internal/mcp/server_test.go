package mcp_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/mcp"
)

// ── fake Bus: records what the tools ask for and returns canned data ──

type sentMessage struct {
	to   string
	body string
}

type fakeBus struct {
	mu         sync.Mutex
	self       string
	peers      []string
	inbox      []mcp.InboundMessage
	err        error // returned by every method when set
	sent       []sentMessage
	broadcasts []string
}

func (b *fakeBus) Send(_ context.Context, to string, body json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	b.sent = append(b.sent, sentMessage{to: to, body: string(body)})
	return nil
}

func (b *fakeBus) Broadcast(_ context.Context, body json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	b.broadcasts = append(b.broadcasts, string(body))
	return nil
}

func (b *fakeBus) Peers(context.Context) (string, []string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.self, b.peers, b.err
}

// Drain hands out the inbox once, like a real bus that acks what it returns.
func (b *fakeBus) Drain(context.Context) ([]mcp.InboundMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return nil, b.err
	}
	out := b.inbox
	b.inbox = nil
	return out, nil
}

// ── MCP JSON-RPC client over in-memory pipes driving the real server ──

type mcpHarness struct {
	t      *testing.T
	in     *io.PipeWriter // host -> server stdin
	out    *bufio.Reader  // server stdout -> host
	srv    *mcp.Server
	nextID int
}

// newHarness runs the real mcp.Server over pipes on top of bus and completes
// the initialize handshake.
func newHarness(t *testing.T, bus mcp.Bus, opts ...mcp.ServerOption) *mcpHarness {
	t.Helper()
	h := startHarness(t, bus, opts...)
	h.initialize()
	return h
}

// startHarness runs the server and leaves the handshake to the test.
func startHarness(t *testing.T, bus mcp.Bus, opts ...mcp.ServerOption) *mcpHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := mcp.NewServer(bus, inR, outW, opts...)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx)
	}()

	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		<-serveDone
		_ = outW.Close()
	})
	return &mcpHarness{t: t, in: inW, out: bufio.NewReader(outR), srv: srv}
}

func (h *mcpHarness) send(method string, params any) json.RawMessage {
	h.t.Helper()
	h.nextID++
	id := h.nextID
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, _ := json.Marshal(req)
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("write %s: %v", method, err)
	}
	return h.readResponse()
}

func (h *mcpHarness) notify(method string) {
	h.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("notify %s: %v", method, err)
	}
}

func (h *mcpHarness) readResponse() json.RawMessage {
	h.t.Helper()
	type result struct {
		line []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := h.out.ReadBytes('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil && len(r.line) == 0 {
			h.t.Fatalf("read response: %v", r.err)
		}
		return json.RawMessage(strings.TrimRight(string(r.line), "\r\n"))
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timed out waiting for JSON-RPC response")
		return nil
	}
}

// initializeResult is the part of an initialize reply the tests look at.
type initializeResult struct {
	Result struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
		ServerInfo      struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	} `json:"result"`
	Error *struct{} `json:"error"`
}

func (h *mcpHarness) initialize() initializeResult {
	h.t.Helper()
	resp := h.send("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	var r initializeResult
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("initialize decode: %v (%s)", err, resp)
	}
	if r.Error != nil || r.Result.ServerInfo.Name == "" {
		h.t.Fatalf("initialize failed: %s", resp)
	}
	h.notify("notifications/initialized")
	return r
}

// callTool issues a tools/call and returns the parsed structured result map
// plus isError flag plus any JSON-RPC error object.
func (h *mcpHarness) callTool(name string, args map[string]any) (structured map[string]any, isErr bool, rpcErr map[string]any) {
	h.t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	resp := h.send("tools/call", params)
	var r struct {
		Result struct {
			StructuredContent map[string]any `json:"structuredContent"`
			IsError           bool           `json:"isError"`
		} `json:"result"`
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("tools/call decode: %v (%s)", err, resp)
	}
	return r.Result.StructuredContent, r.Result.IsError, r.Error
}

// toolNames returns the names tools/list advertises.
func (h *mcpHarness) toolNames() map[string]bool {
	h.t.Helper()
	resp := h.send("tools/list", nil)
	var r struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("tools/list decode: %v (%s)", err, resp)
	}
	got := map[string]bool{}
	for _, tl := range r.Result.Tools {
		got[tl.Name] = true
	}
	return got
}

// ── tests ──

// TestInitialize: the initialize reply echoes the protocol version, names
// the server and advertises the tools capability; the channel capability and
// a custom server name appear only when their options are set.
func TestInitialize(t *testing.T) {
	cases := []struct {
		name        string
		opts        []mcp.ServerOption
		wantName    string
		wantChannel bool
	}{
		{name: "defaults", wantName: "peerbus-generic-adapter"},
		{
			name:        "channel server",
			opts:        []mcp.ServerOption{mcp.WithServerName("custom-name"), mcp.WithChannelCapability()},
			wantName:    "custom-name",
			wantChannel: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// newHarness already ran one handshake; a second initialize is
			// answered the same way and is what this test inspects.
			h := newHarness(t, &fakeBus{}, tc.opts...)
			r := h.initialize()
			if r.Result.ProtocolVersion != "2025-06-18" {
				t.Fatalf("protocolVersion = %q, want 2025-06-18", r.Result.ProtocolVersion)
			}
			if r.Result.ServerInfo.Name != tc.wantName {
				t.Fatalf("serverInfo.name = %q, want %q", r.Result.ServerInfo.Name, tc.wantName)
			}
			if _, ok := r.Result.Capabilities["tools"]; !ok {
				t.Fatalf("capabilities = %v, want tools", r.Result.Capabilities)
			}
			var experimental map[string]json.RawMessage
			if raw, ok := r.Result.Capabilities["experimental"]; ok {
				if err := json.Unmarshal(raw, &experimental); err != nil {
					t.Fatalf("experimental decode: %v", err)
				}
			}
			if _, ok := experimental["claude/channel"]; ok != tc.wantChannel {
				t.Fatalf("experimental[claude/channel] present = %v, want %v", ok, tc.wantChannel)
			}
		})
	}
}

// TestToolsList: the four bus.* tools are listed, and bus.drain disappears
// with WithoutDrain.
func TestToolsList(t *testing.T) {
	cases := []struct {
		name string
		opts []mcp.ServerOption
		want []string
		not  []string
	}{
		{name: "with drain", want: []string{"bus.send", "bus.broadcast", "bus.peers", "bus.drain"}},
		{
			name: "without drain",
			opts: []mcp.ServerOption{mcp.WithoutDrain()},
			want: []string{"bus.send", "bus.broadcast", "bus.peers"},
			not:  []string{"bus.drain"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := newHarness(t, &fakeBus{}, tc.opts...).toolNames()
			for _, want := range tc.want {
				if !got[want] {
					t.Fatalf("tools/list missing %q; got %v", want, got)
				}
			}
			for _, not := range tc.not {
				if got[not] {
					t.Fatalf("tools/list must not include %q; got %v", not, got)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("tools/list = %v, want exactly %v", got, tc.want)
			}
		})
	}
}

// TestBusSend: bus.send hands the recipient and the body to the bus and
// reports what it sent.
func TestBusSend(t *testing.T) {
	bus := &fakeBus{self: "sender"}
	h := newHarness(t, bus)
	structured, isErr, rpcErr := h.callTool("bus.send", map[string]any{
		"to":   "rx",
		"body": map[string]any{"hello": "world"},
	})
	if rpcErr != nil || isErr {
		t.Fatalf("bus.send failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if structured["sent"] != true || structured["to"] != "rx" {
		t.Fatalf("bus.send result = %v, want sent=true to=rx", structured)
	}
	if len(bus.sent) != 1 || bus.sent[0] != (sentMessage{to: "rx", body: `{"hello":"world"}`}) {
		t.Fatalf("bus saw %v, want one message to rx with the body", bus.sent)
	}
}

// TestBusBroadcast: bus.broadcast hands the body to the bus.
func TestBusBroadcast(t *testing.T) {
	bus := &fakeBus{self: "caster"}
	h := newHarness(t, bus)
	structured, isErr, rpcErr := h.callTool("bus.broadcast", map[string]any{
		"body": map[string]any{"announce": 1},
	})
	if rpcErr != nil || isErr {
		t.Fatalf("bus.broadcast failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if structured["broadcast"] != true {
		t.Fatalf("bus.broadcast result = %v, want broadcast=true", structured)
	}
	if len(bus.broadcasts) != 1 || bus.broadcasts[0] != `{"announce":1}` {
		t.Fatalf("bus saw %v, want one broadcast with the body", bus.broadcasts)
	}
}

// TestBusPeers: bus.peers returns {self, peers}, and peers is an empty list,
// never null, when the bus knows nobody else.
func TestBusPeers(t *testing.T) {
	cases := []struct {
		name  string
		peers []string
		want  []any
	}{
		{name: "two peers", peers: []string{"other", "third"}, want: []any{"other", "third"}},
		{name: "nobody else", peers: nil, want: []any{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeBus{self: "asker", peers: tc.peers})
			structured, isErr, rpcErr := h.callTool("bus.peers", nil)
			if rpcErr != nil || isErr {
				t.Fatalf("bus.peers failed: rpcErr=%v isErr=%v", rpcErr, isErr)
			}
			if structured["self"] != "asker" {
				t.Fatalf("bus.peers self = %v, want asker", structured["self"])
			}
			got, ok := structured["peers"].([]any)
			if !ok || len(got) != len(tc.want) {
				t.Fatalf("bus.peers peers = %#v, want %v", structured["peers"], tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("bus.peers peers = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestBusDrain: bus.drain returns what the bus has buffered, with id, from,
// source and body, and an empty list, never null, when there is nothing.
func TestBusDrain(t *testing.T) {
	bus := &fakeBus{inbox: []mcp.InboundMessage{
		{ID: "d1", From: "sender", Source: "peer-bus", Body: json.RawMessage(`{"n":1}`)},
		{ID: "d2", From: "other", Source: "peer-bus", Body: json.RawMessage(`"text"`)},
	}}
	h := newHarness(t, bus)

	structured, isErr, rpcErr := h.callTool("bus.drain", nil)
	if rpcErr != nil || isErr {
		t.Fatalf("bus.drain failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	msgs, _ := structured["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("drain returned %d messages, want 2", len(msgs))
	}
	first := msgs[0].(map[string]any)
	if first["id"] != "d1" || first["from"] != "sender" || first["source"] != "peer-bus" {
		t.Fatalf("drained message = %v, want id=d1 from=sender source=peer-bus", first)
	}
	if body, _ := first["body"].(map[string]any); body["n"] != float64(1) {
		t.Fatalf("drained body = %v, want {n:1}", first["body"])
	}
	if second := msgs[1].(map[string]any); second["id"] != "d2" || second["body"] != "text" {
		t.Fatalf("second drained message = %v, want id=d2 body=text", second)
	}

	structured, isErr, rpcErr = h.callTool("bus.drain", nil)
	if rpcErr != nil || isErr {
		t.Fatalf("second bus.drain failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	again, ok := structured["messages"].([]any)
	if !ok || len(again) != 0 {
		t.Fatalf("second drain messages = %#v, want an empty list", structured["messages"])
	}
}

// TestToolRuntimeErrorIsInBand: a bus failure is a normal JSON-RPC reply
// carrying an isError tool result, so the model can react to it, for every
// tool.
func TestToolRuntimeErrorIsInBand(t *testing.T) {
	calls := []struct {
		tool string
		args map[string]any
	}{
		{"bus.send", map[string]any{"to": "rx", "body": map[string]any{"x": 1}}},
		{"bus.broadcast", map[string]any{"body": map[string]any{"x": 1}}},
		{"bus.peers", nil},
		{"bus.drain", nil},
	}
	h := newHarness(t, &fakeBus{err: errors.New("bus is down")})
	for _, c := range calls {
		t.Run(c.tool, func(t *testing.T) {
			resp := h.send("tools/call", map[string]any{"name": c.tool, "arguments": c.args})
			var r struct {
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
					IsError bool `json:"isError"`
				} `json:"result"`
				Error map[string]any `json:"error"`
			}
			if err := json.Unmarshal(resp, &r); err != nil {
				t.Fatalf("decode: %v (%s)", err, resp)
			}
			if r.Error != nil || !r.Result.IsError {
				t.Fatalf("want an isError tool result, got %s", resp)
			}
			if len(r.Result.Content) != 1 || !strings.Contains(r.Result.Content[0].Text, "bus is down") {
				t.Fatalf("tool error content = %v, want the bus error", r.Result.Content)
			}
		})
	}
}

// TestToolErrorCases: missing/invalid args and unknown tool produce the
// right JSON-RPC errors.
func TestToolErrorCases(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "errs"})

	// bus.send missing "to"
	_, _, rpcErr := h.callTool("bus.send", map[string]any{"body": map[string]any{"x": 1}})
	if rpcErr == nil {
		t.Fatalf("bus.send without 'to' must be a JSON-RPC error")
	}
	if code, _ := rpcErr["code"].(float64); int(code) != -32602 {
		t.Fatalf("bus.send missing-arg code = %v, want -32602", rpcErr["code"])
	}

	// bus.send missing "body"
	_, _, rpcErr = h.callTool("bus.send", map[string]any{"to": "x"})
	if rpcErr == nil {
		t.Fatalf("bus.send without 'body' must be a JSON-RPC error")
	}

	// bus.broadcast missing "body"
	_, _, rpcErr = h.callTool("bus.broadcast", map[string]any{})
	if rpcErr == nil {
		t.Fatalf("bus.broadcast without 'body' must be a JSON-RPC error")
	}

	// unknown tool
	_, _, rpcErr = h.callTool("bus.nope", nil)
	if rpcErr == nil {
		t.Fatalf("unknown tool must be a JSON-RPC error")
	}
	if code, _ := rpcErr["code"].(float64); int(code) != -32601 {
		t.Fatalf("unknown tool code = %v, want -32601", rpcErr["code"])
	}

	// unknown JSON-RPC method
	resp := h.send("does/not/exist", nil)
	var r struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(resp, &r)
	if r.Error == nil {
		t.Fatalf("unknown method must error")
	}

	// malformed tools/call params (arguments not an object)
	bad := h.send("tools/call", map[string]any{"name": "bus.peers", "arguments": "not-an-object"})
	var br struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(bad, &br)
	if br.Error == nil {
		t.Fatalf("malformed arguments must be a JSON-RPC error")
	}
}

// TestInitializedChannel: Server.Initialized() is open before the client
// signals initialized and closes exactly when the
// notifications/initialized client message is dispatched. A second
// initialized notification is idempotent (close-of-closed channel would
// panic — sync.Once guards it).
func TestInitializedChannel(t *testing.T) {
	h := startHarness(t, &fakeBus{})

	ch := h.srv.Initialized()
	select {
	case <-ch:
		t.Fatalf("Initialized() closed before notifications/initialized")
	default:
	}

	h.notify("notifications/initialized")
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("Initialized() did not close after notifications/initialized")
	}

	// Same channel handed out on every call.
	if got := h.srv.Initialized(); got != ch {
		t.Fatalf("Initialized() returned a different channel on second call")
	}

	// Idempotent: a second initialized notification must not panic on
	// close-of-closed. Messages are dispatched in order, so the answer to
	// the ping proves the notification before it was processed.
	h.notify("initialized")
	_ = h.send("ping", nil)
}

// TestInitializedChannelLateSubscriber: Initialized() called AFTER the
// client has already signalled initialized must return an already-closed
// channel rather than block forever. (Important for an adapter that asks
// only after the handshake.)
func TestInitializedChannelLateSubscriber(t *testing.T) {
	h := startHarness(t, &fakeBus{})

	h.notify("notifications/initialized")
	// Messages are dispatched in order, so the answer to the ping proves the
	// notification was processed before anyone asked for the channel.
	_ = h.send("ping", nil)

	select {
	case <-h.srv.Initialized():
	default:
		t.Fatalf("late Initialized() did not return an already-closed channel")
	}
}

// TestServeReturnsPromptlyOnCtxCancelWithIdleStdin: readMessage blocks on
// stdin and is not ctx-aware, so Serve must not sit in it after ctx is
// cancelled: a SIGTERM with stdin held open would hang the adapter until
// SIGKILL. Serve must return promptly when ctx is cancelled even with a
// blocked, idle input.
func TestServeReturnsPromptlyOnCtxCancelWithIdleStdin(t *testing.T) {
	// An io.Pipe reader with NO writer blocks readMessage indefinitely —
	// exactly the idle-stdin condition. *io.PipeReader is an io.Closer, so
	// Serve's closeInput unblocks it on cancel (mirrors os.Stdin).
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })

	srv := mcp.NewServer(&fakeBus{}, pr, io.Discard)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()

	// Let Serve get firmly blocked inside readMessage, then cancel.
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) {
			t.Fatalf("Serve returned %v, want a context-cancelled error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did NOT return within 3s of ctx cancel — adapter shutdown hang regressed")
	}
}
