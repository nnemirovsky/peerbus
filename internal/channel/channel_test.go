package channel_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/channel"
)

// ── fake OutboundBus: records what the tools ask for ──

type sentMessage struct {
	to   string
	body string
}

type fakeBus struct {
	mu         sync.Mutex
	self       string
	peers      []string
	sent       []sentMessage
	broadcasts []string
}

func (b *fakeBus) Send(_ context.Context, to string, body json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, sentMessage{to: to, body: string(body)})
	return nil
}

func (b *fakeBus) Broadcast(_ context.Context, body json.RawMessage) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.broadcasts = append(b.broadcasts, string(body))
	return nil
}

func (b *fakeBus) Peers(context.Context) (string, []string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.self, b.peers, nil
}

// ── harness: real channel.Server over pipes on top of a fake bus ──

type harness struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *bufio.Reader
	frames chan json.RawMessage // single reader goroutine -> here
	srv    *channel.Server
	nextID int
}

// newHarness starts the server and completes the initialize handshake.
func newHarness(t *testing.T, bus channel.OutboundBus) *harness {
	t.Helper()
	h := startHarness(t, bus)
	h.initialize()
	return h
}

// startHarness starts the server and leaves the handshake to the test.
func startHarness(t *testing.T, bus channel.OutboundBus) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := channel.NewServer(bus, inR, outW)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx)
	}()

	h := &harness{t: t, in: inW, out: bufio.NewReader(outR), frames: make(chan json.RawMessage, 16), srv: srv}

	// SINGLE stdout reader goroutine. Two ad-hoc reader goroutines on one
	// bufio.Reader race and steal each other's frames; funnel every frame
	// through one channel instead so readFrame just selects.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			line, err := h.out.ReadBytes('\n')
			if len(line) > 0 {
				h.frames <- json.RawMessage(strings.TrimRight(string(line), "\r\n"))
			}
			if err != nil {
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		<-serveDone
		_ = outW.Close()
		<-readerDone
	})
	return h
}

func (h *harness) sendReq(method string, params any) json.RawMessage {
	h.t.Helper()
	h.nextID++
	req := map[string]any{"jsonrpc": "2.0", "id": h.nextID, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, _ := json.Marshal(req)
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("write %s: %v", method, err)
	}
	return h.readFrame()
}

func (h *harness) notify(method string) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("notify %s: %v", method, err)
	}
}

// readFrame returns the next newline-delimited JSON-RPC frame off stdout (a
// response OR a server->client notification), failing on timeout.
func (h *harness) readFrame() json.RawMessage {
	h.t.Helper()
	select {
	case f := <-h.frames:
		return f
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timed out waiting for a JSON-RPC frame")
		return nil
	}
}

func (h *harness) initialize() {
	h.t.Helper()
	resp := h.sendReq("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	var r struct {
		Result struct {
			Capabilities struct {
				Experimental map[string]json.RawMessage `json:"experimental"`
				Tools        json.RawMessage            `json:"tools"`
			} `json:"capabilities"`
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
		Error *json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("initialize decode: %v (%s)", err, resp)
	}
	if r.Error != nil {
		h.t.Fatalf("initialize error: %s", resp)
	}
	if _, ok := r.Result.Capabilities.Experimental["claude/channel"]; !ok {
		h.t.Fatalf("initialize result missing experimental[claude/channel]: %s", resp)
	}
	if len(r.Result.Capabilities.Tools) == 0 {
		h.t.Fatalf("initialize result missing tools capability: %s", resp)
	}
	if r.Result.ServerInfo.Name != "peerbus-cc-adapter" {
		h.t.Fatalf("serverInfo.name = %q, want peerbus-cc-adapter", r.Result.ServerInfo.Name)
	}
	h.notify("notifications/initialized")
}

func (h *harness) callTool(name string, args map[string]any) (structured map[string]any, isErr bool, rpcErr map[string]any) {
	h.t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	resp := h.sendReq("tools/call", params)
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

// pushFrame is the decoded shape of a notifications/claude/channel frame.
type pushFrame struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Content string            `json:"content"`
		Meta    map[string]string `json:"meta"`
	} `json:"params"`
}

// ── tests ──

// TestInitializeAdvertisesChannelCapability: the initialize result advertises
// experimental["claude/channel"]={} AND tools, with the cc serverInfo name.
// (asserted inside harness.initialize)
func TestInitializeAdvertisesChannelCapability(t *testing.T) {
	_ = newHarness(t, &fakeBus{self: "cc-init"})
}

// TestInitializedSignal: Initialized() stays open until the client sends
// notifications/initialized and is closed after it. A push before that point
// would be dropped by Claude Code, so the adapter waits on this channel.
func TestInitializedSignal(t *testing.T) {
	h := startHarness(t, &fakeBus{self: "cc-gate"})
	_ = h.sendReq("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	select {
	case <-h.srv.Initialized():
		t.Fatalf("Initialized() closed before notifications/initialized")
	default:
	}
	h.notify("notifications/initialized")
	select {
	case <-h.srv.Initialized():
	case <-time.After(5 * time.Second):
		t.Fatalf("Initialized() did not close after notifications/initialized")
	}
}

// TestToolsListNoDrain: cc advertises bus.send/broadcast/peers and NOT
// bus.drain (it is push-driven, not host-drained).
func TestToolsListNoDrain(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "cc-tools"})
	resp := h.sendReq("tools/list", nil)
	var r struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := map[string]bool{}
	for _, tl := range r.Result.Tools {
		got[tl.Name] = true
	}
	for _, want := range []string{"bus.send", "bus.broadcast", "bus.peers"} {
		if !got[want] {
			t.Fatalf("tools/list missing %q; got %v", want, got)
		}
	}
	if got["bus.drain"] {
		t.Fatalf("cc must NOT advertise bus.drain; got %v", got)
	}
}

// TestNotificationMapping: one delivery becomes exactly one
// notifications/claude/channel push with the right content and meta
// (from/source/msg_id/kind), and a second delivery pushes again.
func TestNotificationMapping(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "cc-rx"})

	h.srv.Deliver(channel.Inbound{
		ID: "msg-1", From: "tx", Source: "peer-bus", Kind: "msg",
		Body: json.RawMessage(`"hello from tx"`),
	})
	frame := h.readFrame()
	var pf pushFrame
	if err := json.Unmarshal(frame, &pf); err != nil {
		t.Fatalf("push decode: %v (%s)", err, frame)
	}
	if pf.ID != nil {
		t.Fatalf("push must be a notification (no id); got %s", frame)
	}
	if pf.Method != "notifications/claude/channel" {
		t.Fatalf("method = %q, want notifications/claude/channel", pf.Method)
	}
	// Single-line content: `📨 <kind> from <from>: "<body>"`. The body is a
	// JSON string, so decodeBody unwraps it to that text.
	if want := "\U0001F4E8 msg from tx: \"hello from tx\""; pf.Params.Content != want {
		t.Fatalf("content = %q, want %q", pf.Params.Content, want)
	}
	wantMeta := map[string]string{"from": "tx", "source": "peer-bus", "msg_id": "msg-1", "kind": "msg"}
	if len(pf.Params.Meta) != len(wantMeta) {
		t.Fatalf("meta = %v, want %v", pf.Params.Meta, wantMeta)
	}
	for k, want := range wantMeta {
		if pf.Params.Meta[k] != want {
			t.Fatalf("meta.%s = %q, want %q", k, pf.Params.Meta[k], want)
		}
	}

	h.srv.Deliver(channel.Inbound{
		ID: "msg-2", From: "tx", Source: "peer-bus", Kind: "msg",
		Body: json.RawMessage(`"second"`),
	})
	frame2 := h.readFrame()
	var pf2 pushFrame
	if err := json.Unmarshal(frame2, &pf2); err != nil {
		t.Fatalf("push2 decode: %v (%s)", err, frame2)
	}
	if !strings.Contains(pf2.Params.Content, `: "second"`) || pf2.Params.Meta["msg_id"] != "msg-2" {
		t.Fatalf("unexpected second push: %s", frame2)
	}
}

// TestOutboundTools: bus.send / bus.broadcast / bus.peers reach the bus
// through the shared tool plumbing and report what they did.
func TestOutboundTools(t *testing.T) {
	bus := &fakeBus{self: "cc-sender", peers: []string{"peer2"}}
	h := newHarness(t, bus)

	st, isErr, rpcErr := h.callTool("bus.peers", nil)
	if rpcErr != nil || isErr {
		t.Fatalf("bus.peers failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if st["self"] != "cc-sender" {
		t.Fatalf("bus.peers self = %v, want cc-sender", st["self"])
	}
	if peers, _ := st["peers"].([]any); len(peers) != 1 || peers[0] != "peer2" {
		t.Fatalf("bus.peers peers = %v, want [peer2]", st["peers"])
	}

	st, isErr, rpcErr = h.callTool("bus.send", map[string]any{
		"to":   "peer2",
		"body": map[string]any{"hi": "there"},
	})
	if rpcErr != nil || isErr {
		t.Fatalf("bus.send failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if st["sent"] != true || st["to"] != "peer2" {
		t.Fatalf("bus.send result = %v, want sent=true to=peer2", st)
	}

	st, isErr, rpcErr = h.callTool("bus.broadcast", map[string]any{
		"body": map[string]any{"all": "hands"},
	})
	if rpcErr != nil || isErr {
		t.Fatalf("bus.broadcast failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if st["broadcast"] != true {
		t.Fatalf("bus.broadcast result = %v, want broadcast=true", st)
	}

	bus.mu.Lock()
	defer bus.mu.Unlock()
	if len(bus.sent) != 1 || bus.sent[0] != (sentMessage{to: "peer2", body: `{"hi":"there"}`}) {
		t.Fatalf("bus saw sends %v, want one to peer2 with the body", bus.sent)
	}
	if len(bus.broadcasts) != 1 || bus.broadcasts[0] != `{"all":"hands"}` {
		t.Fatalf("bus saw broadcasts %v, want one with the body", bus.broadcasts)
	}
}

// TestDrainIsInert: the cc server does not advertise bus.drain, and a host
// that calls it anyway gets an empty list.
func TestDrainIsInert(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "cc-drain"})
	st, isErr, rpcErr := h.callTool("bus.drain", nil)
	if rpcErr != nil || isErr {
		t.Fatalf("bus.drain failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if msgs, ok := st["messages"].([]any); !ok || len(msgs) != 0 {
		t.Fatalf("bus.drain messages = %#v, want an empty list", st["messages"])
	}
}

// TestUniqueName: auto-registration mints distinct, lowercase
// <adjective>-<noun>-<3 base36> names. The exact corpus is intentionally
// an implementation detail; only the shape is contractual.
func TestUniqueName(t *testing.T) {
	a := channel.UniqueName()
	b := channel.UniqueName()
	if a == "" || b == "" {
		t.Fatalf("UniqueName returned empty (a=%q b=%q)", a, b)
	}
	if a == b {
		t.Fatalf("UniqueName not unique across two calls: %q == %q", a, b)
	}
	for _, n := range []string{a, b} {
		parts := strings.Split(n, "-")
		if len(parts) != 3 {
			t.Fatalf("UniqueName %q: want three hyphen-separated parts, got %d", n, len(parts))
		}
		if got := len(parts[2]); got != 3 {
			t.Fatalf("UniqueName %q: suffix len = %d, want 3", n, got)
		}
		for _, p := range parts {
			if p == "" {
				t.Fatalf("UniqueName %q: empty segment", n)
			}
			for _, r := range p {
				if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
					t.Fatalf("UniqueName %q: non-[a-z0-9] char %q", n, r)
				}
			}
		}
	}
}

// TestUniqueName_EnvOverride: PEERBUS_NAME, when set, is honoured verbatim
// (operator escape hatch — bypasses the friendly-name generator).
func TestUniqueName_EnvOverride(t *testing.T) {
	t.Setenv("PEERBUS_NAME", "fixed-operator-name")
	if got := channel.UniqueName(); got != "fixed-operator-name" {
		t.Fatalf("PEERBUS_NAME override: got %q, want fixed-operator-name", got)
	}
}

// TestAnnounceSelf: the self-announcement is ONE
// notifications/claude/channel push with the correct content + meta
// (kind=system, self=<name>), so the consuming Claude session knows its
// identity.
func TestAnnounceSelf(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "cc-announce"})
	h.srv.AnnounceSelf("cc-announce")
	frame := h.readFrame()
	var pf pushFrame
	if err := json.Unmarshal(frame, &pf); err != nil {
		t.Fatalf("decode: %v (%s)", err, frame)
	}
	if pf.Method != "notifications/claude/channel" {
		t.Fatalf("method = %q, want notifications/claude/channel", pf.Method)
	}
	want := "\U0001F4E1 connected as cc-announce"
	if pf.Params.Content != want {
		t.Fatalf("content = %q, want %q", pf.Params.Content, want)
	}
	if pf.Params.Meta["kind"] != "system" {
		t.Fatalf("meta.kind = %q, want system", pf.Params.Meta["kind"])
	}
	if pf.Params.Meta["self"] != "cc-announce" {
		t.Fatalf("meta.self = %q, want cc-announce", pf.Params.Meta["self"])
	}
}

// TestPrettyContentDecoding exercises the three decode branches of the
// single-line content body decoder via direct Server.Deliver calls. Each
// branch maps the opaque body JSON to the quoted body in the single-line
// content. Also asserts the `broadcast` kind token renders correctly.
func TestPrettyContentDecoding(t *testing.T) {
	cases := []struct {
		name string
		kind string
		body string
		want string // expected full content line
	}{
		{"string-body", "msg", `"plain hello"`, "\U0001F4E8 msg from tx: \"plain hello\""},
		{"object-text-field", "msg", `{"text":"hi there"}`, "\U0001F4E8 msg from tx: \"hi there\""},
		{"object-message-field-broadcast", "broadcast", `{"message":"all hands"}`, "\U0001F4E8 broadcast from tx: \"all hands\""},
		{"object-content-field", "msg", `{"content":"yet another"}`, "\U0001F4E8 msg from tx: \"yet another\""},
		{"object-fallback", "msg", `{"foo":"bar"}`, "\U0001F4E8 msg from tx: \"{\"foo\":\"bar\"}\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeBus{self: "cc-fmt"})
			h.srv.Deliver(channel.Inbound{
				ID: "id-" + tc.name, From: "tx", Source: "peer-bus",
				Kind: tc.kind, Body: json.RawMessage(tc.body),
			})
			frame := h.readFrame()
			var pf pushFrame
			if err := json.Unmarshal(frame, &pf); err != nil {
				t.Fatalf("decode: %v (%s)", err, frame)
			}
			if pf.Params.Content != tc.want {
				t.Fatalf("content = %q, want %q", pf.Params.Content, tc.want)
			}
			if pf.Params.Meta["kind"] != tc.kind {
				t.Fatalf("meta.kind = %q, want %q", pf.Params.Meta["kind"], tc.kind)
			}
		})
	}
}
