// Package mcp is the stdio MCP server both adapters build on, exposing the
// bus_* tools (bus_send, bus_broadcast, bus_publish, bus_subscribe,
// bus_unsubscribe, bus_topics, bus_peers and, for the generic adapter,
// bus_drain).
//
// peerbus has no MCP Go SDK as a dependency and deliberately adds none. The
// MCP wire protocol it needs is a thin slice of JSON-RPC 2.0 over stdio:
// exactly three request methods (initialize, tools/list, tools/call) plus the
// initialized notification, so the minimal server is implemented directly
// here. That keeps the binary dependency-light.
//
// Framing: MCP stdio transport frames each JSON-RPC message. We accept both
// supported framings on input and emit newline-delimited JSON on output:
//
//   - newline-delimited JSON (one compact JSON object per line) — the
//     framing this server emits and the common stdio framing; and
//   - LSP-style "Content-Length: N\r\n\r\n<body>" headers — accepted on
//     input for hosts that prefer it.
//
// Concurrency: one reader takes the messages off stdin and answers the quick
// ones (initialize, ping, tools/list) at once. A tools/call runs on a
// goroutine of its own, after every call that came before it, so the calls
// keep their order while the reader stays free to answer a ping and to take a
// notifications/cancelled for a call that is still running.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// JSON-RPC 2.0 error codes used by this server (subset of the spec plus the
// MCP convention of returning tool failures as isError results, not
// protocol errors — see callTool).
const (
	errParse          = -32700
	errInvalidRequest = -32600
	errMethodNotFound = -32601
	errInvalidParams  = -32602
	errInternal       = -32603
)

// jsonrpcVersion is the "jsonrpc" member of every message.
const jsonrpcVersion = "2.0"

// The methods of a host this server knows.
const (
	methodInitialize  = "initialize"
	methodInitialized = "notifications/initialized"
	// methodInitializedBare is how some hosts spell the notification.
	methodInitializedBare = "initialized"
	methodCancelled       = "notifications/cancelled"
	methodPing            = "ping"
	methodToolsList       = "tools/list"
	methodToolsCall       = "tools/call"
)

// protocolVersion is the MCP protocol version this server answers when the
// client asks for a revision it does not support, or for none.
const protocolVersion = "2025-06-18"

// supportedVersions are the MCP revisions this server speaks. A client asking
// for one of them gets it echoed; anything else is answered with
// protocolVersion, so an unknown revision is never echoed back as if it were
// understood.
var supportedVersions = []string{protocolVersion, "2025-03-26", "2024-11-05"}

// negotiateVersion picks the protocolVersion of the initialize result.
func negotiateVersion(requested string) string {
	if slices.Contains(supportedVersions, requested) {
		return requested
	}
	return protocolVersion
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// rpcResponse is one JSON-RPC reply. The id member is always written: a
// reply to something whose id could not be read (a parse error, an invalid
// request) carries "id": null, as JSON-RPC 2.0 asks.
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func resultOf(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonrpcVersion, ID: id, Result: result}
}

func errorOf(id json.RawMessage, code int, msg string, data any) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonrpcVersion, ID: id, Error: &rpcError{Code: code, Message: msg, Data: data}}
}

// rpcNotification is a server -> client JSON-RPC notification (no id, no
// result). It shares the single serialised writer with the responses, so a
// push never interleaves with a tools/call reply on stdout.
type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// Server is the minimal stdio MCP server. It owns the JSON-RPC framing and
// dispatch; all bus behaviour is delegated to the injected Bus.
type Server struct {
	bus Bus
	// drainer is the bus when it can drain, nil otherwise. Without it
	// bus_drain is not a tool: neither listed nor callable.
	drainer Drainer

	wmu sync.Mutex // serialises writes to out
	out *bufio.Writer
	in  *bufio.Reader

	// initialized is closed once, when the client sends
	// notifications/initialized.
	initialized     chan struct{}
	initializedOnce sync.Once

	// serverName is the serverInfo.name advertised at initialize.
	serverName string
	// extraCaps holds additional capabilities merged into the initialize
	// result (the cc adapter's experimental["claude/channel"]).
	extraCaps map[string]any
	// instructions is the optional `instructions` member of the initialize
	// result: the rules text a client puts in front of its model.
	instructions string

	// The tool calls that were started and have not ended. lastCall is the
	// end of the newest one and belongs to the read loop alone; running maps
	// a request id (its JSON text) to the call, for notifications/cancelled.
	lastCall chan struct{}
	calls    sync.WaitGroup
	callMu   sync.Mutex
	running  map[string]*runningCall
	// answered is the newest call that was answered and has something to
	// take back when the host says it withdrew the call after all.
	answered answeredCall
}

// runningCall is a tool call that was started and has not ended.
type runningCall struct {
	cancel context.CancelFunc
	// cancelled says the client withdrew the request: no reply is sent.
	cancelled bool
}

// toolCall is one tools/call from the moment it was read: the context it
// runs under, its entry in Server.running (when it has an id) and what it
// wants taken back when its reply does not reach the host.
type toolCall struct {
	// key is the id of the request, its JSON text; empty for a call that
	// cannot be withdrawn.
	key   string
	ctx   context.Context
	run   *runningCall
	hooks *callHooks
}

// batchState is what the members of one JSON-RPC batch share. Only the
// goroutine that runs the batch touches it.
type batchState struct {
	// drained says that a bus_drain of this batch has handed its messages
	// over. Their reply goes out with the reply of the whole batch, so until
	// then the host has not seen them.
	drained bool
}

// batchKey is the context key of the batchState of a call that is a member
// of a batch.
type batchKey struct{}

// answeredCall is a call whose reply was handed to the writer, with what has
// to be taken back when the reply turns out not to count.
type answeredCall struct {
	key   string
	hooks *callHooks
}

// callHooks collects what a tool call wants done when its reply does not
// reach the host.
type callHooks struct {
	mu   sync.Mutex
	undo []func()
	// done says the reply was declared lost: the functions ran, and one that
	// is added now runs at once.
	done bool
}

// add registers fn.
func (h *callHooks) add(fn func()) {
	h.mu.Lock()
	done := h.done
	if !done {
		h.undo = append(h.undo, fn)
	}
	h.mu.Unlock()
	if done {
		fn()
	}
}

// any reports whether something is registered.
func (h *callHooks) any() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.undo) > 0
}

// undelivered runs what was registered, once.
func (h *callHooks) undelivered() {
	h.mu.Lock()
	undo := h.undo
	h.undo, h.done = nil, true
	h.mu.Unlock()
	for _, fn := range undo {
		fn()
	}
}

// hooksKey is the context key of the callHooks of a call.
type hooksKey struct{}

// onUndelivered registers fn to run when the reply of the tool call that
// runs under ctx does not reach the host: it could not be written, or the
// host withdrew the call, before the reply or after it. A tool whose result
// hands something over that must not count as received in that case (the
// messages of a drain) uses it. A nil fn and a ctx of no call are ignored.
func onUndelivered(ctx context.Context, fn func()) {
	if fn == nil {
		return
	}
	if h, ok := ctx.Value(hooksKey{}).(*callHooks); ok {
		h.add(fn)
	}
}

// ServerOption configures a Server at construction.
type ServerOption func(*Server)

// WithServerName overrides the serverInfo.name advertised at initialize.
func WithServerName(name string) ServerOption {
	return func(s *Server) { s.serverName = name }
}

// channelCapabilityKey is the experimental capability key Claude Code's
// channels feature registers its push-wake listener under. It is fixed by
// the claude/channel schema (CHANNELS_SCHEMA.md); the cc adapter is the
// only caller and there is exactly one value, so this is a parameterless
// option rather than an open map.
const channelCapabilityKey = "claude/channel"

// WithChannelCapability advertises experimental["claude/channel"]={} in the
// initialize result's `capabilities` object (in addition to the
// always-present `tools`). The cc adapter uses this so Claude Code
// registers its claude/channel push-wake listener. The generic adapter
// never sets it (tools-only).
func WithChannelCapability() ServerOption {
	return func(s *Server) {
		s.extraCaps = map[string]any{
			"experimental": map[string]any{
				channelCapabilityKey: map[string]any{},
			},
		}
	}
}

// WithInstructions adds an `instructions` member to the initialize result.
func WithInstructions(text string) ServerOption {
	return func(s *Server) { s.instructions = text }
}

// NewServer builds a Server reading framed JSON-RPC from in and writing
// newline-delimited JSON-RPC to out, delegating tool calls to bus. A bus that
// is also a Drainer gets the bus_drain tool.
func NewServer(bus Bus, in io.Reader, out io.Writer, opts ...ServerOption) *Server {
	s := &Server{
		bus:         bus,
		in:          bufio.NewReader(in),
		out:         bufio.NewWriter(out),
		serverName:  "peerbus-generic-adapter",
		initialized: make(chan struct{}),
		running:     make(map[string]*runningCall),
	}
	s.drainer, _ = bus.(Drainer)
	for _, o := range opts {
		o(s)
	}
	return s
}

// Notify emits a server -> client JSON-RPC notification (no id). It shares
// the Server's single serialised writer, so a push never interleaves with a
// tools/call reply. It returns the error of the write or the flush, so a
// caller can tell a push that reached the host's pipe from one that did not:
// the cc adapter acknowledges a message only after its push succeeded.
func (s *Server) Notify(method string, params any) error {
	b, err := framing.JSON(rpcNotification{JSONRPC: jsonrpcVersion, Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("mcp: encode %s notification: %w", method, err)
	}
	if err := s.writeLine(b); err != nil {
		return fmt.Errorf("mcp: write %s notification: %w", method, err)
	}
	return nil
}

// Initialized returns a channel that is closed once the client has sent the
// MCP notifications/initialized message (the standard MCP handshake
// completion signal). Every caller gets the same channel, and a second
// initialized notification changes nothing. The cc adapter waits on it before
// it pushes anything: Claude Code silently drops server-initiated
// notifications that arrive before the client has signalled initialized
// (CHANNELS_SCHEMA.md §3).
func (s *Server) Initialized() <-chan struct{} { return s.initialized }

// signalInitialized closes the initialized channel, once.
func (s *Server) signalInitialized() {
	s.initializedOnce.Do(func() { close(s.initialized) })
}

// Serve runs the read/dispatch loop until ctx ends, stdin reaches EOF, or an
// unrecoverable framing error occurs. A clean EOF (the host closed the pipe)
// returns nil after the tool calls that were under way have answered; a
// cancelled ctx returns ctx.Err() at once.
//
// A read of stdin cannot be given a context and, for a pipe, closing the
// file does not interrupt it. So the reads run on a goroutine of their own
// and Serve stops waiting for them when ctx ends: on SIGTERM with stdin held
// open the adapter still ends. The goroutine is left behind in its read then;
// the process is about to exit.
func (s *Server) Serve(ctx context.Context) error {
	type readResult struct {
		raw []byte
		err error
	}
	msgs := make(chan readResult)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		for {
			raw, err := s.readMessage()
			select {
			case msgs <- readResult{raw, err}:
			case <-quit:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	// The context is looked at in one place only, next to the read, so that
	// a read which never returns cannot outlast it.
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case r := <-msgs:
			if r.err != nil {
				if errors.Is(r.err, io.EOF) {
					return s.waitCalls(ctx)
				}
				return r.err
			}
			if len(r.raw) == 0 {
				continue
			}
			s.dispatch(ctx, r.raw)
		}
	}
}

// waitCalls waits for the tool calls that are under way, so that a host which
// closes the pipe right after a request still gets its answer. It gives up
// when ctx ends.
func (s *Server) waitCalls(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.calls.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// readMessage reads one framed JSON-RPC message. It auto-detects LSP-style
// Content-Length headers; otherwise it reads a single newline-delimited
// JSON line. Returns io.EOF when the input is exhausted.
func (s *Server) readMessage() ([]byte, error) {
	// Peek the first non-empty byte to decide the framing.
	for {
		b, err := s.in.Peek(1)
		if err != nil {
			return nil, err
		}
		if b[0] == '\n' || b[0] == '\r' {
			// Leading blank line between newline-delimited messages.
			if _, err := s.in.ReadByte(); err != nil {
				return nil, err
			}
			continue
		}
		break
	}

	b, err := s.in.Peek(1)
	if err != nil {
		return nil, err
	}
	if b[0] == 'C' { // "Content-Length:" — LSP-style framing.
		return s.readContentLengthFramed()
	}
	// Newline-delimited JSON.
	line, err := s.in.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return nil, err
	}
	return []byte(strings.TrimRight(string(line), "\r\n")), nil
}

// readContentLengthFramed reads an LSP-style header block followed by
// exactly Content-Length bytes of body.
func (s *Server) readContentLengthFramed() ([]byte, error) {
	contentLen := -1
	for {
		line, err := s.in.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break // end of headers
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			n, perr := strconv.Atoi(strings.TrimSpace(v))
			if perr != nil {
				return nil, fmt.Errorf("mcp: bad Content-Length %q: %w", v, perr)
			}
			contentLen = n
		}
	}
	if contentLen < 0 {
		return nil, errors.New("mcp: Content-Length header missing")
	}
	body := make([]byte, contentLen)
	if _, err := io.ReadFull(s.in, body); err != nil {
		return nil, err
	}
	return body, nil
}

// dispatch routes one raw message. A notification (no id) gets no reply, a
// request gets exactly one, and a batch (a JSON array, part of MCP revision
// 2025-03-26) gets one array of replies.
func (s *Server) dispatch(ctx context.Context, raw []byte) {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '[' {
		s.dispatchBatch(ctx, trimmed)
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.reply(errorOf(nil, errParse, "parse error", err.Error()))
		return
	}
	switch {
	case req.Method == methodCancelled:
		s.cancelCall(req.Params)
	case req.Method == methodToolsCall && len(req.ID) > 0:
		s.startCall(ctx, req.ID, func(ctx context.Context) any {
			return s.handle(ctx, req)
		})
	default:
		if resp := s.handle(ctx, req); resp != nil {
			s.reply(resp)
		}
	}
}

// dispatchBatch answers a JSON-RPC batch: every member is handled in order
// and the replies go out as one array (nothing when the batch held only
// notifications). It runs like a tool call, behind the calls before it.
//
// A tools/call in a batch is a call like any other: it can be withdrawn with
// notifications/cancelled, while it waits, while it runs and after the reply
// went out, and what it handed over is taken back when the reply of the batch
// is not written (onUndelivered). Its reply is not on the pipe before every
// member has run, which a tool that hands something over has to know: see
// callDrain.
func (s *Server) dispatchBatch(ctx context.Context, raw []byte) {
	var raws []json.RawMessage
	if err := json.Unmarshal(raw, &raws); err != nil {
		s.reply(errorOf(nil, errParse, "parse error", err.Error()))
		return
	}
	if len(raws) == 0 {
		s.reply(errorOf(nil, errInvalidRequest, "invalid request", "an empty batch"))
		return
	}
	// The members are read here, on the read loop, so that a call of the
	// batch can be withdrawn from the moment the batch arrived.
	type member struct {
		req rpcRequest
		// reply is the answer: set here for a member that is no request, and
		// by the batch for the others once they ran. Nil sends nothing.
		reply *rpcResponse
		// call is set for a tools/call that has an id.
		call *toolCall
	}
	ctx = context.WithValue(ctx, batchKey{}, &batchState{})
	members := make([]*member, len(raws))
	var calls []*toolCall
	for i, r := range raws {
		m := &member{}
		members[i] = m
		switch err := json.Unmarshal(r, &m.req); {
		case err != nil:
			m.reply = errorOf(nil, errInvalidRequest, "invalid request", err.Error())
		case m.req.Method == methodCancelled:
			s.cancelCall(m.req.Params)
		case m.req.Method == methodToolsCall && len(m.req.ID) > 0:
			m.call = s.admit(ctx, m.req.ID)
			calls = append(calls, m.call)
		}
	}
	s.queue(func() {
		for _, m := range members {
			switch {
			case m.reply != nil:
			case m.call == nil:
				m.reply = s.handle(ctx, m.req)
			case m.call.ctx.Err() == nil:
				m.reply = s.handle(m.call.ctx, m.req)
			}
		}
		withdrawn := s.release(calls...)
		var replies []*rpcResponse
		for _, m := range members {
			switch {
			case m.call != nil && withdrawn[m.call]:
				m.call.hooks.undelivered()
			case m.reply != nil:
				replies = append(replies, m.reply)
			}
		}
		if len(replies) > 0 && s.send(replies) != nil {
			for _, c := range calls {
				c.hooks.undelivered()
			}
		}
	})
}

// queue runs fn on a goroutine of its own, after everything queued before it
// has ended. The read loop is its only caller.
func (s *Server) queue(fn func()) {
	prev := s.lastCall
	done := make(chan struct{})
	s.lastCall = done
	s.calls.Add(1)
	go func() {
		defer s.calls.Done()
		defer close(done)
		if prev != nil {
			<-prev
		}
		fn()
	}()
}

// admit makes the call with the given request id known: from here on
// notifications/cancelled finds it. An empty id gives a call that cannot be
// withdrawn.
func (s *Server) admit(ctx context.Context, id json.RawMessage) *toolCall {
	ctx, cancel := context.WithCancel(ctx)
	c := &toolCall{
		key:   string(bytes.TrimSpace(id)),
		run:   &runningCall{cancel: cancel},
		hooks: &callHooks{},
	}
	c.ctx = context.WithValue(ctx, hooksKey{}, c.hooks)
	if c.key != "" {
		s.callMu.Lock()
		s.running[c.key] = c.run
		s.callMu.Unlock()
	}
	return c
}

// release ends calls that have run and whose replies are about to be
// written, as one line. It returns the ones the host withdrew: they get no
// reply.
//
// From here on a cancellation does not find the calls running. It finds what
// they handed over here (Server.answered), in the same critical section, so
// none falls between the two.
func (s *Server) release(calls ...*toolCall) (withdrawn map[*toolCall]bool) {
	withdrawn = make(map[*toolCall]bool, len(calls))
	s.callMu.Lock()
	defer s.callMu.Unlock()
	for _, c := range calls {
		c.run.cancel()
		if c.key != "" && s.running[c.key] == c.run {
			delete(s.running, c.key)
		}
		withdrawn[c] = c.run.cancelled
		if !c.run.cancelled && c.key != "" && c.hooks.any() {
			s.answered = answeredCall{key: c.key, hooks: c.hooks}
		}
	}
	return withdrawn
}

// startCall runs fn on a goroutine of its own, after every call started
// before it has ended, and writes what it returns (nil writes nothing). A
// call with an id can be withdrawn with notifications/cancelled: its context
// ends and its reply is dropped.
//
// A call can hand the host something that must not count as received when
// the reply does not arrive (onUndelivered). That is settled here: the reply
// was not written (the call was cancelled, or the write failed), or the
// cancellation comes after the reply went out (see cancelCall).
func (s *Server) startCall(ctx context.Context, id json.RawMessage, fn func(ctx context.Context) any) {
	c := s.admit(ctx, id)
	s.queue(func() {
		var out any
		if c.ctx.Err() == nil {
			out = fn(c.ctx)
		}
		withdrawn := s.release(c)[c]
		if out == nil || withdrawn || s.send(out) != nil {
			c.hooks.undelivered()
		}
	})
}

// cancelCall handles notifications/cancelled. The named call, when it has not
// ended yet, loses its context and its reply. When its reply went out
// already, the host ignores that reply (it has given the request up), so what
// the reply handed over is taken back (onUndelivered).
func (s *Server) cancelCall(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return
	}
	key := string(bytes.TrimSpace(p.RequestID))
	s.callMu.Lock()
	if call, ok := s.running[key]; ok {
		call.cancelled = true
		call.cancel()
		s.callMu.Unlock()
		return
	}
	var late *callHooks
	if key != "" && s.answered.key == key {
		late, s.answered = s.answered.hooks, answeredCall{}
	}
	s.callMu.Unlock()
	if late != nil {
		late.undelivered()
	}
}

// handle answers one request. It returns nil for a notification, which gets
// no reply whatever its method.
func (s *Server) handle(ctx context.Context, req rpcRequest) *rpcResponse {
	if req.Method == methodInitialized || req.Method == methodInitializedBare {
		s.signalInitialized()
		return nil
	}
	if len(req.ID) == 0 {
		return nil
	}
	switch req.Method {
	case methodInitialize:
		return s.handleInitialize(req)
	case methodPing:
		return resultOf(req.ID, struct{}{})
	case methodToolsList:
		return resultOf(req.ID, s.toolsList())
	case methodToolsCall:
		return s.handleToolsCall(ctx, req)
	default:
		return errorOf(req.ID, errMethodNotFound, "method not found", req.Method)
	}
}

func (s *Server) handleInitialize(req rpcRequest) *rpcResponse {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &p) // params optional/forgiving
	pv := negotiateVersion(p.ProtocolVersion)
	caps := map[string]any{
		"tools": map[string]any{},
	}
	for k, v := range s.extraCaps {
		caps[k] = v
	}
	result := map[string]any{
		"protocolVersion": pv,
		"capabilities":    caps,
		"serverInfo": map[string]any{
			"name":    s.serverName,
			"version": version.Version,
		},
	}
	if s.instructions != "" {
		result["instructions"] = s.instructions
	}
	return resultOf(req.ID, result)
}

func (s *Server) handleToolsCall(ctx context.Context, req rpcRequest) *rpcResponse {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil {
		return errorOf(req.ID, errInvalidParams, "invalid params", err.Error())
	}
	if call.Name == "" {
		return errorOf(req.ID, errInvalidParams, "invalid params", "tools/call: missing tool name")
	}
	// MCP tools/call arguments MUST be a JSON object (or absent). Reject a
	// non-object (string/array/number) as invalid params before dispatch so
	// a malformed call is a protocol error, not a tool isError result.
	if a := bytes.TrimSpace(call.Arguments); len(a) > 0 && string(a) != "null" && a[0] != '{' {
		return errorOf(req.ID, errInvalidParams, "invalid params", "tools/call: arguments must be an object")
	}
	res, err := s.callTool(ctx, call.Name, call.Arguments)
	if err != nil {
		// An unknown tool is a JSON-RPC error; every other failure, bad
		// arguments included, is an isError tool result (see callTool).
		if errors.Is(err, errUnknownTool) {
			return errorOf(req.ID, errMethodNotFound, "unknown tool", call.Name)
		}
		return resultOf(req.ID, toolErrorResult(err.Error()))
	}
	return resultOf(req.ID, res)
}

// reply writes one reply (or one array of replies) and flushes, so the host
// sees it immediately. A host that has gone away cannot be told so: a failed
// write is dropped.
func (s *Server) reply(v any) { _ = s.send(v) }

// send is reply for a caller whose reply hands something over: the error
// says that v did not reach the pipe of the host.
func (s *Server) send(v any) error {
	b, err := framing.JSON(v)
	if err != nil {
		// A marshal failure on our own reply is an internal bug; emit a
		// minimal hand-built error so the host is not left waiting.
		b = []byte(`{"jsonrpc":"` + jsonrpcVersion + `","id":null,"error":{"code":` +
			strconv.Itoa(errInternal) + `,"message":"internal marshal error"}}`)
		_ = s.writeLine(b)
		return fmt.Errorf("mcp: encode the reply: %w", err)
	}
	return s.writeLine(b)
}

// writeLine writes one newline-delimited message under the write lock. The
// line holds no raw control character (framing.JSON), so nothing a peer put
// into a body reaches the host's pipe as one.
func (s *Server) writeLine(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if _, err := s.out.Write(b); err != nil {
		return err
	}
	if err := s.out.WriteByte('\n'); err != nil {
		return err
	}
	return s.out.Flush()
}
