package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// JSON-RPC 2.0 error codes used by this package (subset of the spec plus the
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

// The methods of a host this package knows.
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

// protocolVersion is the MCP protocol version the stdio server answers when
// the client asks for a revision it does not support, or for none.
const protocolVersion = "2025-06-18"

// stdioVersions are the MCP revisions the stdio server speaks. A client
// asking for one of them gets it echoed; anything else is answered with
// protocolVersion, so an unknown revision is never echoed back as if it were
// understood.
var stdioVersions = []string{protocolVersion, "2025-03-26", "2024-11-05"}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	// Result and Error are read only to tell a response a client posted
	// (see isResponse) from a request.
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

// isResponse reports whether req is a JSON-RPC response rather than a
// request: it names no method and carries a result or an error.
func isResponse(req rpcRequest) bool {
	return req.Method == "" && (len(req.Result) > 0 || len(req.Error) > 0)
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
	// status is the HTTP status a transport gives the reply of a single
	// request; zero is 200. It is never written to the wire.
	status int
}

func resultOf(id json.RawMessage, result any) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonrpcVersion, ID: id, Result: result}
}

func errorOf(id json.RawMessage, code int, msg string, data any) *rpcResponse {
	return &rpcResponse{JSONRPC: jsonrpcVersion, ID: id, Error: &rpcError{Code: code, Message: msg, Data: data}}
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

// Core is the half of the MCP server that holds no connection: the dispatch
// of initialize, ping, tools/list and tools/call against the table of tools.
// It holds no per-client state, so one Core serves any number of buses and
// transports; the bus is a parameter of every call. The stdio Server and the
// broker's HTTP endpoint both run on it. Handle is the same for every
// transport; HandleHTTP adds what the HTTP transport needs, the
// MCP-Protocol-Version header check and the HTTP status of a reply, which
// the stateless revision prescribes (stateless.go).
type Core struct {
	versions     []string
	fallback     string
	instructions string
	serverName   string
	// extraCaps holds additional capabilities merged into the initialize
	// result (the cc adapter's experimental["claude/channel"]).
	extraCaps map[string]any
	// remote makes the core the one of a remote HTTP transport (WithRemote):
	// it answers a request of the 2026-07-28 revision (per-request _meta,
	// server/discover) in that shape, see stateless.go, and answers nothing
	// to a JSON-RPC response a client sent.
	remote bool
	// batchMembers and batchBytes bound what one batch may cost
	// (WithRemote); zero is no bound.
	batchMembers int
	batchBytes   int
}

// CoreOption configures a Core at construction.
type CoreOption func(*Core)

// WithVersions sets the MCP revisions the core speaks and the one it answers
// to a client that asks for none of them. A client asking for a listed
// revision gets it echoed. The core takes a copy of supported.
func WithVersions(supported []string, fallback string) CoreOption {
	return func(c *Core) {
		c.versions = slices.Clone(supported)
		c.fallback = fallback
	}
}

// WithInstructions sets the `instructions` member of the initialize result
// (and of server/discover): the rules text a client puts in front of its
// model.
func WithInstructions(text string) CoreOption {
	return func(c *Core) { c.instructions = text }
}

// WithServerName sets the serverInfo.name advertised at initialize.
func WithServerName(name string) CoreOption {
	return func(c *Core) { c.serverName = name }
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
func WithChannelCapability() CoreOption {
	return func(c *Core) {
		c.extraCaps = map[string]any{
			"experimental": map[string]any{
				channelCapabilityKey: map[string]any{},
			},
		}
	}
}

// WithRemote makes the core the one of a remote HTTP transport. It answers
// the stateless revision 2026-07-28 next to the classic ones: a request that
// carries the protocol version in its `_meta`, or is a server/discover, is
// answered in that shape. It takes a JSON-RPC response (a message with no
// method that carries a result or an error) like a notification: it gets no
// reply, so a body of notifications and responses only is answered with
// nothing. And it bounds what one batch passed to Handle may cost: a batch of
// more than batchMembers members is refused whole, before any of them runs,
// and the members run in order while the encoded replies so far stay below
// batchReplyBytes; once they reach it, the members left are not run, and
// each of them that is a request is answered with an error that says to send
// it again on its own. A reply is thus at most batchReplyBytes plus the reply
// of one member. Zero leaves that bound off. The stdio server never enables
// it: a response stays an unknown method there, and it runs its batches
// itself.
func WithRemote(batchMembers, batchReplyBytes int) CoreOption {
	return func(c *Core) {
		c.remote = true
		c.batchMembers = batchMembers
		c.batchBytes = batchReplyBytes
	}
}

// NewCore builds a Core. Without options it speaks the stdio revisions.
func NewCore(opts ...CoreOption) *Core {
	c := &Core{
		versions:   stdioVersions,
		fallback:   protocolVersion,
		serverName: "peerbus",
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// negotiateVersion picks the protocolVersion of the initialize result.
func (c *Core) negotiateVersion(requested string) string {
	if slices.Contains(c.versions, requested) {
		return requested
	}
	return c.fallback
}

// Handle answers one raw JSON-RPC message or a batch of them, in order, on
// the calling goroutine, with bus behind the tools. ok is false when nothing
// needs an answer: a notification, or a batch that held only notifications.
// The reply is encoded with framing.JSON, so it holds no raw control
// character a peer put into a body.
//
// A batch runs its members one after the other and answers once, with an
// array; a bus_drain after the first one in the same batch is refused (see
// callDrain). The tools' undelivered hooks (onUndelivered) are not
// registered: a transport that can lose a reply has to run the calls itself.
func (c *Core) Handle(ctx context.Context, bus Bus, raw []byte) (reply []byte, ok bool) {
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] == '[' {
		return c.handleBatch(ctx, bus, trimmed)
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return encode(errorOf(nil, errParse, "parse error", err.Error())), true
	}
	resp := c.handle(ctx, bus, req)
	if resp == nil {
		return nil, false
	}
	return encode(resp), true
}

func (c *Core) handleBatch(ctx context.Context, bus Bus, raw []byte) ([]byte, bool) {
	var raws []json.RawMessage
	if err := json.Unmarshal(raw, &raws); err != nil {
		return encode(errorOf(nil, errParse, "parse error", err.Error())), true
	}
	if len(raws) == 0 {
		return encode(errorOf(nil, errInvalidRequest, "invalid request", "an empty batch")), true
	}
	if c.batchMembers > 0 && len(raws) > c.batchMembers {
		return encode(errorOf(nil, errInvalidRequest, "invalid request", fmt.Sprintf(
			"a batch of %d members: this server takes at most %d in one request", len(raws), c.batchMembers))), true
	}
	ctx = context.WithValue(ctx, batchKey{}, &batchState{})
	// Each reply is encoded as soon as it is made, so its size counts
	// toward the budget of the batch; the array is the replies joined, which
	// is what encoding the slice of them would give.
	var replies [][]byte
	size := 0
	for _, r := range raws {
		var req rpcRequest
		var resp *rpcResponse
		err := json.Unmarshal(r, &req)
		switch {
		case err != nil:
			resp = errorOf(nil, errInvalidRequest, "invalid request", err.Error())
		case c.batchBytes > 0 && size >= c.batchBytes:
			if c.answers(req) {
				resp = errorOf(req.ID, errInvalidRequest, "invalid request", fmt.Sprintf(
					"the reply of this batch reached its limit of %d bytes before this member ran: send it again in another request",
					c.batchBytes))
			}
		default:
			resp = c.handle(ctx, bus, req)
		}
		if resp != nil {
			b := encode(resp)
			replies = append(replies, b)
			size += len(b)
		}
	}
	if len(replies) == 0 {
		return nil, false
	}
	var out bytes.Buffer
	out.WriteByte('[')
	for i, b := range replies {
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(b)
	}
	out.WriteByte(']')
	return out.Bytes(), true
}

// encode is framing.JSON for a reply of this package. A marshal failure on
// our own reply is an internal bug; a minimal hand-built error is returned so
// the host is not left waiting.
func encode(v any) []byte {
	b, err := framing.JSON(v)
	if err != nil {
		return []byte(`{"jsonrpc":"` + jsonrpcVersion + `","id":null,"error":{"code":` +
			strconv.Itoa(errInternal) + `,"message":"internal marshal error"}}`)
	}
	return b
}

// answers reports whether req gets a reply: it is a request, not a
// notification (no id, or one of the notification methods) and, with
// WithRemote, not a response.
func (c *Core) answers(req rpcRequest) bool {
	switch {
	case req.Method == methodInitialized || req.Method == methodInitializedBare || req.Method == methodCancelled:
		return false
	case len(req.ID) == 0:
		return false
	case c.remote && isResponse(req):
		return false
	}
	return true
}

// handle answers one request. It returns nil for a notification, which gets
// no reply whatever its method, and, with WithRemote, for a response.
func (c *Core) handle(ctx context.Context, bus Bus, req rpcRequest) *rpcResponse {
	if !c.answers(req) {
		return nil
	}
	if c.remote && statelessShaped(req) {
		return c.handleStateless(ctx, bus, req, nil)
	}
	switch req.Method {
	case methodInitialize:
		return c.handleInitialize(req)
	case methodPing:
		return resultOf(req.ID, struct{}{})
	case methodToolsList:
		return resultOf(req.ID, toolsList(bus))
	case methodToolsCall:
		return c.handleToolsCall(ctx, bus, req)
	default:
		return errorOf(req.ID, errMethodNotFound, "method not found", req.Method)
	}
}

func (c *Core) handleInitialize(req rpcRequest) *rpcResponse {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &p) // params optional/forgiving
	caps := map[string]any{
		"tools": map[string]any{},
	}
	for k, v := range c.extraCaps {
		caps[k] = v
	}
	result := map[string]any{
		"protocolVersion": c.negotiateVersion(p.ProtocolVersion),
		"capabilities":    caps,
		"serverInfo": map[string]any{
			"name":    c.serverName,
			"version": version.Version,
		},
	}
	if c.instructions != "" {
		result["instructions"] = c.instructions
	}
	return resultOf(req.ID, result)
}

// splitToolsCall reads the name and arguments of a tools/call, or returns the
// protocol error that answers a malformed one.
func splitToolsCall(req rpcRequest) (name string, args json.RawMessage, bad *rpcResponse) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil {
		return "", nil, errorOf(req.ID, errInvalidParams, "invalid params", err.Error())
	}
	if call.Name == "" {
		return "", nil, errorOf(req.ID, errInvalidParams, "invalid params", "tools/call: missing tool name")
	}
	// MCP tools/call arguments MUST be a JSON object (or absent). Reject a
	// non-object (string/array/number) as invalid params before dispatch so
	// a malformed call is a protocol error, not a tool isError result.
	if a := bytes.TrimSpace(call.Arguments); len(a) > 0 && string(a) != "null" && a[0] != '{' {
		return "", nil, errorOf(req.ID, errInvalidParams, "invalid params", "tools/call: arguments must be an object")
	}
	return call.Name, call.Arguments, nil
}

func (c *Core) handleToolsCall(ctx context.Context, bus Bus, req rpcRequest) *rpcResponse {
	name, args, bad := splitToolsCall(req)
	if bad != nil {
		return bad
	}
	res, err := callTool(ctx, bus, name, args)
	if err != nil {
		// An unknown tool is a JSON-RPC error; every other failure, bad
		// arguments included, is an isError tool result (see callTool).
		if errors.Is(err, errUnknownTool) {
			return errorOf(req.ID, errMethodNotFound, "unknown tool", name)
		}
		return resultOf(req.ID, toolErrorResult(err.Error()))
	}
	return resultOf(req.ID, res)
}
