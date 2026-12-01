package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// Core is the transport-independent half of the MCP server: the dispatch of
// initialize, ping, tools/list and tools/call against the table of tools. It
// holds no connection and no per-client state, so one Core serves any number
// of buses and transports; the bus is a parameter of every call. The stdio
// Server and the broker's HTTP endpoint both run on it.
type Core struct {
	versions     []string
	fallback     string
	instructions string
	serverName   string
	// extraCaps holds additional capabilities merged into the initialize
	// result (the cc adapter's experimental["claude/channel"]).
	extraCaps map[string]any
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

// WithCoreInstructions sets the `instructions` member of the initialize
// result.
func WithCoreInstructions(text string) CoreOption {
	return func(c *Core) { c.instructions = text }
}

// WithCoreServerName sets the serverInfo.name of the initialize result.
func WithCoreServerName(name string) CoreOption {
	return func(c *Core) { c.serverName = name }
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
	ctx = context.WithValue(ctx, batchKey{}, &batchState{})
	var replies []*rpcResponse
	for _, r := range raws {
		var req rpcRequest
		if err := json.Unmarshal(r, &req); err != nil {
			replies = append(replies, errorOf(nil, errInvalidRequest, "invalid request", err.Error()))
			continue
		}
		if resp := c.handle(ctx, bus, req); resp != nil {
			replies = append(replies, resp)
		}
	}
	if len(replies) == 0 {
		return nil, false
	}
	return encode(replies), true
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

// handle answers one request. It returns nil for a notification, which gets
// no reply whatever its method.
func (c *Core) handle(ctx context.Context, bus Bus, req rpcRequest) *rpcResponse {
	if req.Method == methodInitialized || req.Method == methodInitializedBare || req.Method == methodCancelled {
		return nil
	}
	if len(req.ID) == 0 {
		return nil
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

func (c *Core) handleToolsCall(ctx context.Context, bus Bus, req rpcRequest) *rpcResponse {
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
	res, err := callTool(ctx, bus, call.Name, call.Arguments)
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
