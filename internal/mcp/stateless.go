package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/version"
)

// The stateless revision of the protocol, 2026-07-28: no initialize, every
// request carries its protocol version and client capabilities in `_meta`,
// and a server/discover tells a client what the server speaks. The shapes
// below are the ones the specification defines; the fixtures of
// testdata/2026-07-28 carry the pages they were taken from.
const (
	// StatelessVersion is the revision.
	StatelessVersion = "2026-07-28"

	methodDiscover = "server/discover"

	metaProtocolVersion = "io.modelcontextprotocol/protocolVersion"
	metaClientCaps      = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo      = "io.modelcontextprotocol/serverInfo"

	// The error codes the revision reserves for itself.
	errHeaderMismatch      = -32020
	errUnsupportedProtocol = -32022

	// resultComplete is the resultType of an ordinary result.
	resultComplete = "complete"

	// The cacheScope of a cacheable result: one any client may share, and
	// one that holds what this caller may do.
	cachePublic  = "public"
	cachePrivate = "private"

	// The sentinel a header value that is no plain ASCII is wrapped in.
	base64Prefix = "=?base64?"
	base64Suffix = "?="
)

// RequestHeaders are the HTTP headers a request of the stateless revision
// mirrors from its body: the protocol version, the method and, for a tool
// call, the tool name. An empty value is a header the request did not send.
type RequestHeaders struct {
	ProtocolVersion string
	Method          string
	Name            string
}

// statelessShaped reports whether req is in the shape of the stateless
// revision: a server/discover, or a request whose params carry the protocol
// version in `_meta`. A classic request never is.
func statelessShaped(req rpcRequest) bool {
	if req.Method == methodDiscover {
		return true
	}
	_, ok := metaOf(req.Params)[metaProtocolVersion]
	return ok
}

// metaOf returns the `_meta` object of params, or nil.
func metaOf(params json.RawMessage) map[string]json.RawMessage {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if json.Unmarshal(params, &p) != nil {
		return nil
	}
	return p.Meta
}

// allVersions lists the revisions the core speaks: with WithRemote the
// stateless one first, then the classic ones. Every list a client is shown
// (server/discover, the error of an unsupported revision, the refusal of an
// unknown MCP-Protocol-Version header) comes from here.
func (c *Core) allVersions() []string {
	if !c.remote {
		return slices.Clone(c.versions)
	}
	return append([]string{StatelessVersion}, c.versions...)
}

// speaks reports whether v, the MCP-Protocol-Version header of a request, is
// a revision the core speaks.
func (c *Core) speaks(v string) bool {
	return slices.Contains(c.versions, v) || (c.remote && v == StatelessVersion)
}

// HandleHTTP answers one raw message that arrived over HTTP, with the status
// of the reply. An MCP-Protocol-Version header that names no revision the
// core speaks is refused with 400 and a JSON-RPC error with a null id, unless
// the body is one request in the stateless shape: that one is answered with
// the error the revision defines for it. A request in the stateless shape (or
// one whose header names the stateless revision) is answered in that shape,
// after its mirrored headers were checked against the body; anything else,
// and every batch, goes through Handle and gets status 200. ok is false when
// nothing needs an answer: a notification, and with WithRemote a response,
// whichever revision the header names.
func (c *Core) HandleHTTP(ctx context.Context, bus Bus, raw []byte, h RequestHeaders) (reply []byte, status int, ok bool) {
	var req rpcRequest
	trimmed := bytes.TrimSpace(raw)
	single := len(trimmed) > 0 && trimmed[0] != '[' && json.Unmarshal(trimmed, &req) == nil
	shaped := c.remote && single && statelessShaped(req)
	if h.ProtocolVersion != "" && !c.speaks(h.ProtocolVersion) && !shaped {
		return encode(errorOf(nil, errInvalidRequest, "unsupported MCP-Protocol-Version: this server speaks "+
			strings.Join(c.allVersions(), ", "), nil)), http.StatusBadRequest, true
	}
	if !single || !c.remote || (!shaped && h.ProtocolVersion != StatelessVersion) {
		reply, ok = c.Handle(ctx, bus, raw)
		return reply, http.StatusOK, ok
	}
	if !c.answers(req) {
		return nil, 0, false
	}
	resp := c.handleStateless(ctx, bus, req, &h)
	status = resp.status
	if status == 0 {
		status = http.StatusOK
	}
	return encode(resp), status, true
}

// refuse is the reply of a request the stateless revision rejects, with the
// HTTP status it asks for.
func refuse(id json.RawMessage, status, code int, msg string, data any) *rpcResponse {
	resp := errorOf(id, code, msg, data)
	resp.status = status
	return resp
}

// handleStateless answers one request of the stateless revision. h is the
// mirrored headers of an HTTP request, or nil when the transport has none.
func (c *Core) handleStateless(ctx context.Context, bus Bus, req rpcRequest, h *RequestHeaders) *rpcResponse {
	meta := metaOf(req.Params)
	var asked string
	if json.Unmarshal(meta[metaProtocolVersion], &asked) != nil || asked == "" {
		return refuse(req.ID, http.StatusBadRequest, errInvalidParams, "invalid params",
			"_meta."+metaProtocolVersion+" is required and must be a string")
	}
	var caps map[string]json.RawMessage
	if json.Unmarshal(meta[metaClientCaps], &caps) != nil || caps == nil {
		return refuse(req.ID, http.StatusBadRequest, errInvalidParams, "invalid params",
			"_meta."+metaClientCaps+" is required and must be an object")
	}
	if h != nil {
		if msg := headerMismatch(req, asked, *h); msg != "" {
			return refuse(req.ID, http.StatusBadRequest, errHeaderMismatch, "Header mismatch: "+msg, nil)
		}
	}
	if asked != StatelessVersion {
		return refuse(req.ID, http.StatusBadRequest, errUnsupportedProtocol, "Unsupported protocol version",
			map[string]any{"supported": c.allVersions(), "requested": asked})
	}
	switch req.Method {
	case methodDiscover:
		return resultOf(req.ID, c.statelessResult(map[string]any{
			"supportedVersions": c.allVersions(),
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      c.instructions,
		}, true, cachePublic))
	case methodToolsList:
		// The tools a bus offers depend on the caller, so the list is not
		// shared and is not held back from a change.
		return resultOf(req.ID, c.statelessResult(toolsList(bus), true, cachePrivate))
	case methodToolsCall:
		return c.statelessToolsCall(ctx, bus, req)
	default:
		return refuse(req.ID, http.StatusNotFound, errMethodNotFound, "method not found", req.Method)
	}
}

// statelessToolsCall is handleToolsCall in the shape of the stateless
// revision: an unknown tool is invalid params, as the tools page shows it,
// and a result says it is complete.
func (c *Core) statelessToolsCall(ctx context.Context, bus Bus, req rpcRequest) *rpcResponse {
	name, args, bad := splitToolsCall(req)
	if bad != nil {
		return bad
	}
	res, err := callTool(ctx, bus, name, args)
	if err != nil {
		if errors.Is(err, errUnknownTool) {
			return errorOf(req.ID, errInvalidParams, "unknown tool", name)
		}
		return resultOf(req.ID, c.statelessResult(toolErrorResult(err.Error()), false, ""))
	}
	return resultOf(req.ID, c.statelessResult(res, false, ""))
}

// statelessResult adds what every result of the revision carries: resultType,
// the server's identity in `_meta` and, for a cacheable one, ttlMs and
// cacheScope. ttlMs is 0: nothing here may be kept.
func (c *Core) statelessResult(res map[string]any, cacheable bool, scope string) map[string]any {
	res["resultType"] = resultComplete
	res["_meta"] = map[string]any{
		metaServerInfo: map[string]any{"name": c.serverName, "version": version.Version},
	}
	if cacheable {
		res["ttlMs"] = 0
		res["cacheScope"] = scope
	}
	return res
}

// headerMismatch names the first way h disagrees with the request, or "".
// The headers are required, and a name that is not plain ASCII arrives in the
// base64 sentinel form.
func headerMismatch(req rpcRequest, asked string, h RequestHeaders) string {
	switch {
	case h.ProtocolVersion == "":
		return "the MCP-Protocol-Version header is missing"
	case h.ProtocolVersion != asked:
		return "the MCP-Protocol-Version header does not match the protocol version of the body"
	case h.Method == "":
		return "the Mcp-Method header is missing"
	case h.Method != req.Method:
		return "the Mcp-Method header does not match the method of the body"
	case req.Method != methodToolsCall:
		return ""
	}
	var p struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(req.Params, &p)
	if h.Name == "" {
		return "the Mcp-Name header is missing"
	}
	name, ok := decodeHeaderValue(h.Name)
	if !ok || name != p.Name {
		return "the Mcp-Name header does not match the tool name of the body"
	}
	return ""
}

// decodeHeaderValue returns the value of a header that may be in the base64
// sentinel form; ok is false for a sentinel that does not decode.
func decodeHeaderValue(v string) (string, bool) {
	if !strings.HasPrefix(v, base64Prefix) || !strings.HasSuffix(v, base64Suffix) ||
		len(v) < len(base64Prefix)+len(base64Suffix) {
		return v, true
	}
	raw, err := base64.StdEncoding.DecodeString(v[len(base64Prefix) : len(v)-len(base64Suffix)])
	if err != nil {
		return "", false
	}
	return string(raw), true
}
