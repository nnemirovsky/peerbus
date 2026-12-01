package broker

import (
	"net/http"
	"slices"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The MCP revisions the remote endpoint speaks. A client that asks for one of
// remoteVersions at initialize gets it, and any other request is answered with
// remoteFallback, as the specification asks. The header of a later request may
// also name remoteStateless, the revision without an initialize.
var remoteVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

const (
	remoteFallback  = "2025-11-25"
	remoteStateless = mcp.StatelessVersion
)

// jsonRPCInvalidRequest is the JSON-RPC code of a request the endpoint refuses
// before it reaches the protocol.
const jsonRPCInvalidRequest = -32600

// What one batch on the remote endpoint may cost. Revision 2025-03-26, the one
// a request without the version header is taken as, has JSON-RPC batches, so
// refusing them on the later revisions alone would bound nothing: a caller
// leaves the header out. A batch therefore has at most remoteBatchMembers
// members, and once its encoded replies reach remoteBatchReplyBytes the
// members left are answered with an error instead of being run. One request
// costs at most that budget plus the reply of one member (a drain page, whose
// payloads the page byte budget bounds), where /v2/pull costs one page.
const (
	remoteBatchMembers    = 32
	remoteBatchReplyBytes = 4 << 20
)

// newMCPCore builds the protocol core of the remote endpoint.
func newMCPCore() *mcp.Core {
	return mcp.NewCore(
		mcp.WithVersions(remoteVersions, remoteFallback),
		mcp.WithCoreInstructions(framing.RemoteInstructions),
		mcp.WithStateless(),
		mcp.WithResponsesIgnored(),
		mcp.WithBatchLimits(remoteBatchMembers, remoteBatchReplyBytes),
	)
}

// originAllowed reports whether the Origin of r is acceptable: none is fine
// (a client that is no browser sends none), and one is accepted only when it is
// in the configured list. It is what keeps a web page, through DNS rebinding,
// from talking to a broker on a private address. The endpoint answers no CORS
// preflight and sends no Access-Control-* header, so a browser page cannot
// call it even from a listed Origin: the list is for clients outside a browser
// that send an Origin header.
func (a *api) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	return slices.ContainsFunc(a.s.cfg.MCPAllowedOrigins, func(allowed string) bool {
		return strings.EqualFold(allowed, origin)
	})
}

// supportedHeaderVersion reports whether v is a revision the endpoint speaks,
// for the MCP-Protocol-Version header of a request.
func supportedHeaderVersion(v string) bool {
	return v == remoteStateless || slices.Contains(remoteVersions, v)
}

// sessionOf returns the session name of a remote MCP request: the header
// wins over the query parameter. It is "" when the request names none.
func sessionOf(r *http.Request) string {
	if name := strings.TrimSpace(r.Header.Get(wire.HeaderSession)); name != "" {
		return name
	}
	return r.URL.Query().Get(wire.MCPSessionParam)
}

// serveMCP answers POST /mcp: one JSON-RPC message, or a batch of them.
//
// In this order it enforces the method ("method_not_allowed" with the Allow
// header, which also covers GET and DELETE: there is no server-initiated
// stream and no session to end), the Origin rule ("forbidden"), the bearer
// token ("unauthorized" with WWW-Authenticate, "forbidden"; checked before the
// body is read) and the protocol version header (400 with a JSON-RPC error).
//
// Nothing here holds the login of the caller across the request: each tool
// call takes the hold for its own store work (mcpBus) and releases it, and the
// reply is written with none held. A body that holds only notifications and
// responses is answered with 202 and no body.
func (a *api) serveMCP(w http.ResponseWriter, r *http.Request) {
	if !a.allowMethod(w, r, http.MethodPost) {
		return
	}
	if !a.originAllowed(r) {
		a.writeError(w, r, wire.Forbidden("this Origin is not allowed: the operator lists the Origins "+
			"this endpoint accepts in "+EnvMCPAllowedOrigins+" (browser pages cannot call it: it answers no CORS preflight)"))
		return
	}
	caller, err := a.s.Authenticate(r.Context(), bearerToken(r))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	body, err := a.readBody(w, r, wire.BodyLimit(a.s.cfg.MaxMessageBytes))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	// A header that names no revision this server speaks is refused, unless
	// the body is in the stateless shape: that one is answered with the
	// error the revision defines for it.
	if v := r.Header.Get(wire.HeaderMCPProtocolVersion); v != "" && !supportedHeaderVersion(v) && !mcp.StatelessShape(body) {
		a.writeMCPRefusal(w, http.StatusBadRequest, "unsupported "+wire.HeaderMCPProtocolVersion+": this server speaks "+
			strings.Join(append(slices.Clone(remoteVersions), remoteStateless), ", "))
		return
	}
	bus := &mcpBus{s: a.s, caller: caller, session: sessionOf(r)}
	reply, status, ok := a.mcp.HandleHTTP(r.Context(), bus, body, mcp.RequestHeaders{
		ProtocolVersion: r.Header.Get(wire.HeaderMCPProtocolVersion),
		Method:          r.Header.Get(wire.HeaderMCPMethod),
		Name:            r.Header.Get(wire.HeaderMCPName),
	})
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	a.writeBody(w, status, reply)
}

// writeMCPRefusal writes a JSON-RPC error with a null id as the reply of a
// request the endpoint refused before it parsed it.
func (a *api) writeMCPRefusal(w http.ResponseWriter, status int, message string) {
	body, err := framing.JSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      nil,
		"error":   map[string]any{"code": jsonRPCInvalidRequest, "message": message},
	})
	if err != nil {
		body = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	a.writeBody(w, status, body)
}
