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
// also name the stateless revision (mcp.StatelessVersion), which has no
// initialize.
var remoteVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

const remoteFallback = "2025-11-25"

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

// mcpBodyLimit returns the limit on the body of POST /mcp for a broker whose
// payload limit is maxMessage bytes: the body of a send of the largest payload
// (wire.BodyLimit), so a bus_send fits, plus the largest ack token a drain
// returns (maxAckTokenBytes), so the ack of the previous bus_drain is never
// refused for its size. The token does not grow with the payload limit: a
// small one would otherwise leave too little room for the ack of a page of
// many long topic names, and every later drain would be refused.
func mcpBodyLimit(maxMessage int) int { return wire.BodyLimit(maxMessage) + maxAckTokenBytes }

// newMCPCore builds the protocol core of the remote endpoint.
func newMCPCore() *mcp.Core {
	return mcp.NewCore(
		mcp.WithVersions(remoteVersions, remoteFallback),
		mcp.WithInstructions(framing.RemoteInstructions),
		mcp.WithRemote(remoteBatchMembers, remoteBatchReplyBytes),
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
// body is read) and the body limit (mcpBodyLimit, "too_large"), each answered with the API
// error object. The protocol version header (400 with a JSON-RPC error) is
// the core's to check (mcp.Core.HandleHTTP).
//
// Nothing here holds the login of the caller across the request: each tool
// call takes the hold for its own store work (mcpBus) and releases it, and the
// reply is written with none held. A body that holds only notifications and
// responses is answered with 202 and no body.
//
// The check of the token that counts is the one of a hold, after the body was
// read. When the first hold of the request refuses the caller, nothing has
// changed state yet (every change runs under a hold), and the request is
// answered as the check before the body would have answered it (401 with the
// challenge, or 403), not with a JSON-RPC reply: a host that refreshes on the
// 401 sends it again and repeats nothing. When a hold refuses the caller after
// one was granted, a member before it may have changed state, and a host that
// sent the batch again would repeat it (a subscribe from the end again skips
// what arrived meanwhile): the replies of the members that ran stand, the
// refused call and the calls after it are in-band tool errors that ran
// nothing, and the request is a 200 (see mcpBus).
func (a *api) serveMCP(w http.ResponseWriter, r *http.Request) {
	if !a.allowMethod(w, r, http.MethodPost) {
		return
	}
	if !a.originAllowed(r) {
		a.writeError(w, r, wire.Forbidden("this Origin is not allowed: the operator lists the Origins "+
			"this endpoint accepts in "+EnvMCPAllowedOrigins+" (browser pages cannot call it: it answers no CORS preflight)"))
		return
	}
	caller, err := a.s.authenticateMCP(r.Context(), bearerToken(r))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	body, err := a.readBody(w, r, mcpBodyLimit(a.s.cfg.MaxMessageBytes))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	bus := &mcpBus{s: a.s, caller: caller, session: sessionOf(r)}
	reply, status, ok := a.mcp.HandleHTTP(r.Context(), bus, body, mcp.RequestHeaders{
		ProtocolVersion: r.Header.Get(wire.HeaderMCPProtocolVersion),
		Method:          r.Header.Get(wire.HeaderMCPMethod),
		Name:            r.Header.Get(wire.HeaderMCPName),
	})
	if refused := bus.refusedRequest(); refused != nil {
		a.writeError(w, r, refused)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	a.writeBody(w, status, reply)
}
