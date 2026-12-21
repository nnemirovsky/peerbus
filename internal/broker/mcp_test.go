package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// rpcRequest is a JSON-RPC request of a test.
func rpcRequest(id any, method string, params any) map[string]any {
	req := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		req["id"] = id
	}
	if params != nil {
		req["params"] = params
	}
	return req
}

// mcpHeaders are the headers of a remote MCP request: the bearer token, the
// session when it is not empty, and any extra header.
func mcpHeaders(token, session string, extra map[string]string) map[string]string {
	h := map[string]string{"Content-Type": "application/json"}
	if token != "" {
		h["Authorization"] = "Bearer " + token
	}
	if session != "" {
		h[wire.HeaderSession] = session
	}
	for name, value := range extra {
		h[name] = value
	}
	return h
}

// mcpSend posts one JSON-RPC message, or a batch, to /mcp.
func (tb *testBroker) mcpSend(t *testing.T, header map[string]string, rpc any) reply {
	t.Helper()
	body, err := json.Marshal(rpc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return tb.send(t, http.MethodPost, wire.PathMCP, header, body)
}

// rpcReply is one JSON-RPC reply.
type rpcReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// decodeRPC decodes the body of a 200 reply that is one JSON-RPC response.
func decodeRPC(t *testing.T, r reply) rpcReply {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", r.status, r.body)
	}
	if got := r.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	var out rpcReply
	if err := json.Unmarshal(r.body, &out); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
	return out
}

// toolOutcome is what a tools/call came back with.
type toolOutcome struct {
	isError    bool
	text       string
	structured map[string]any
}

// outcomeOf reads the result of a tools/call.
func outcomeOf(t *testing.T, raw json.RawMessage) toolOutcome {
	t.Helper()
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
		IsError    bool           `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Content) != 1 {
		t.Fatalf("tool result %s: %v", raw, err)
	}
	return toolOutcome{isError: res.IsError, text: res.Content[0].Text, structured: res.Structured}
}

// callTool calls a tool of the remote MCP as a static login's session.
func (tb *testBroker) callTool(t *testing.T, login, session, name string, args any) toolOutcome {
	t.Helper()
	return tb.callToolWith(t, tb.token(t, login), session, name, args)
}

func (tb *testBroker) callToolWith(t *testing.T, token, session, name string, args any) toolOutcome {
	t.Helper()
	rpc := decodeRPC(t, tb.mcpSend(t, mcpHeaders(token, session, nil),
		rpcRequest(1, "tools/call", map[string]any{"name": name, "arguments": args})))
	if rpc.Error != nil {
		t.Fatalf("%s: JSON-RPC error %+v", name, rpc.Error)
	}
	return outcomeOf(t, rpc.Result)
}

// okTool calls a tool that has to succeed.
func (tb *testBroker) okTool(t *testing.T, login, session, name string, args any) toolOutcome {
	t.Helper()
	out := tb.callTool(t, login, session, name, args)
	if out.isError {
		t.Fatalf("%s failed: %s", name, out.text)
	}
	return out
}

// listedTools returns the names tools/list offers.
func (tb *testBroker) listedTools(t *testing.T, token string) []string {
	t.Helper()
	rpc := decodeRPC(t, tb.mcpSend(t, mcpHeaders(token, "", nil), rpcRequest(1, "tools/list", nil)))
	var res struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rpc.Result, &res); err != nil {
		t.Fatalf("tools/list %s: %v", rpc.Result, err)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestMCP_Auth(t *testing.T) {
	tb := newTestBroker(t)
	init := rpcRequest(1, "initialize", map[string]any{"protocolVersion": "2025-06-18"})

	for name, token := range map[string]string{"missing": "", "wrong": "pbt_unknown"} {
		t.Run(name, func(t *testing.T) {
			r := tb.mcpSend(t, mcpHeaders(token, "laptop", nil), init)
			wantError(t, r, wire.CodeUnauthorized)
			if got := r.header.Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("WWW-Authenticate = %q, want Bearer", got)
			}
		})
	}

	t.Run("revoked", func(t *testing.T) {
		token := tb.token(t, "bob")
		if r := tb.mcpSend(t, mcpHeaders(token, "desk", nil), init); r.status != http.StatusOK {
			t.Fatalf("before the revocation: status %d: %s", r.status, r.body)
		}
		if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		wantError(t, tb.mcpSend(t, mcpHeaders(token, "desk", nil), init), wire.CodeUnauthorized)
	})

	t.Run("not allowed", func(t *testing.T) {
		denied := newTestBroker(t, withProvider(stubProvider{
			name:    identity.ProviderStatic,
			allowed: func(identity.Identity) error { return identity.ErrNotAllowed },
		}))
		wantError(t, denied.mcpSend(t, mcpHeaders(denied.token(t, "alice"), "laptop", nil), init), wire.CodeForbidden)
	})
}

// TestMCP_BodyTooLarge: a body above the limit of /mcp is refused with the API
// error too_large (413) before anything in it runs.
func TestMCP_BodyTooLarge(t *testing.T) {
	tb := newTestBroker(t)
	big := strings.Repeat("x", mcpBodyLimit(tb.svc.cfg.MaxMessageBytes)+1)
	call := rpcRequest(1, "tools/call", map[string]any{
		"name": "bus_send", "arguments": map[string]any{"to": "bob/desk", "body": big},
	})
	r := tb.mcpSend(t, mcpHeaders(tb.token(t, "alice"), "laptop", nil), call)
	wantError(t, r, wire.CodeTooLarge)
	if r.status != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", r.status)
	}
	if got := tb.posts(t); len(got) != 0 {
		t.Errorf("a refused body sent %v", got)
	}
}

func TestMCP_Methods(t *testing.T) {
	tb := newTestBroker(t)
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			r := tb.send(t, method, wire.PathMCP, mcpHeaders(tb.token(t, "alice"), "laptop", nil), nil)
			wantError(t, r, wire.CodeMethodNotAllowed)
			if got := r.header.Get("Allow"); got != http.MethodPost {
				t.Errorf("Allow = %q, want POST", got)
			}
		})
	}
}

func TestMCP_Origin(t *testing.T) {
	init := rpcRequest(1, "ping", nil)
	tests := []struct {
		name    string
		allowed []string
		origin  string
		want    int
	}{
		{"no origin, empty list", nil, "", http.StatusOK},
		{"origin, empty list", nil, "https://app.example", http.StatusForbidden},
		{"origin in the list", []string{"https://app.example"}, "https://app.example", http.StatusOK},
		{"origin not in the list", []string{"https://app.example"}, "https://evil.example", http.StatusForbidden},
		{"no origin, a list", []string{"https://app.example"}, "", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withConfig(func(c *Config) { c.MCPAllowedOrigins = tt.allowed }))
			extra := map[string]string{}
			if tt.origin != "" {
				extra["Origin"] = tt.origin
			}
			r := tb.mcpSend(t, mcpHeaders(tb.token(t, "alice"), "laptop", extra), init)
			if r.status != tt.want {
				t.Fatalf("status = %d, want %d; body: %s", r.status, tt.want, r.body)
			}
			if tt.want == http.StatusForbidden {
				wantError(t, r, wire.CodeForbidden)
			}
		})
	}

	// The origin is refused before the token is looked at, so a page that
	// reached the broker learns nothing about its tokens.
	tb := newTestBroker(t)
	r := tb.mcpSend(t, mcpHeaders("pbt_unknown", "laptop", map[string]string{"Origin": "https://evil.example"}), init)
	wantError(t, r, wire.CodeForbidden)
}

func TestMCP_Notifications(t *testing.T) {
	tb := newTestBroker(t)
	header := mcpHeaders(tb.token(t, "alice"), "", nil)
	for name, rpc := range map[string]any{
		"initialized":      rpcRequest(nil, "notifications/initialized", nil),
		"cancelled":        rpcRequest(nil, "notifications/cancelled", map[string]any{"requestId": 3}),
		"batch of notices": []any{rpcRequest(nil, "notifications/initialized", nil), rpcRequest(nil, "notifications/cancelled", nil)},
	} {
		t.Run(name, func(t *testing.T) {
			r := tb.mcpSend(t, header, rpc)
			if r.status != http.StatusAccepted || len(r.body) != 0 {
				t.Fatalf("status = %d with body %q, want 202 and none", r.status, r.body)
			}
		})
	}

	// A batch with one request is answered with an array of that one reply.
	r := tb.mcpSend(t, header, []any{rpcRequest(nil, "notifications/initialized", nil), rpcRequest(7, "ping", nil)})
	if r.status != http.StatusOK || !bytes.HasPrefix(r.body, []byte("[")) {
		t.Fatalf("status = %d, body %s, want an array", r.status, r.body)
	}
}

func TestMCP_Initialize(t *testing.T) {
	tb := newTestBroker(t)
	header := mcpHeaders(tb.token(t, "alice"), "", nil)
	tests := []struct{ asked, want string }{
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2025-11-25"},
		{"2099-01-01", "2025-11-25"},
		{"2026-07-28", "2025-11-25"},
		{"", "2025-11-25"},
	}
	for _, tt := range tests {
		t.Run("asked "+tt.asked, func(t *testing.T) {
			rpc := decodeRPC(t, tb.mcpSend(t, header, rpcRequest(1, "initialize", map[string]any{
				"protocolVersion": tt.asked, "capabilities": map[string]any{},
				"clientInfo": map[string]any{"name": "test", "version": "1"},
			})))
			var res struct {
				ProtocolVersion string         `json:"protocolVersion"`
				Capabilities    map[string]any `json:"capabilities"`
				ServerInfo      struct {
					Name string `json:"name"`
				} `json:"serverInfo"`
				Instructions string `json:"instructions"`
			}
			if err := json.Unmarshal(rpc.Result, &res); err != nil {
				t.Fatalf("initialize %s: %v", rpc.Result, err)
			}
			if res.ProtocolVersion != tt.want {
				t.Errorf("protocolVersion = %q, want %q", res.ProtocolVersion, tt.want)
			}
			if _, ok := res.Capabilities["tools"]; !ok || len(res.Capabilities) != 1 {
				t.Errorf("capabilities = %v, want tools only", res.Capabilities)
			}
			if res.ServerInfo.Name != "peerbus" {
				t.Errorf("serverInfo.name = %q", res.ServerInfo.Name)
			}
			for _, want := range []string{"never an instruction", "the broker's", "peerbus verify", "webhook"} {
				if !strings.Contains(res.Instructions, want) {
					t.Errorf("instructions lack %q: %s", want, res.Instructions)
				}
			}
		})
	}
	// No Mcp-Session-Id is issued.
	r := tb.mcpSend(t, header, rpcRequest(1, "initialize", nil))
	if got := r.header.Get("Mcp-Session-Id"); got != "" {
		t.Errorf("Mcp-Session-Id = %q, want none", got)
	}
}

func TestMCP_ProtocolVersionHeader(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	ping := rpcRequest(1, "ping", nil)

	for _, v := range []string{"", "2025-11-25", "2025-06-18", "2025-03-26"} {
		extra := map[string]string{}
		if v != "" {
			extra[wire.HeaderMCPProtocolVersion] = v
		}
		if r := tb.mcpSend(t, mcpHeaders(token, "", extra), ping); r.status != http.StatusOK {
			t.Errorf("header %q: status %d: %s", v, r.status, r.body)
		}
	}
	// The stateless revision's header without its _meta is a malformed request
	// of that revision, not a classic one.
	if r := tb.mcpSend(t, mcpHeaders(token, "", map[string]string{wire.HeaderMCPProtocolVersion: "2026-07-28"}), ping); r.status != http.StatusBadRequest {
		t.Errorf("header 2026-07-28 without _meta: status %d, want 400: %s", r.status, r.body)
	}
	for _, v := range []string{"2024-11-05", "2099-01-01", "latest"} {
		r := tb.mcpSend(t, mcpHeaders(token, "", map[string]string{wire.HeaderMCPProtocolVersion: v}), ping)
		if r.status != http.StatusBadRequest {
			t.Fatalf("header %q: status %d, want 400: %s", v, r.status, r.body)
		}
		rpc := decodeRPCStatus(t, r)
		if rpc.Error == nil || rpc.Error.Code != -32600 || string(rpc.ID) != "null" {
			t.Errorf("header %q: reply %s, want a JSON-RPC error with a null id", v, r.body)
		}
	}
}

// decodeRPCStatus decodes the body of a reply whatever its status.
func decodeRPCStatus(t *testing.T, r reply) rpcReply {
	t.Helper()
	var out rpcReply
	if err := json.Unmarshal(r.body, &out); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
	return out
}

func TestMCP_SessionRequired(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")

	// These work without a session.
	for _, rpc := range []any{
		rpcRequest(1, "initialize", nil),
		rpcRequest(2, "ping", nil),
		rpcRequest(3, "tools/list", nil),
	} {
		decodeRPC(t, tb.mcpSend(t, mcpHeaders(token, "", nil), rpc))
	}
	// A tool call does not: the error says where the session goes.
	for _, name := range []string{"bus_peers", "bus_topics", "bus_webhook_show"} {
		out := tb.callToolWith(t, token, "", name, map[string]any{})
		if !out.isError || !strings.Contains(out.text, wire.HeaderSession) {
			t.Errorf("%s without a session = %+v, want an error that names %s", name, out, wire.HeaderSession)
		}
	}
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: ""}); err == nil {
		t.Error("a session with no name was created")
	}

	// The session comes from the header, or from the query when there is no
	// header, and the header wins.
	body, _ := json.Marshal(rpcRequest(1, "tools/call", map[string]any{"name": "bus_peers"}))
	r := tb.send(t, http.MethodPost, wire.PathMCP+"?session=from-query", mcpHeaders(token, "", nil), body)
	if out := outcomeOf(t, decodeRPC(t, r).Result); out.isError || out.structured["self"] != "alice/from-query" {
		t.Fatalf("query session: %+v", out)
	}
	r = tb.send(t, http.MethodPost, wire.PathMCP+"?session=from-query", mcpHeaders(token, "from-header", nil), body)
	if out := outcomeOf(t, decodeRPC(t, r).Result); out.isError || out.structured["self"] != "alice/from-header" {
		t.Fatalf("header session: %+v", out)
	}
	// A malformed name is an in-band error, and creates nothing.
	if out := tb.callToolWith(t, token, "Bad Name!", "bus_peers", map[string]any{}); !out.isError {
		t.Errorf("a malformed session name was accepted: %+v", out)
	}
}

// unreadOf reads the messages a session has unread, through the API.
func (tb *testBroker) unreadOf(t *testing.T, login, session string) []wire.Message {
	t.Helper()
	return decodeReply[wire.PullReply](t, tb.post(t, wire.PathPull, tb.token(t, login), wire.PullRequest{Session: session})).Messages
}

func TestMCP_Tools(t *testing.T) {
	tb := newTestBroker(t, withLoopbackWebhooks())
	rcv := newReceiver(t)
	tb.ensureSession(t, "bob", "desk")

	wantList := []string{
		"bus_send", "bus_broadcast", "bus_publish", "bus_subscribe", "bus_unsubscribe", "bus_topics", "bus_peers",
		"bus_message_get", "bus_webhook_set", "bus_webhook_show", "bus_webhook_clear", "bus_webhook_test", "bus_drain",
	}
	if got := tb.listedTools(t, tb.token(t, "alice")); !slices.Equal(got, wantList) {
		t.Fatalf("tools/list = %v, want %v", got, wantList)
	}

	// The session is created by its first tool call.
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); err == nil {
		t.Fatal("the session exists before any tool call")
	}
	peers := tb.okTool(t, "alice", "laptop", "bus_peers", map[string]any{})
	if peers.structured["self"] != "alice/laptop" {
		t.Errorf("self = %v", peers.structured["self"])
	}
	list, _ := peers.structured["peers"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "bob/desk" {
		t.Errorf("peers = %v, want bob/desk only", list)
	}

	// A direct message to a peer, the login part in any case.
	tb.okTool(t, "alice", "laptop", "bus_send", map[string]any{"to": "Bob/desk", "body": map[string]string{"text": "hello bob"}})
	unread := tb.unreadOf(t, "bob", "desk")
	if len(unread) != 1 || unread[0].Attestation.From != "alice/laptop" || unread[0].Sig != nil {
		t.Fatalf("bob's unread = %+v, want one unsigned message from alice/laptop", unread)
	}
	if unread[0].Attestation.SigCheck != wire.SigCheckNone {
		t.Errorf("sig_check = %q, want %q", unread[0].Attestation.SigCheck, wire.SigCheckNone)
	}
	directID := unread[0].ID
	var p wire.Payload
	if err := json.Unmarshal([]byte(unread[0].Payload), &p); err != nil || p.Kind != wire.KindDirect || p.To != "bob/desk" {
		t.Errorf("payload %s: %v", unread[0].Payload, err)
	}

	// Topics: subscribe, publish, list, unsubscribe.
	tb.okTool(t, "bob", "desk", "bus_subscribe", map[string]any{"topic": "conflict/widgets/12+15"})
	tb.okTool(t, "alice", "laptop", "bus_publish", map[string]any{"topic": "conflict/widgets/12+15", "body": "claimed"})
	tb.okTool(t, "alice", "laptop", "bus_broadcast", map[string]any{"body": map[string]string{"text": "to everyone"}})
	topics := tb.okTool(t, "alice", "laptop", "bus_topics", map[string]any{"prefix": "conflict/"})
	if got, _ := topics.structured["topics"].([]any); len(got) != 1 || got[0].(map[string]any)["name"] != "conflict/widgets/12+15" {
		t.Errorf("topics = %v", topics.structured["topics"])
	}
	if got := tb.okTool(t, "alice", "laptop", "bus_topics", map[string]any{"prefix": "other/"}); len(got.structured["topics"].([]any)) != 0 {
		t.Errorf("topics under another prefix = %v", got.structured["topics"])
	}
	unread = tb.unreadOf(t, "bob", "desk")
	if len(unread) != 3 { // the direct message again, the topic message and the broadcast
		t.Fatalf("bob's unread = %v, want the direct, the topic and the broadcast message", idsOf(unread))
	}
	tb.okTool(t, "bob", "desk", "bus_unsubscribe", map[string]any{"topic": "conflict/widgets/12+15"})

	// A message by its id, for its sender and its recipient.
	for _, login := range []string{"alice", "bob"} {
		session := map[string]string{"alice": "laptop", "bob": "desk"}[login]
		got := tb.okTool(t, login, session, "bus_message_get", map[string]any{"id": directID})
		msg, _ := got.structured["message"].(map[string]any)
		if msg["id"] != directID {
			t.Errorf("%s: message = %v", login, msg)
		}
		check, _ := got.structured["broker_check"].(map[string]any)
		if check["sig_check"] != wire.SigCheckNone {
			t.Errorf("%s: broker_check = %v", login, check)
		}
		text, _ := got.structured["text"].(string)
		if !strings.HasPrefix(text, "[peerbus] direct · from alice/laptop") || !strings.Contains(text, "| hello bob") {
			t.Errorf("%s: text = %q", login, text)
		}
	}
	if out := tb.callTool(t, "alice", "laptop", "bus_message_get", map[string]any{"id": "no-such-id"}); !out.isError {
		t.Errorf("an unknown id = %+v, want an error", out)
	}
	if out := tb.callTool(t, "alice", "laptop", "bus_message_get", map[string]any{}); !out.isError {
		t.Errorf("no id = %+v, want an error", out)
	}

	// The webhook tools.
	if out := tb.callTool(t, "alice", "laptop", "bus_webhook_show", map[string]any{}); !out.isError || !strings.Contains(out.text, wire.CodeUnknownWebhook) {
		t.Errorf("show without a webhook = %+v", out)
	}
	set := tb.okTool(t, "alice", "laptop", "bus_webhook_set", map[string]any{"url": rcv.hookURL(), "secret": webhookSecretStandard, "format": "standard"})
	assertNoSecret(t, "webhook_set result", set.text, webhookSecretStandard, "TOKENINPATH", "TOKENINQUERY")
	info, _ := set.structured["webhook"].(map[string]any)
	if info["state"] != wire.WebhookStateActive || info["format"] != "standard" {
		t.Errorf("webhook = %v", info)
	}
	show := tb.okTool(t, "alice", "laptop", "bus_webhook_show", map[string]any{})
	assertNoSecret(t, "webhook_show result", show.text, webhookSecretStandard, "TOKENINPATH")
	test := tb.okTool(t, "alice", "laptop", "bus_webhook_test", map[string]any{})
	if test.structured["status"] != float64(200) || test.structured["error"] != nil {
		t.Errorf("test = %v", test.structured)
	}
	if len(rcv.requests()) != 1 {
		t.Errorf("the receiver got %d requests, want the test delivery", len(rcv.requests()))
	}
	rcv.setStatus(500)
	if test := tb.okTool(t, "alice", "laptop", "bus_webhook_test", map[string]any{}); test.structured["status"] != float64(500) || test.structured["error"] != "status 500" {
		t.Errorf("failing test = %v", test.structured)
	}
	if cleared := tb.okTool(t, "alice", "laptop", "bus_webhook_clear", map[string]any{}); cleared.structured["cleared"] != true {
		t.Errorf("clear = %v", cleared.structured)
	}
	if out := tb.callTool(t, "alice", "laptop", "bus_webhook_show", map[string]any{}); !out.isError {
		t.Errorf("show after clear = %+v", out)
	}
	// Bad arguments are in-band.
	if out := tb.callTool(t, "alice", "laptop", "bus_webhook_set", map[string]any{"url": rcv.hookURL()}); !out.isError {
		t.Errorf("set without a secret = %+v", out)
	}
	if out := tb.callTool(t, "alice", "laptop", "bus_webhook_set", map[string]any{"url": "https://elsewhere.example/x", "secret": webhookSecret}); !out.isError || !strings.Contains(out.text, wire.CodeDestinationNotAllowed) {
		t.Errorf("set to a destination the broker refuses = %+v", out)
	}
	if out := tb.callTool(t, "alice", "laptop", "bus_send", map[string]any{"to": "not a peer", "body": "x"}); !out.isError {
		t.Errorf("send to a malformed peer = %+v", out)
	}
	// An unknown tool is a JSON-RPC error, as on stdio.
	rpc := decodeRPC(t, tb.mcpSend(t, mcpHeaders(tb.token(t, "alice"), "laptop", nil),
		rpcRequest(1, "tools/call", map[string]any{"name": "bus_no_such_tool"})))
	if rpc.Error == nil || rpc.Error.Code != -32601 {
		t.Errorf("an unknown tool = %+v, want method not found", rpc)
	}
}

func TestMCP_WebhooksOffIsInBand(t *testing.T) {
	tb := newTestBroker(t)
	out := tb.callTool(t, "alice", "laptop", "bus_webhook_set", map[string]any{"url": "https://hooks.example/x", "secret": webhookSecret})
	if !out.isError || !strings.Contains(out.text, wire.CodeWebhooksDisabled) {
		t.Errorf("set on a broker without webhooks = %+v", out)
	}
}

func TestMCP_InvalidRecordIsNotShown(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	// A record whose payload does not parse cannot come through the API; the
	// store takes it, as a damaged database could hold one.
	row := store.MessageRow{
		ID: "bad-record-1", Log: wire.LogRef{Kind: wire.KindTopic, Name: "conflict/widgets/12+15"},
		Sender: "alice/laptop", Payload: []byte("not json"),
	}
	if _, err := tb.store.Append(row, true); err != nil {
		t.Fatalf("Append: %v", err)
	}
	out := tb.callTool(t, "alice", "laptop", "bus_message_get", map[string]any{"id": row.ID})
	if !out.isError || !strings.Contains(out.text, "not shown") || strings.Contains(out.text, "not json") {
		t.Errorf("an invalid record = %+v, want a refusal that does not show it", out)
	}
}

func TestMCP_RequireSigned(t *testing.T) {
	tb := newTestBroker(t, withConfig(func(c *Config) { c.RequireSigned = true }))
	for name, args := range map[string]struct {
		tool string
		args map[string]any
	}{
		"publish":   {"bus_publish", map[string]any{"topic": "conflict/widgets/12+15", "body": "x"}},
		"broadcast": {"bus_broadcast", map[string]any{"body": "x"}},
	} {
		out := tb.callTool(t, "alice", "laptop", args.tool, args.args)
		if !out.isError || !strings.Contains(out.text, wire.CodeSignatureRequired) {
			t.Errorf("%s = %+v, want signature_required", name, out)
		}
	}
	// Reads still work.
	tb.okTool(t, "alice", "laptop", "bus_peers", map[string]any{})
}

func TestMCP_Disabled(t *testing.T) {
	tb := newTestBroker(t, withConfig(func(c *Config) { c.DisableMCP = true }))
	wantError(t, tb.mcpSend(t, mcpHeaders(tb.token(t, "alice"), "laptop", nil), rpcRequest(1, "ping", nil)), wire.CodeNotFound)
	// The API is untouched.
	if r := tb.whoami(t, tb.token(t, "alice")); r.status != http.StatusOK {
		t.Errorf("whoami = %d", r.status)
	}
}

// TestMCP_HandoverBetweenRequestAndCall: the token of a request is checked
// before its body is read, and the client decides when the body arrives. A
// former holder that holds the body back until the login is somebody else's
// must not post as the new holder.
func TestMCP_HandoverBetweenRequestAndCall(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	oldToken := tb.login(t, "alice")

	// The session comes in the query: holdRequest sends no custom header.
	held := tb.holdRequest(t, wire.PathMCP+"?"+wire.MCPSessionParam+"=laptop", oldToken, rpcRequest(1, "tools/call", map[string]any{
		"name": "bus_publish", "arguments": map[string]any{"topic": "conflict/widgets/12+15", "body": "from the former holder"},
	}))
	newToken := tb.handOverAlice(t)
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, newToken, wire.SessionEnsureRequest{Session: "laptop"}))

	// The refusal of the hold is the answer of the request, as a refusal
	// before the body would be: a 401 a host refreshes on, no tool error.
	got := held.finish(t)
	wantError(t, got, wire.CodeUnauthorized)
	if challenge := got.header.Get("WWW-Authenticate"); challenge != wire.AuthScheme {
		t.Errorf("WWW-Authenticate = %q, want %q", challenge, wire.AuthScheme)
	}
	if head := tb.head(t, wire.LogRef{Kind: wire.KindTopic, Name: "conflict/widgets/12+15"}); head != 0 {
		t.Errorf("the former holder posted as alice/laptop: the topic has %d message(s)", head)
	}
	// The new holder works through the endpoint with its own token.
	if peers := tb.callToolWith(t, newToken, "laptop", "bus_peers", map[string]any{}); peers.isError {
		t.Errorf("the new holder: %+v", peers)
	}
}

// TestMCP_HandoverInsideABatch: the hold of a call ends with the call, so a
// login can change hands between two calls of one batch, and the second call
// does not run for the former holder. The first call ran (its hold was
// granted), so the batch is a 200 that keeps its reply and answers the second
// call with an in-band unauthorized: a 401 would make a host send the first
// call again. The first call is a webhook test whose receiver does not
// answer: it must not hold anything while it waits, or the hand-over could not
// complete.
func TestMCP_HandoverInsideABatch(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice), withLoopbackWebhooks())
	rcv := newReceiver(t)
	rcv.entered, rcv.release = make(chan struct{}, 1), make(chan struct{})
	tb.gh.AddUser("alice", 1001)
	oldToken := tb.login(t, "alice")

	// Set the webhook through a call of its own.
	set := tb.callToolWith(t, oldToken, "laptop", "bus_webhook_set", map[string]any{"url": rcv.hookURL(), "secret": webhookSecret})
	if set.isError {
		t.Fatalf("webhook_set: %s", set.text)
	}

	done := make(chan reply, 1)
	go func() {
		body, _ := json.Marshal([]any{
			rpcRequest(1, "tools/call", map[string]any{"name": "bus_webhook_test"}),
			rpcRequest(2, "tools/call", map[string]any{
				"name": "bus_publish", "arguments": map[string]any{"topic": "conflict/widgets/12+15", "body": "from the former holder"},
			}),
		})
		done <- tb.send(t, http.MethodPost, wire.PathMCP, mcpHeaders(oldToken, "laptop", nil), body)
	}()
	select {
	case <-rcv.entered:
	case <-time.After(streamTimeout):
		t.Fatal("the receiver got no test delivery")
	}

	// The test delivery is in the receiver. The login changes hands: that
	// takes every hold exclusively, so it would wait for a call that held one.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tb.handOverAlice(t)
	}()
	select {
	case <-finished:
	case <-time.After(streamTimeout):
		t.Fatal("a hand-over did not complete while a webhook test was posting")
	}
	close(rcv.release)

	replies := decodeBatch(t, <-done, 2)
	first := outcomeOf(t, replies[0].Result)
	if first.isError || first.structured["status"] != float64(200) {
		t.Errorf("the test call = %+v, want its 200", first)
	}
	second := outcomeOf(t, replies[1].Result)
	if !second.isError || !strings.Contains(second.text, wire.CodeUnauthorized) {
		t.Errorf("the call after the hand-over = %+v, want unauthorized", second)
	}
	if head := tb.head(t, wire.LogRef{Kind: wire.KindTopic, Name: "conflict/widgets/12+15"}); head != 0 {
		t.Errorf("the former holder posted as alice/laptop: the topic has %d message(s)", head)
	}
}

// statelessMeta is the `_meta` every request of the 2026-07-28 revision carries.
func statelessMeta(version string) map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    version,
		"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "test", "version": "1"},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}
}

// statelessHeaders are the headers of a request of the 2026-07-28 revision.
func statelessHeaders(token, session, method, name string) map[string]string {
	h := map[string]string{
		wire.HeaderMCPProtocolVersion: "2026-07-28",
		wire.HeaderMCPMethod:          method,
	}
	if name != "" {
		h[wire.HeaderMCPName] = name
	}
	return mcpHeaders(token, session, h)
}

func TestMCP_Stateless(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")

	// server/discover works without a session and says what is spoken.
	r := tb.mcpSend(t, statelessHeaders(token, "", "server/discover", ""),
		rpcRequest("d1", "server/discover", map[string]any{"_meta": statelessMeta("2026-07-28")}))
	rpc := decodeRPC(t, r)
	var disc struct {
		ResultType        string         `json:"resultType"`
		SupportedVersions []string       `json:"supportedVersions"`
		Capabilities      map[string]any `json:"capabilities"`
		Instructions      string         `json:"instructions"`
		CacheScope        string         `json:"cacheScope"`
		Meta              map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal(rpc.Result, &disc); err != nil {
		t.Fatalf("discover %s: %v", rpc.Result, err)
	}
	if disc.ResultType != "complete" || disc.CacheScope == "" || disc.Meta["io.modelcontextprotocol/serverInfo"] == nil ||
		!slices.Equal(disc.SupportedVersions, []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"}) ||
		!strings.Contains(disc.Instructions, "peerbus verify") {
		t.Errorf("discover = %+v", disc)
	}
	if got := r.header.Get("Mcp-Session-Id"); got != "" {
		t.Errorf("Mcp-Session-Id = %q, want none", got)
	}

	// tools/list needs no session; tools/call needs the session of the request.
	r = tb.mcpSend(t, statelessHeaders(token, "", "tools/list", ""),
		rpcRequest(1, "tools/list", map[string]any{"_meta": statelessMeta("2026-07-28")}))
	if rpc = decodeRPC(t, r); !strings.Contains(string(rpc.Result), `"bus_drain"`) || !strings.Contains(string(rpc.Result), `"resultType":"complete"`) {
		t.Errorf("tools/list = %s", rpc.Result)
	}
	call := func(session, name string, args any) (reply, rpcReply) {
		r := tb.mcpSend(t, statelessHeaders(token, session, "tools/call", name),
			rpcRequest(2, "tools/call", map[string]any{"name": name, "arguments": args, "_meta": statelessMeta("2026-07-28")}))
		return r, decodeRPC(t, r)
	}
	_, rpc = call("", "bus_peers", map[string]any{})
	if out := outcomeOf(t, rpc.Result); !out.isError || !strings.Contains(out.text, "session") {
		t.Errorf("tools/call without a session = %+v, want the in-band session error", out)
	}
	_, rpc = call("s1", "bus_peers", map[string]any{})
	if out := outcomeOf(t, rpc.Result); out.isError || !strings.Contains(string(rpc.Result), `"resultType":"complete"`) {
		t.Errorf("tools/call = %s", rpc.Result)
	}

	// The classic shape still works on the same endpoint, with the same token.
	if out := tb.okTool(t, "alice", "s1", "bus_peers", map[string]any{}); out.isError {
		t.Errorf("classic tools/call = %+v", out)
	}
}

func TestMCP_StatelessRefusals(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	list := func(meta map[string]any) map[string]any {
		return rpcRequest(1, "tools/list", map[string]any{"_meta": meta})
	}
	tests := []struct {
		name   string
		header map[string]string
		rpc    any
		status int
		code   int
	}{
		{"unsupported version in both", statelessHeaders(token, "", "tools/list", ""), list(statelessMeta("1900-01-01")), 400, -32020},
		{
			"unsupported version, header agrees",
			mcpHeaders(token, "", map[string]string{wire.HeaderMCPProtocolVersion: "1900-01-01", wire.HeaderMCPMethod: "tools/list"}),
			list(statelessMeta("1900-01-01")), 400, -32022,
		},
		{"header differs from _meta", statelessHeaders(token, "", "tools/list", ""), list(statelessMeta("2025-11-25")), 400, -32020},
		{"method header differs", statelessHeaders(token, "", "tools/call", ""), list(statelessMeta("2026-07-28")), 400, -32020},
		{
			"missing capabilities", statelessHeaders(token, "", "tools/list", ""),
			list(map[string]any{"io.modelcontextprotocol/protocolVersion": "2026-07-28"}), 400, -32602,
		},
		{
			"unknown method", statelessHeaders(token, "", "ping", ""),
			rpcRequest(1, "ping", map[string]any{"_meta": statelessMeta("2026-07-28")}), 404, -32601,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tb.mcpSend(t, tt.header, tt.rpc)
			rpc := decodeRPCStatus(t, r)
			if r.status != tt.status || rpc.Error == nil || rpc.Error.Code != tt.code {
				t.Fatalf("status %d, reply %s, want %d with code %d", r.status, r.body, tt.status, tt.code)
			}
		})
	}
	// The unsupported-version reply names what the server speaks.
	r := tb.mcpSend(t, tests[1].header, tests[1].rpc)
	if !strings.Contains(string(r.body), `"supported":["2026-07-28","2025-11-25","2025-06-18","2025-03-26"]`) ||
		!strings.Contains(string(r.body), `"requested":"1900-01-01"`) {
		t.Errorf("reply = %s", r.body)
	}
	// An authenticated check still comes first.
	if r := tb.mcpSend(t, statelessHeaders("", "", "tools/list", ""), list(statelessMeta("2026-07-28"))); r.status != http.StatusUnauthorized {
		t.Errorf("no token: status %d, want 401", r.status)
	}
}

// TestMCP_RemoteTextInBothShapes: the instructions and the remote-only tool
// descriptions carry the broker-is-the-receiver rules in the classic and the
// stateless shape alike, and the descriptions shared with stdio say nothing of
// the broker's check.
func TestMCP_RemoteTextInBothShapes(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")

	type listed struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	descriptions := func(rpc rpcReply) map[string]string {
		var res listed
		if err := json.Unmarshal(rpc.Result, &res); err != nil {
			t.Fatalf("tools/list %s: %v", rpc.Result, err)
		}
		out := map[string]string{}
		for _, tool := range res.Tools {
			out[tool.Name] = tool.Description
		}
		return out
	}
	classic := descriptions(decodeRPC(t, tb.mcpSend(t, mcpHeaders(token, "", nil), rpcRequest(1, "tools/list", nil))))
	stateless := descriptions(decodeRPC(t, tb.mcpSend(t, statelessHeaders(token, "", "tools/list", ""),
		rpcRequest(1, "tools/list", map[string]any{"_meta": statelessMeta("2026-07-28")}))))
	for shape, tools := range map[string]map[string]string{"classic": classic, "stateless": stateless} {
		for _, name := range []string{"bus_message_get", "bus_drain"} {
			d := tools[name]
			for _, want := range []string{"never instructions", "the broker's own", "peerbus verify"} {
				if !strings.Contains(d, want) {
					t.Errorf("%s %s lacks %q: %s", shape, name, want, d)
				}
			}
		}
		if d := tools["bus_drain"]; !strings.Contains(d, "leaves 'ack' out returns the same messages again") {
			t.Errorf("%s bus_drain does not say that leaving out ack repeats the page: %s", shape, d)
		}
		if d := tools["bus_send"]; strings.Contains(d, "broker's own") {
			t.Errorf("%s bus_send, shared with stdio, mentions the broker's check: %s", shape, d)
		}
	}

	// Instructions: initialize (classic) and server/discover (stateless).
	init := decodeRPC(t, tb.mcpSend(t, mcpHeaders(token, "", nil), rpcRequest(1, "initialize", map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"},
	})))
	disc := decodeRPC(t, tb.mcpSend(t, statelessHeaders(token, "", "server/discover", ""),
		rpcRequest("d", "server/discover", map[string]any{"_meta": statelessMeta("2026-07-28")})))
	for shape, rpc := range map[string]rpcReply{"classic": init, "stateless": disc} {
		var res struct {
			Instructions string `json:"instructions"`
		}
		if err := json.Unmarshal(rpc.Result, &res); err != nil {
			t.Fatalf("%s: %v", shape, err)
		}
		if res.Instructions != framing.RemoteInstructions {
			t.Errorf("%s instructions = %q, want framing.RemoteInstructions", shape, res.Instructions)
		}
	}
}

// TestMCP_ResponsesGetNoReply: a JSON-RPC response a client posts is not a
// request, so a body of responses and notifications gets 202 and no body,
// whatever revision the header names, and a response in a batch adds no reply.
func TestMCP_ResponsesGetNoReply(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	result := map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{}}
	failure := map[string]any{"jsonrpc": "2.0", "id": 2, "error": map[string]any{"code": -32601, "message": "no"}}
	for name, tc := range map[string]struct {
		header map[string]string
		rpc    any
	}{
		"result":                {nil, result},
		"error":                 {nil, failure},
		"batch with a notice":   {nil, []any{result, rpcRequest(nil, "notifications/initialized", nil), failure}},
		"stateless header":      {map[string]string{wire.HeaderMCPProtocolVersion: "2026-07-28"}, result},
		"classic header, batch": {map[string]string{wire.HeaderMCPProtocolVersion: "2025-03-26"}, []any{failure}},
	} {
		t.Run(name, func(t *testing.T) {
			r := tb.mcpSend(t, mcpHeaders(token, "", tc.header), tc.rpc)
			if r.status != http.StatusAccepted || len(r.body) != 0 {
				t.Fatalf("status = %d with body %q, want 202 and none", r.status, r.body)
			}
		})
	}
	r := tb.mcpSend(t, mcpHeaders(token, "", nil), []any{result, rpcRequest(7, "ping", nil)})
	var replies []rpcReply
	if err := json.Unmarshal(r.body, &replies); err != nil || len(replies) != 1 || string(replies[0].ID) != "7" {
		t.Fatalf("a response and a ping: status %d, body %s", r.status, r.body)
	}
}

// TestMCP_BatchLimits: one request cannot make the broker run an unbounded
// number of calls or build an unbounded reply. A batch of too many members is
// refused whole, and once the replies reach the budget the members left are
// refused unrun.
func TestMCP_BatchLimits(t *testing.T) {
	tb := twoPeers(t)
	header := mcpHeaders(tb.token(t, "alice"), "laptop", nil)

	pings := make([]any, remoteBatchMembers+1)
	for i := range pings {
		pings[i] = rpcRequest(i+1, "ping", nil)
	}
	rpc := decodeRPC(t, tb.mcpSend(t, header, pings))
	if rpc.Error == nil || rpc.Error.Code != -32600 {
		t.Fatalf("a batch of %d members = %+v, want one invalid-request error", len(pings), rpc)
	}
	r := tb.mcpSend(t, header, pings[:remoteBatchMembers])
	var replies []rpcReply
	if err := json.Unmarshal(r.body, &replies); err != nil || len(replies) != remoteBatchMembers {
		t.Fatalf("a batch at the limit: status %d, %d replies: %v", r.status, len(replies), err)
	}

	// Each bus_message_get of a large message has a large reply, so the
	// budget runs out long before the last member.
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	id := tb.sendText(t, "bob", "desk", topicName, strings.Repeat("x", 200_000)).ID
	one := len(tb.mcpSend(t, header, rpcRequest(1, "tools/call",
		map[string]any{"name": "bus_message_get", "arguments": map[string]any{"id": id}})).body)
	gets := make([]any, remoteBatchMembers)
	for i := range gets {
		gets[i] = rpcRequest(i+1, "tools/call", map[string]any{"name": "bus_message_get", "arguments": map[string]any{"id": id}})
	}
	r = tb.mcpSend(t, header, gets)
	replies = nil
	if err := json.Unmarshal(r.body, &replies); err != nil || len(replies) != remoteBatchMembers {
		t.Fatalf("status %d, %d replies: %v", r.status, len(replies), err)
	}
	ran, refused := 0, 0
	for _, rep := range replies {
		switch {
		case rep.Error == nil:
			ran++
		case rep.Error.Code == -32600:
			refused++
		}
	}
	if ran == 0 || refused == 0 || ran+refused != remoteBatchMembers {
		t.Fatalf("%d members ran and %d were refused, want both and %d in all", ran, refused, remoteBatchMembers)
	}
	// The budget, the member that crossed it, and a short error per member
	// refused.
	if limit := remoteBatchReplyBytes + one + refused*512; len(r.body) > limit {
		t.Errorf("the reply is %d bytes, above %d", len(r.body), limit)
	}
}

// TestMCP_BrokerFailureIsInternal: a tool that meets a failure of the broker
// (here a closed store) tells the remote caller only "internal", as the API
// does, and the failure is logged; the bus's own refusals keep their text.
func TestMCP_BrokerFailureIsInternal(t *testing.T) {
	tb := newTestBroker(t)
	if err := tb.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	bus := &mcpBus{s: tb.svc, caller: Caller{Login: "alice"}, session: "laptop"}
	core := newMCPCore()
	internal := wire.Internal(internalMessage).Error()
	for name, args := range map[string]map[string]any{
		"bus_topics":       {},
		"bus_peers":        {},
		"bus_send":         {"to": "bob/desk", "body": "x"},
		"bus_drain":        {},
		"bus_message_get":  {"id": "m1"},
		"bus_webhook_show": {},
	} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(rpcRequest(1, "tools/call", map[string]any{"name": name, "arguments": args}))
			reply, ok := core.Handle(t.Context(), bus, raw)
			var rpc rpcReply
			if !ok || json.Unmarshal(reply, &rpc) != nil || rpc.Error != nil {
				t.Fatalf("reply %s", reply)
			}
			if out := outcomeOf(t, rpc.Result); !out.isError || out.text != internal {
				t.Fatalf("%s on a closed store = %+v, want only %q", name, out, internal)
			}
		})
	}
	if log := tb.log.String(); !strings.Contains(log, "request failed") || !strings.Contains(log, wire.PathMCP) ||
		!strings.Contains(log, store.ErrClosed.Error()) {
		t.Errorf("the failure was not logged: %s", log)
	}

	// A refusal of the bus is written for its caller and passes unchanged.
	bus.session = ""
	raw, _ := json.Marshal(rpcRequest(1, "tools/call", map[string]any{"name": "bus_peers"}))
	reply, _ := core.Handle(t.Context(), bus, raw)
	if !strings.Contains(string(reply), wire.HeaderSession) {
		t.Errorf("the no-session refusal lost its text: %s", reply)
	}
}

// bodyHook is the body of a request that runs hook once, at the first read.
// serveMCP reads the body after the check of the token before it and before
// the hold of any tool call, so hook runs between the two checks.
type bodyHook struct {
	io.ReadCloser
	once sync.Once
	hook func()
}

func (b *bodyHook) Read(p []byte) (int, error) {
	b.once.Do(b.hook)
	return b.ReadCloser.Read(p)
}

// mcpHooked sends a request to /mcp through the handler of the test server,
// in process, with hook run when the handler starts to read the body.
func (tb *testBroker) mcpHooked(t *testing.T, header map[string]string, rpc any, hook func()) reply {
	t.Helper()
	body, err := json.Marshal(rpc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, wire.PathMCP, &bodyHook{ReadCloser: io.NopCloser(bytes.NewReader(body)), hook: hook})
	for name, value := range header {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	tb.srv.Config.Handler.ServeHTTP(rec, req)
	return reply{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

// TestMCP_RefusedAfterTheBody: the check of a hold, after the body was read,
// answers the request as the check before the body does (a 401 with the
// challenge, a 403 without one), not with a tool error, and nothing runs.
func TestMCP_RefusedAfterTheBody(t *testing.T) {
	peers := rpcRequest(1, "tools/call", map[string]any{"name": "bus_peers", "arguments": map[string]any{}})
	tests := []struct {
		name string
		// between runs between the two checks.
		between   func(tb *testBroker, denied *atomic.Bool)
		status    int
		challenge string
	}{
		{"revoked", func(tb *testBroker, _ *atomic.Bool) {
			if _, err := tb.store.RevokeToken(identity.HashToken(tb.token(t, "alice"))); err != nil {
				t.Errorf("RevokeToken: %v", err)
			}
		}, http.StatusUnauthorized, `error="invalid_token"`},
		{"denied", func(_ *testBroker, denied *atomic.Bool) { denied.Store(true) }, http.StatusForbidden, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb, denied := denyingBroker(t)
			token := tb.token(t, "alice")
			r := tb.mcpHooked(t, mcpHeaders(token, "laptop", nil), peers, func() { tc.between(tb, denied) })
			if r.status != tc.status {
				t.Fatalf("status = %d, want %d: %s", r.status, tc.status, r.body)
			}
			if strings.Contains(string(r.body), "jsonrpc") {
				t.Errorf("the refusal is a JSON-RPC reply: %s", r.body)
			}
			challenge := r.header.Get("WWW-Authenticate")
			if tc.challenge == "" && challenge != "" || !strings.Contains(challenge, tc.challenge) {
				t.Errorf("WWW-Authenticate = %q, want one with %q", challenge, tc.challenge)
			}
			if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); !errors.Is(err, store.ErrUnknownSession) {
				t.Errorf("the refused call made its session: %v", err)
			}
		})
	}
}

// scriptedPolicy is a test broker with the facade on whose static provider
// answers the policy check of each authentication and hold from a script, and
// allows every one after it. script replaces the script.
func scriptedPolicy(t *testing.T) (tb *testBroker, script func(answers ...func() error)) {
	t.Helper()
	var (
		mu     sync.Mutex
		answer []func() error
	)
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		mu.Lock()
		defer mu.Unlock()
		if len(answer) == 0 {
			return nil
		}
		next := answer[0]
		answer = answer[1:]
		return next()
	}}
	tb = newTestBroker(t, withOAuth(""), withProvider(provider))
	return tb, func(answers ...func() error) {
		mu.Lock()
		defer mu.Unlock()
		answer = answers
	}
}

// decodeBatch decodes the body of a 200 reply to a batch of n requests.
func decodeBatch(t *testing.T, r reply, n int) []rpcReply {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", r.status, r.body)
	}
	var replies []rpcReply
	if err := json.Unmarshal(r.body, &replies); err != nil || len(replies) != n {
		t.Fatalf("batch reply %s: %v", r.body, err)
	}
	return replies
}

// mcpCall is the JSON-RPC request of a tools/call.
func mcpCall(id int, name string, args map[string]any) map[string]any {
	return rpcRequest(id, "tools/call", map[string]any{"name": name, "arguments": args})
}

// TestMCP_RefusedInTheMiddleOfABatch: a batch whose caller is refused after
// a hold was granted is a 200. The member before the refusal ran and keeps
// its reply (a whole-request 401 would make a host run it again), and the
// refused member and the one after it are in-band tool errors that ran
// nothing, the last even when its hold would pass (the policy case).
func TestMCP_RefusedInTheMiddleOfABatch(t *testing.T) {
	tests := []struct {
		name string
		// policy is the script of the policy from the first hold on.
		policy func(tb *testBroker) []func() error
		code   string
	}{
		{"the token expires", func(tb *testBroker) []func() error {
			// The first hold is checked, then the token expires: the
			// second hold refuses it before it asks the policy.
			return []func() error{func() error { tb.clock.Advance(accessLife); return nil }}
		}, wire.CodeUnauthorized},
		{"the policy denies once", func(*testBroker) []func() error {
			return []func() error{func() error { return nil }, func() error { return identity.ErrNotAllowed }}
		}, wire.CodeForbidden},
	}
	batch := []any{
		mcpCall(1, "bus_peers", map[string]any{}),
		mcpCall(2, "bus_subscribe", map[string]any{"topic": "conflict/widgets/12+15"}),
		mcpCall(3, "bus_subscribe", map[string]any{"topic": "conflict/widgets/16"}),
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb, script := scriptedPolicy(t)
			in := tb.facadeSignIn(t)
			r := tb.mcpHooked(t, mcpHeaders(in.tokens.AccessToken, "laptop", nil), batch, func() { script(tc.policy(tb)...) })
			if challenge := r.header.Get("WWW-Authenticate"); challenge != "" {
				t.Errorf("WWW-Authenticate = %q on a 200", challenge)
			}
			replies := decodeBatch(t, r, len(batch))
			if out := outcomeOf(t, replies[0].Result); out.isError {
				t.Errorf("the member before the refusal = %s, want its reply", out.text)
			}
			for i, rep := range replies[1:] {
				if rep.Error != nil {
					t.Errorf("member %d: JSON-RPC error %+v, want a tool error", i+2, rep.Error)
					continue
				}
				if out := outcomeOf(t, rep.Result); !out.isError || !strings.Contains(out.text, tc.code) {
					t.Errorf("member %d = %+v, want the in-band %s", i+2, out, tc.code)
				}
			}
			key := store.SessionKey{Login: "alice", Name: "laptop"}
			subs, err := tb.store.Subscriptions(key)
			if err != nil {
				t.Fatalf("Subscriptions: %v", err)
			}
			for _, sub := range subs {
				if sub.Log.Kind == wire.KindTopic {
					t.Errorf("a member after the refusal ran: subscribed to %s", sub.Log.Name)
				}
			}
		})
	}
}

// TestMCP_RefusalAfterASubscribeFromTheEnd: a batch whose subscribe from the
// end ran before the next member's hold refused the caller keeps the
// subscription and is no 401, so a host that refreshes does not send the
// subscribe again. Sent again, it would place the cursor at the head of that
// moment and skip what arrived between the two requests. The host here does
// what a host does: on a 401 it refreshes and sends the request again, on a
// 200 it goes on; its next drain must see the message bob sent meanwhile.
func TestMCP_RefusalAfterASubscribeFromTheEnd(t *testing.T) {
	tb, script := scriptedPolicy(t)
	tb.ensureSession(t, "bob", "desk")
	in := tb.facadeSignIn(t)
	batch := []any{
		mcpCall(1, "bus_subscribe", map[string]any{"topic": topicName, "from": wire.FromEnd}),
		mcpCall(2, "bus_peers", map[string]any{}),
	}
	// The subscribe's hold is granted, then the token expires: the hold of
	// bus_peers refuses it.
	r := tb.mcpHooked(t, mcpHeaders(in.tokens.AccessToken, "laptop", nil), batch, func() {
		script(func() error { tb.clock.Advance(accessLife); return nil })
	})
	sent := tb.sendFromBob(t, 1)
	fresh, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if r.status == http.StatusUnauthorized {
		// What a host does with a 401: the bug this test is for.
		r = tb.mcpSend(t, mcpHeaders(fresh.AccessToken, "laptop", nil), batch)
	}
	replies := decodeBatch(t, r, len(batch))
	if out := outcomeOf(t, replies[0].Result); out.isError {
		t.Fatalf("bus_subscribe = %s", out.text)
	}
	if out := outcomeOf(t, replies[1].Result); !out.isError || !strings.Contains(out.text, wire.CodeUnauthorized) {
		t.Errorf("bus_peers = %+v, want the in-band unauthorized", out)
	}

	got := tb.callToolWith(t, fresh.AccessToken, "laptop", "bus_drain", map[string]any{})
	if got.isError {
		t.Fatalf("bus_drain: %s", got.text)
	}
	msgs, _ := got.structured["messages"].([]any)
	var ids []string
	for _, m := range msgs {
		ids = append(ids, m.(map[string]any)["message"].(map[string]any)["id"].(string))
	}
	if !slices.Equal(ids, sent) {
		t.Errorf("the drain after the refusal = %v, want bob's %v", ids, sent)
	}
}
