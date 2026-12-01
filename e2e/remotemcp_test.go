//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The two revisions a client of the remote MCP asks for: the classic one
// (initialize) and the stateless one (per-request _meta).
const (
	remoteClassic   = "2025-11-25"
	remoteStateless = "2026-07-28"
)

// remoteMCP is a client of the broker's /mcp endpoint over plain HTTP with a
// bearer token, in one of the two protocol shapes.
type remoteMCP struct {
	t         testing.TB
	b         *broker
	token     string
	session   string
	stateless bool
	nextID    int
}

// startRemoteMCP makes a client for the user's login and a session name, and
// in the classic shape runs the handshake.
func startRemoteMCP(t testing.TB, b *broker, u *user, session string, stateless bool) *remoteMCP {
	t.Helper()
	m := &remoteMCP{t: t, b: b, token: u.token(), session: session, stateless: stateless}
	if stateless {
		return m
	}
	status, body := m.send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": remoteClassic, "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "e2e", "version": "1"},
		},
	}, "initialize", "")
	if status != http.StatusOK || !strings.Contains(string(body), remoteClassic) {
		t.Fatalf("initialize: status %d, body %s, want %s negotiated", status, body, remoteClassic)
	}
	if status, body := m.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, "notifications/initialized", ""); status != http.StatusAccepted {
		t.Fatalf("notifications/initialized: status %d: %s", status, body)
	}
	return m
}

// send posts one JSON-RPC message and returns the status and body.
func (m *remoteMCP) send(msg map[string]any, method, name string) (int, []byte) {
	m.t.Helper()
	raw, err := json.Marshal(msg)
	if err != nil {
		m.t.Fatalf("encode the request: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.b.url+wire.PathMCP, bytes.NewReader(raw))
	if err != nil {
		m.t.Fatalf("build the request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+m.token)
	req.Header.Set(wire.HeaderSession, m.session)
	if m.stateless {
		req.Header.Set(wire.HeaderMCPProtocolVersion, remoteStateless)
		req.Header.Set(wire.HeaderMCPMethod, method)
		if name != "" {
			req.Header.Set(wire.HeaderMCPName, name)
		}
	} else if method != "initialize" {
		req.Header.Set(wire.HeaderMCPProtocolVersion, remoteClassic)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		m.t.Fatalf("post %s: %v", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		m.t.Fatalf("read the reply to %s: %v", method, err)
	}
	return resp.StatusCode, body
}

// rpc sends a request and returns its result; a status other than 200 or a
// JSON-RPC error fails the test.
func (m *remoteMCP) rpc(method string, params map[string]any, name string) json.RawMessage {
	m.t.Helper()
	m.nextID++
	if m.stateless {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    remoteStateless,
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "e2e", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
	}
	status, body := m.send(map[string]any{"jsonrpc": "2.0", "id": m.nextID + 1, "method": method, "params": params}, method, name)
	if status != http.StatusOK {
		m.t.Fatalf("%s: status %d: %s", method, status, body)
	}
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		m.t.Fatalf("%s: %v: %s", method, err, body)
	}
	if out.Error != nil {
		m.t.Fatalf("%s: JSON-RPC error: %s", method, out.Error.Message)
	}
	return out.Result
}

// tools lists the names the broker offers.
func (m *remoteMCP) tools() []string {
	m.t.Helper()
	var res struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(m.rpc("tools/list", map[string]any{}, ""), &res); err != nil {
		m.t.Fatalf("decode tools/list: %v", err)
	}
	names := make([]string, len(res.Tools))
	for i, tool := range res.Tools {
		names[i] = tool.Name
	}
	return names
}

// call calls a tool and returns its structured result.
func (m *remoteMCP) call(name string, args map[string]any) json.RawMessage {
	m.t.Helper()
	structured, failure := m.try(name, args)
	if failure != "" {
		m.t.Fatalf("tool %s failed: %s", name, failure)
	}
	return structured
}

// try calls a tool and returns its structured result, or the text of the
// in-band error it answered with.
func (m *remoteMCP) try(name string, args map[string]any) (structured json.RawMessage, failure string) {
	m.t.Helper()
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	if err := json.Unmarshal(m.rpc("tools/call", map[string]any{"name": name, "arguments": args}, name), &res); err != nil {
		m.t.Fatalf("decode the result of %s: %v", name, err)
	}
	if res.IsError {
		failure = "(no text)"
		if len(res.Content) > 0 {
			failure = res.Content[0].Text
		}
		return nil, failure
	}
	return res.Structured, ""
}

// drain calls bus_drain with an ack token and returns the message ids it
// brought, in order, and the token for the page.
func (m *remoteMCP) drain(ack string) (ids []string, next string) {
	m.t.Helper()
	args := map[string]any{}
	if ack != "" {
		args["ack"] = ack
	}
	var out struct {
		Messages []struct {
			Message struct {
				ID string `json:"id"`
			} `json:"message"`
			BrokerCheck map[string]string `json:"broker_check"`
		} `json:"messages"`
		Ack string `json:"ack"`
	}
	if err := json.Unmarshal(m.call("bus_drain", args), &out); err != nil {
		m.t.Fatalf("decode bus_drain: %v", err)
	}
	for _, msg := range out.Messages {
		if msg.BrokerCheck["sig_check"] == "" {
			m.t.Fatalf("message %s carries no broker check", msg.Message.ID)
		}
		ids = append(ids, msg.Message.ID)
	}
	return ids, out.Ack
}

// TestRemoteMCP runs the remote MCP of a real broker in both protocol
// shapes: the tool list, a send, a drain that comes again until its ack is
// passed, and a webhook set through the tools that then receives pushes.
func TestRemoteMCP(t *testing.T) {
	for _, stateless := range []bool{false, true} {
		name := "classic"
		if stateless {
			name = "stateless"
		}
		t.Run(name, func(t *testing.T) {
			b := startBroker(t, withStatic("alice", "bob"), withWebhooks())
			alice := staticUser(t, b, "alice", "sender")
			bob := staticUser(t, b, "bob", "desk")
			remote := startRemoteMCP(t, b, bob, "remote", stateless)

			have := map[string]bool{}
			for _, n := range remote.tools() {
				have[n] = true
			}
			for _, want := range []string{"bus_send", "bus_publish", "bus_drain", "bus_message_get", "bus_webhook_set", "bus_webhook_show", "bus_webhook_clear", "bus_webhook_test"} {
				if !have[want] {
					t.Fatalf("tools/list lacks %s: %v", want, have)
				}
			}

			// a send from the remote session reaches a CLI session
			remote.call("bus_send", map[string]any{"to": bob.login + "/desk", "body": sentText("from-the-remote-mcp")})
			got := bob.pull()
			requireTexts(t, "the CLI session after a remote send", got, "from-the-remote-mcp")
			// the remote MCP sends unsigned: the receiver shows it attested
			for _, m := range got {
				if m.tier != "attested" {
					t.Fatalf("a remote send was shown with tier %q, want attested", m.tier)
				}
			}

			// a drain returns the messages again until its ack is passed
			first := sentID(t, alice.must("send", "--to", "bob/remote", "drain-one").stdout)
			second := sentID(t, alice.must("send", "--to", "bob/remote", "drain-two").stdout)
			ids, ack := remote.drain("")
			if fmt.Sprint(ids) != fmt.Sprint([]string{first, second}) || ack == "" {
				t.Fatalf("first drain = %v, ack %q, want [%s %s] and a token", ids, ack, first, second)
			}
			again, _ := remote.drain("")
			if fmt.Sprint(again) != fmt.Sprint(ids) {
				t.Fatalf("drain without an ack = %v, want %v again", again, ids)
			}
			rest, _ := remote.drain(ack)
			if len(rest) != 0 {
				t.Fatalf("drain after its ack = %v, want nothing", rest)
			}
			if left := bobSessionUnread(t, b, "bob", "remote"); left != 0 {
				t.Fatalf("%d messages unread after the ack", left)
			}

			// a webhook set through the tools receives the next message
			rcv := newHookServer(t)
			remote.call("bus_webhook_set", map[string]any{"url": rcv.url(), "secret": hookSecret})
			remote.call("bus_webhook_test", map[string]any{})
			rcv.waitSeen(t, "test", 1)
			third := sentID(t, alice.must("send", "--to", "bob/remote", "over-the-hook").stdout)
			if got := rcv.waitSeen(t, "message", 1); got[0].messageID != third {
				t.Fatalf("the webhook got message %s, want %s", got[0].messageID, third)
			}
			var shownHook struct {
				Webhook wire.WebhookInfo `json:"webhook"`
			}
			if err := json.Unmarshal(remote.call("bus_webhook_show", map[string]any{}), &shownHook); err != nil ||
				shownHook.Webhook.State != wire.WebhookStateActive {
				t.Fatalf("bus_webhook_show = %+v, %v, want an active webhook", shownHook, err)
			}
			remote.call("bus_webhook_clear", map[string]any{})

			// with the webhook gone the session has none, and a drain brings
			// the next message again
			if _, failure := remote.try("bus_webhook_show", map[string]any{}); !strings.Contains(failure, wire.CodeUnknownWebhook) {
				t.Fatalf("bus_webhook_show after the clear answered %q, want %s", failure, wire.CodeUnknownWebhook)
			}
			fourth := sentID(t, alice.must("send", "--to", "bob/remote", "after-the-clear").stdout)
			if ids, _ := remote.drain(""); fmt.Sprint(ids) != fmt.Sprint([]string{fourth}) {
				t.Fatalf("drain after the clear = %v, want [%s]", ids, fourth)
			}
		})
	}
}

// bobSessionUnread counts what is unread for a session of a static login.
func bobSessionUnread(t testing.TB, b *broker, login, session string) int {
	t.Helper()
	u := newUser(t, b, login)
	u.loginStatic()
	u.use(session)
	return len(u.unread())
}
