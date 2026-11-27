//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/channel"
)

// rpcMessage is one JSON-RPC message from an adapter.
type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// push is one notifications/claude/channel notification.
type push struct {
	Content string            `json:"content"`
	Meta    map[string]string `json:"meta"`
}

// toolResult is the decoded result of a tools/call.
type toolResult struct {
	isError bool
	text    string
	data    json.RawMessage
}

// mcpHost is a minimal MCP host: it spawns `peerbus adapter`, speaks
// JSON-RPC over its stdio, and collects the channel pushes. It is as much of
// a host as the adapters need, and it behaves like Claude Code in the one
// respect that matters here: it sends notifications/initialized only when the
// test tells it to.
type mcpHost struct {
	t    testing.TB
	name string
	p    *proc

	mu      sync.Mutex
	nextID  int
	waiting map[string]chan rpcMessage
	pushes  []push // messages
	notices []push // notices of the adapter itself (meta.kind = system)
}

// startAdapter spawns `peerbus adapter --adapter=mode` for the user, bound to
// the user's session through the working directory, and returns the host
// that talks to it. The handshake is not done yet.
func (u *user) startAdapter(mode string) *mcpHost {
	u.t.Helper()
	h := &mcpHost{t: u.t, name: "adapter " + mode + " (" + u.login + ")", waiting: make(map[string]chan rpcMessage)}
	s := u.spec("adapter", "--adapter="+mode)
	s.openStdin = true
	s.onStdout = h.onLine
	h.p = start(u.t, h.name, s)
	u.t.Cleanup(h.closeStdin)
	return h
}

// onLine handles one line the adapter wrote to stdout.
func (h *mcpHost) onLine(line string) {
	var m rpcMessage
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		h.t.Errorf("%s wrote something that is not JSON-RPC: %q", h.name, line)
		return
	}
	if len(m.ID) > 0 && m.Method == "" {
		h.mu.Lock()
		ch := h.waiting[string(m.ID)]
		delete(h.waiting, string(m.ID))
		h.mu.Unlock()
		if ch != nil {
			ch <- m
		}
		return
	}
	if m.Method != channel.PushMethod {
		h.t.Errorf("%s sent an unexpected notification %q", h.name, m.Method)
		return
	}
	var p push
	if err := json.Unmarshal(m.Params, &p); err != nil {
		h.t.Errorf("%s sent a push that is not well formed: %v", h.name, err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.Meta[channel.MetaKind] == channel.KindSystem {
		h.notices = append(h.notices, p)
		return
	}
	h.pushes = append(h.pushes, p)
}

// send writes one JSON-RPC message to the adapter.
func (h *mcpHost) send(v map[string]any) {
	h.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.p.stdin.Write(append(raw, '\n')); err != nil {
		h.t.Fatalf("write to %s: %v", h.name, err)
	}
}

// request sends one request and waits for its response.
func (h *mcpHost) request(method string, params any) rpcMessage {
	h.t.Helper()
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	ch := make(chan rpcMessage, 1)
	key, _ := json.Marshal(id)
	h.waiting[string(key)] = ch
	h.mu.Unlock()
	h.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	select {
	case m := <-ch:
		return m
	case <-h.p.done:
		h.t.Fatalf("%s ended before it answered %s (exit %d):\n%s", h.name, method, h.p.exitCode(), h.p.stderr.String())
	case <-time.After(waitTimeout):
		h.t.Fatalf("%s gave no response to %s:\n%s", h.name, method, h.p.stderr.String())
	}
	return rpcMessage{}
}

// handshake runs initialize and then notifications/initialized.
func (h *mcpHost) handshake() {
	h.t.Helper()
	res := h.request("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if res.Error != nil {
		h.t.Fatalf("%s: initialize: %s", h.name, res.Error.Message)
	}
	h.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

// call calls a tool and returns its result; a JSON-RPC error fails the test.
func (h *mcpHost) call(tool string, args any) toolResult {
	h.t.Helper()
	res := h.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if res.Error != nil {
		h.t.Fatalf("%s: %s: JSON-RPC error %d %s", h.name, tool, res.Error.Code, res.Error.Message)
	}
	var out struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		h.t.Fatalf("%s: %s: decode the result: %v", h.name, tool, err)
	}
	r := toolResult{isError: out.IsError, data: out.Structured}
	if len(out.Content) > 0 {
		r.text = out.Content[0].Text
	}
	return r
}

// mustCall calls a tool and fails the test when it reports an error.
func (h *mcpHost) mustCall(tool string, args any) toolResult {
	h.t.Helper()
	r := h.call(tool, args)
	if r.isError {
		h.t.Fatalf("%s: %s failed: %s", h.name, tool, r.text)
	}
	return r
}

// messages returns the pushes received so far, as shown messages.
func (h *mcpHost) messages() []shown {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]shown, len(h.pushes))
	for i, p := range h.pushes {
		out[i] = shown{
			from: p.Meta[channel.MetaFrom], kind: p.Meta[channel.MetaKind], topic: p.Meta[channel.MetaTopic],
			tier: p.Meta[channel.MetaTier], text: p.Content,
		}
	}
	return out
}

// waitPushes waits until n messages were pushed and returns them all.
func (h *mcpHost) waitPushes(n int) []shown {
	h.t.Helper()
	eventually(h.t, fmt.Sprintf("%s to push %d messages", h.name, n), func() bool {
		if h.p.exited() {
			h.t.Fatalf("%s ended (exit %d) after %d of %d pushes:\n%s",
				h.name, h.p.exitCode(), len(h.messages()), n, h.p.stderr.String())
		}
		return len(h.messages()) >= n
	})
	return h.messages()
}

// waitNotice waits for the adapter's own "connected as" notice, which it
// pushes when its stream is attached.
func (h *mcpHost) waitNotice() {
	h.t.Helper()
	eventually(h.t, h.name+" to announce its connection", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.notices) > 0
	})
}

// drain calls bus_drain once and returns the messages it handed over.
func (h *mcpHost) drain() []shown {
	h.t.Helper()
	r := h.mustCall("bus_drain", map[string]any{})
	var out struct {
		Messages []struct {
			From     string `json:"from"`
			Kind     string `json:"kind"`
			Topic    string `json:"topic"`
			Tier     string `json:"tier"`
			TierNote string `json:"tier_note"`
			Text     string `json:"text"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(r.data, &out); err != nil {
		h.t.Fatalf("%s: decode bus_drain: %v (%s)", h.name, err, r.text)
	}
	var got []shown
	for _, m := range out.Messages {
		got = append(got, shown{from: m.From, kind: m.Kind, topic: m.Topic, tier: m.Tier, note: m.TierNote, text: m.Text})
	}
	return got
}

// drainCount drains until n messages were handed over in all.
func (h *mcpHost) drainCount(n int) []shown {
	h.t.Helper()
	var all []shown
	eventually(h.t, fmt.Sprintf("%s to drain %d messages", h.name, n), func() bool {
		all = append(all, h.drain()...)
		return len(all) >= n
	})
	return all
}

// closeStdin closes the pipe the adapter reads, which ends it. It is safe to
// call twice.
func (h *mcpHost) closeStdin() {
	h.mu.Lock()
	defer h.mu.Unlock()
	_ = h.p.stdin.Close()
}

// stop closes the adapter's stdin, as a host does when it ends, and requires
// a clean exit.
func (h *mcpHost) stop() {
	h.t.Helper()
	h.closeStdin()
	if code := h.p.wait(stopTimeout); code != 0 {
		h.t.Fatalf("%s exited %d, want 0:\n%s", h.name, code, h.p.stderr.String())
	}
}
