//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"sync"
	"syscall"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcptest"
)

// push is one notifications/claude/channel notification.
type push struct {
	Content string            `json:"content"`
	Meta    map[string]string `json:"meta"`
}

// mcpHost is a minimal MCP host (internal/mcptest) around a `peerbus adapter`
// process: it speaks JSON-RPC over the stdio of the process and collects the
// channel pushes. The two steps of the handshake are separate, so a test
// decides when the adapter is told notifications/initialized, as Claude Code
// does.
type mcpHost struct {
	*mcptest.Host
	t    testing.TB
	name string
	p    *proc

	mu      sync.Mutex
	pushes  []push // messages
	notices []push // notices of the adapter itself (meta.kind = system)
}

// startAdapter spawns `peerbus adapter --adapter=mode` for the user, bound to
// the user's session through the working directory, and returns the host
// that talks to it. The handshake is not done yet.
//
// A cc adapter is started with PEERBUS_PUSH=1: the suite's own process tree is
// no Claude Code, and what the adapter would detect in it is not the test's to
// decide. startAdapterAs starts one the other ways.
func (u *user) startAdapter(mode string) *mcpHost {
	u.t.Helper()
	var env []string
	if mode == "cc" {
		env = []string{"PEERBUS_PUSH=1"}
	}
	return u.startAdapterAs(mode, env, nil)
}

// startAdapterAs is startAdapter with extra environment variables and, when
// parent is not empty, a stand-in for Claude Code between the test and the
// adapter: a process whose own command line is claude plus parent, which
// runs the adapter as its direct child.
func (u *user) startAdapterAs(mode string, env, parent []string) *mcpHost {
	u.t.Helper()
	return u.startAdapterVia(nil, mode, env, parent)
}

// startAdapterVia is startAdapterAs through a program of its own: exe is the
// program and its leading arguments (the plugin's launcher is sh and the
// script) in place of the suite's binary; empty means the binary.
func (u *user) startAdapterVia(exe []string, mode string, env, parent []string) *mcpHost {
	u.t.Helper()
	if len(exe) == 0 {
		exe = []string{peerbusBin}
	}
	h := &mcpHost{t: u.t, name: "adapter " + mode + " (" + u.login + ")"}
	// The host is there before the process is, so that the goroutine which
	// reads the adapter's stdout finds it; it reaches the process through h.p.
	ended := make(chan struct{})
	h.Host = mcptest.New(u.t, writerFunc(func(b []byte) (int, error) { return h.p.stdin.Write(b) }), mcptest.Options{
		Name:    h.name,
		Timeout: waitTimeout,
		Ended:   ended,
		Detail:  func() string { return h.p.stderr.String() },
		OnNote:  h.onNote,
	})
	s := u.spec("adapter", "--adapter="+mode)
	s.env = append(s.env, env...)
	if len(parent) > 0 {
		s.args = append(append(append(append([]string(nil), parent...), "--exec"), exe...), s.args...)
		s.bin = claudeBin
	} else if exe[0] != peerbusBin {
		s.args = append(append([]string(nil), exe[1:]...), s.args...)
		s.bin = exe[0]
	}
	s.openStdin = true
	s.onStdout = func(line string) { h.Line([]byte(line)) }
	h.p = start(u.t, h.name, s)
	go func() {
		<-h.p.done
		close(ended)
	}()
	u.t.Cleanup(h.closeStdin)
	return h
}

// writerFunc is a function as an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// connect completes the handshake and waits until the adapter has reached the
// broker and works as the user's session: it serves MCP before that, and the
// session exists only once it has.
func (h *mcpHost) connect(u *user) {
	h.t.Helper()
	h.Handshake()
	var out struct {
		Self string `json:"self"`
	}
	if err := json.Unmarshal(h.MustCall("bus_peers", map[string]any{}).Data, &out); err != nil || out.Self != u.peer() {
		h.t.Fatalf("%s works as %q (%v), want %q", h.name, out.Self, err, u.peer())
	}
}

// onNote files one notification of the adapter: a push of a message or a
// notice of its own.
func (h *mcpHost) onNote(m mcptest.Message) {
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
	if p.Meta[framing.MetaKind] == channel.KindSystem {
		h.notices = append(h.notices, p)
		return
	}
	h.pushes = append(h.pushes, p)
}

// messages returns the pushes received so far, as shown messages.
func (h *mcpHost) messages() []shown {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]shown, len(h.pushes))
	for i, p := range h.pushes {
		out[i] = shown{
			from: p.Meta[framing.MetaFrom], kind: p.Meta[framing.MetaKind], topic: p.Meta[framing.MetaTopic],
			tier: p.Meta[framing.MetaTier], text: p.Content,
		}
	}
	return out
}

// waitPushes waits until n messages were pushed and returns them all.
func (h *mcpHost) waitPushes(n int) []shown {
	h.t.Helper()
	brokertest.Eventually(h.t, waitTimeout, fmt.Sprintf("%s to push %d messages", h.name, n), func() bool {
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
	brokertest.Eventually(h.t, waitTimeout, h.name+" to announce its connection", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.notices) > 0
	})
}

// drain calls bus_drain once and returns the messages it handed over.
func (h *mcpHost) drain() []shown {
	h.t.Helper()
	r := h.MustCall("bus_drain", map[string]any{})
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
	if err := json.Unmarshal(r.Data, &out); err != nil {
		h.t.Fatalf("%s: decode bus_drain: %v (%s)", h.name, err, r.Text)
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
	brokertest.Eventually(h.t, waitTimeout, fmt.Sprintf("%s to drain %d messages", h.name, n), func() bool {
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

// terminate sends SIGTERM to the adapter while its stdin is still open, as a
// host does that ends a server without closing the pipe first, and returns
// the exit code.
func (h *mcpHost) terminate() int {
	h.t.Helper()
	h.p.signal(syscall.SIGTERM)
	return h.p.wait(stopTimeout)
}

// rawPushes returns the pushes of messages received so far, as they were
// written.
func (h *mcpHost) rawPushes() []push {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]push(nil), h.pushes...)
}
