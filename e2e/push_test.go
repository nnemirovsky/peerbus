//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// The push mode of the cc adapter. A session that did not load the server as
// a channel drops every push without a word, so the adapter pushes only when
// PEERBUS_PUSH says so or when the nearest Claude Code process above it
// carries the channel flag for this server (the chainhelper program, built as
// claude, plays that process). The suite's own process tree is not trusted to
// be free of such a flag: a developer runs it from a Claude Code session.
// Every case of detection therefore puts a stand-in of its own between the
// test and the adapter: detection stops at the first Claude Code process, so
// nothing above it is looked at.

// detects skips a test of detection where the adapter has none.
func detects(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("the adapter reads its ancestors on linux and darwin only, not on %s", runtime.GOOS)
	}
}

// attached reports whether a stream follows the user's session.
func (u *user) attached() bool {
	u.t.Helper()
	var st struct {
		Session struct {
			Attached bool `json:"attached"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(u.must("status", "--json").stdout), &st); err != nil {
		u.t.Fatalf("decode status: %v", err)
	}
	return st.Session.Attached
}

// waitStderr waits until the adapter has written want to its stderr.
func (h *mcpHost) waitStderr(want string) {
	h.t.Helper()
	brokertest.Eventually(h.t, waitTimeout, h.name+" to log "+want, func() bool {
		return strings.Contains(h.p.stderr.String(), want)
	})
}

// requireDrainAdapter checks what push off means for a session: nothing
// attached, nothing pushed, a message that stays unread until it is drained
// and a drain that acks nothing until the next one.
func requireDrainAdapter(t *testing.T, alice, bob *user, h *mcpHost) {
	t.Helper()
	h.connect(bob)
	alice.must("send", "--to", bob.peer(), "kept-for-the-drain")

	if bob.attached() {
		t.Fatalf("the session is attached with push off:\n%s", h.p.stderr.String())
	}
	requireTexts(t, "unread before any drain", bob.unread(), "kept-for-the-drain")
	requireTexts(t, "the first drain", h.drain(), "kept-for-the-drain")
	requireTexts(t, "unread after the first drain, which acks nothing", bob.unread(), "kept-for-the-drain")
	if again := h.drain(); len(again) != 0 {
		t.Fatalf("the second drain returned %s, want nothing: each message comes once", describe(again))
	}
	if left := bob.unread(); len(left) != 0 {
		t.Fatalf("unread after the second drain = %s, want nothing: it acked the batch", describe(left))
	}
	h.Request("ping", nil)
	if got, notices := h.rawPushes(), h.noticeCount(); len(got) != 0 || notices != 0 {
		t.Fatalf("a drain adapter pushed %d messages and %d notices, want none", len(got), notices)
	}
	if bob.attached() {
		t.Fatal("the session got attached")
	}
	h.stop()
}

// noticeCount is how many notices of its own the adapter pushed.
func (h *mcpHost) noticeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.notices)
}

// TestPushOffWithoutChannelFlag: with no PEERBUS_PUSH and no channel flag
// that names this server on the nearest Claude Code process, the cc adapter
// does not attach, a message sent to the session stays unread, bus_drain
// returns it, and a second bus_drain acks it.
func TestPushOffWithoutChannelFlag(t *testing.T) {
	detects(t)
	plugin := []string{version.EnvPluginVersion + "=0.4.0", version.EnvPluginID + "=peerbus@peerbus"}
	tests := []struct {
		name   string
		env    []string
		parent []string
		reason string
	}{
		{"no flag", nil, []string{"--model", "opus"}, "no channel flag on Claude Code"},
		{"a flag for another server", nil, []string{"--dangerously-load-development-channels", "server:other"}, "does not name the server"},
		{"channels names the server, plugin entry", nil, []string{"--channels", "plugin:peerbus@example-org"}, "only --dangerously-load-development-channels turns push on"},
		{"channels names the server, server entry", nil, []string{"--channels", "server:peerbus"}, "only --dangerously-load-development-channels turns push on"},
		{"a plugin entry outside the plugin", nil, []string{"--dangerously-load-development-channels", "plugin:peerbus@example-org"}, "names a plugin; this adapter runs from .mcp.json"},
		{"the plugin from another marketplace", plugin, []string{"--dangerously-load-development-channels", "plugin:peerbus@example-org"}, "from another marketplace; this adapter is the plugin peerbus@peerbus"},
		{"under the plugin without an id", plugin[:1], []string{"--dangerously-load-development-channels", "plugin:peerbus@peerbus"}, "PEERBUS_PLUGIN_ID is unset"},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := startBroker(t, withStatic("alice", "bob"))
			alice := staticUser(t, b, "alice", "sender")
			bob := staticUser(t, b, "bob", fmt.Sprintf("plain-%d", i))
			h := bob.startAdapterAs("cc", tc.env, tc.parent)
			h.waitStderr("push is off for this session")
			h.waitStderr(tc.reason)
			requireDrainAdapter(t, alice, bob, h)
		})
	}
}

// TestPushOffUnderChannelSession: a Claude Code run started from inside a
// channel session (a `claude -p` in its Bash tool, or a plain `claude`) hosts
// its own adapter and did not load the channel. The flag of the session above
// it does not turn push on: the adapter stops at the nearest Claude Code
// process.
func TestPushOffUnderChannelSession(t *testing.T) {
	detects(t)
	tests := []struct {
		name   string
		inner  []string
		reason string
	}{
		{"claude -p", []string{"-p"}, "non-interactive"},
		{"a plain claude", []string{"--model", "opus"}, "no channel flag on Claude Code"},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := startBroker(t, withStatic("alice", "bob"))
			alice := staticUser(t, b, "alice", "sender")
			bob := staticUser(t, b, "bob", fmt.Sprintf("nested-%d", i))
			// The outer stand-in is the channel session; it runs the inner
			// one, which runs the adapter.
			parent := append([]string{"--dangerously-load-development-channels", "server:peerbus", "--exec", claudeBin}, tc.inner...)
			h := bob.startAdapterAs("cc", nil, parent)
			h.waitStderr("push is off for this session")
			h.waitStderr(tc.reason)
			requireDrainAdapter(t, alice, bob, h)
		})
	}
}

// TestPushEnvBeatsDetectedFlag: PEERBUS_PUSH=0 wins over a channel flag that
// names this server.
func TestPushEnvBeatsDetectedFlag(t *testing.T) {
	detects(t)
	b := startBroker(t, withStatic("alice", "bob"))
	alice := staticUser(t, b, "alice", "sender")
	bob := staticUser(t, b, "bob", "forced-off")
	h := bob.startAdapterAs("cc", []string{"PEERBUS_PUSH=0"},
		[]string{"--dangerously-load-development-channels", "server:peerbus"})
	h.waitStderr("push is off for this session")
	h.waitStderr("PEERBUS_PUSH=0")
	requireDrainAdapter(t, alice, bob, h)
}

// TestPushDetectedFromChannelFlag: with no PEERBUS_PUSH the adapter finds the
// channel flag in the command line of the process above it, also through a
// wrapper and with the other spellings of the flag, and pushes.
func TestPushDetectedFromChannelFlag(t *testing.T) {
	detects(t)
	tests := []struct {
		name   string
		env    []string
		parent []string
	}{
		{"development flag, server entry", nil, []string{"--dangerously-load-development-channels", "server:peerbus"}},
		{"development flag, plugin entry under the plugin, equals form", []string{version.EnvPluginVersion + "=0.4.0", version.EnvPluginID + "=peerbus@example-org"}, []string{"--dangerously-load-development-channels=plugin:peerbus@example-org"}},
		{"another server name", []string{"PEERBUS_SERVER_NAME=notes"}, []string{"--dangerously-load-development-channels", "server:other", "server:notes"}},
		{"through a wrapper", nil, []string{"--dangerously-load-development-channels", "server:peerbus", "--exec", wrapperBin, "--profile", "work"}},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := startBroker(t, withStatic("alice", "bob"))
			alice := staticUser(t, b, "alice", "sender")
			bob := staticUser(t, b, "bob", fmt.Sprintf("claude-%d", i))
			h := bob.startAdapterAs("cc", tc.env, tc.parent)
			h.connect(bob)
			h.waitNotice()
			h.waitStderr("push is on for this session")
			h.waitStderr(fmt.Sprintf("channel flag found on pid %d", h.p.cmd.Process.Pid))
			brokertest.Eventually(t, waitTimeout, "the session to be attached", bob.attached)

			alice.must("send", "--to", bob.peer(), "pushed-to-you")
			requireTexts(t, "the push", h.waitPushes(1), "pushed-to-you")
			brokertest.Eventually(t, waitTimeout, "the push to be acked", func() bool { return len(bob.unread()) == 0 })
			h.stop()
		})
	}
}

// TestPushOffForPrintMode: the same flag in a print-mode run (-p, --print) is
// no channel session, so the adapter does not attach.
func TestPushOffForPrintMode(t *testing.T) {
	detects(t)
	for i, print := range []string{"-p", "--print"} {
		t.Run(print, func(t *testing.T) {
			b := startBroker(t, withStatic("alice", "bob"))
			alice := staticUser(t, b, "alice", "sender")
			bob := staticUser(t, b, "bob", fmt.Sprintf("print-%d", i))
			h := bob.startAdapterAs("cc", nil,
				[]string{print, "--dangerously-load-development-channels", "server:peerbus"})
			h.waitStderr("push is off for this session")
			h.waitStderr("non-interactive")
			requireDrainAdapter(t, alice, bob, h)
		})
	}
}
