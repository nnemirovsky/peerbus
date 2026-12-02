//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
)

// The plugin's launcher in front of the real binary. The launcher is
// scripts/peerbus of this checkout, run from a temp plugin root that holds a
// copy of it and of plugin.json, because the launcher derives the plugin id
// from the path it is run in.

// repoFile reads a file of the checkout (the e2e tests run in e2e/).
func repoFile(t testing.TB, rel ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{".."}, rel...)...))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(rel...), err)
	}
	return b
}

// pluginVersion is the version in the checkout's plugin.json.
func pluginVersion(t testing.TB) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^  "version": "([^"]*)",$`).FindSubmatch(repoFile(t, ".claude-plugin", "plugin.json"))
	if m == nil {
		t.Fatal("plugin.json has no version line")
	}
	return string(m[1])
}

// pluginRootAt copies the launcher and plugin.json to root and returns the
// command that runs the launcher.
func pluginRootAt(t testing.TB, root string) []string {
	t.Helper()
	for _, rel := range [][]string{{".claude-plugin", "plugin.json"}, {"scripts", "peerbus"}} {
		dst := filepath.Join(append([]string{root}, rel...)...)
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, repoFile(t, rel...), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"sh", filepath.Join(root, "scripts", "peerbus")}
}

// pluginEnv is what Claude Code gives the server of the plugin at root, with
// the suite's binary as the one the launcher runs.
func pluginEnv(root string) []string {
	return []string{"CLAUDE_PLUGIN_ROOT=" + root, "CLAUDE_PLUGIN_DATA=", "PEERBUS_BIN=" + peerbusBin}
}

// cacheRoot is a plugin root in the layout Claude Code installs to.
func cacheRoot(t testing.TB) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "plugins", "cache", "peerbus", "peerbus", pluginVersion(t))
}

// TestPluginIDFromTheLauncher: the launcher derives peerbus@peerbus from the
// cache path it runs in, and the adapter pushes for exactly that entry; the
// entry of another marketplace drains.
func TestPluginIDFromTheLauncher(t *testing.T) {
	detects(t)
	t.Run("the plugin's own entry pushes", func(t *testing.T) {
		root := cacheRoot(t)
		launcher := pluginRootAt(t, root)
		b := startBroker(t, withStatic("alice", "bob"))
		alice := staticUser(t, b, "alice", "sender")
		bob := staticUser(t, b, "bob", "plugin-push")
		h := bob.startAdapterVia(launcher, "cc", pluginEnv(root),
			[]string{"--dangerously-load-development-channels", "plugin:peerbus@peerbus"})
		h.connect(bob)
		h.waitNotice()
		h.waitStderr("push is on for this session")
		h.waitStderr("plugin_id=peerbus@peerbus")
		h.waitStderr("plugin_version=" + pluginVersion(t))
		brokertest.Eventually(t, waitTimeout, "the session to be attached", bob.attached)

		alice.must("send", "--to", bob.peer(), "pushed-under-the-plugin")
		requireTexts(t, "the push", h.waitPushes(1), "pushed-under-the-plugin")
		h.stop()
	})
	t.Run("another marketplace drains", func(t *testing.T) {
		root := cacheRoot(t)
		launcher := pluginRootAt(t, root)
		b := startBroker(t, withStatic("alice", "bob"))
		alice := staticUser(t, b, "alice", "sender")
		bob := staticUser(t, b, "bob", "plugin-drain")
		h := bob.startAdapterVia(launcher, "cc", pluginEnv(root),
			[]string{"--dangerously-load-development-channels", "plugin:peerbus@example-org"})
		h.waitStderr("push is off for this session")
		h.waitStderr("another marketplace")
		h.waitStderr("plugin_id=peerbus@peerbus")
		requireDrainAdapter(t, alice, bob, h)
	})
}

// TestPluginRealBinaryBehindTheLauncher: the launcher runs the suite's binary
// (a development build), notes that on stderr and serves what the binary does.
func TestPluginRealBinaryBehindTheLauncher(t *testing.T) {
	root := filepath.Join(t.TempDir(), "plugin")
	launcher := pluginRootAt(t, root)
	b := startBroker(t, withStatic("alice"))

	t.Run("status of a machine nobody logged in on", func(t *testing.T) {
		u := newUser(t, b, "nobody")
		s := u.spec()
		s.bin, s.args = launcher[0], append(append([]string(nil), launcher[1:]...), "status", "--json")
		s.env = append(s.env, pluginEnv(root)...)
		res := runSpec(t, s)
		if res.code != 0 {
			t.Fatalf("status exit %d\nstderr:\n%s", res.code, res.stderr)
		}
		if !strings.Contains(res.stderr, "note:") || !strings.Contains(res.stderr, "development build") {
			t.Errorf("stderr = %q, want the development-build note", res.stderr)
		}
		var st struct {
			Mode     string `json:"mode"`
			Versions struct {
				Plugin struct {
					Version string `json:"version"`
					State   string `json:"state"`
				} `json:"plugin"`
			} `json:"versions"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &st); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, res.stdout)
		}
		if st.Versions.Plugin.Version != pluginVersion(t) || st.Versions.Plugin.State != "dev" || st.Mode != "setup-needed" {
			t.Errorf("versions.plugin = %+v, mode = %q, want %s, dev, setup-needed", st.Versions.Plugin, st.Mode, pluginVersion(t))
		}
	})

	t.Run("the adapter serves MCP", func(t *testing.T) {
		u := staticUser(t, b, "alice", "launched")
		h := u.startAdapterVia(launcher, "cc", append(pluginEnv(root), "PEERBUS_PUSH=0"), nil)
		h.connect(u) // initialize, then bus_peers answers with this session as self
		h.stop()
	})
}
