package adapter

import (
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/version"
)

// fakeProcs is a process tree: the argument vectors of a chain of ancestors,
// nearest first, from pid 100 up, each the parent of the one before it. A nil
// entry is a process that cannot be read.
func fakeProcs(chain ...[]string) (read procReader, first int) {
	const base = 100
	return func(pid int) (int, []string, error) {
		i := pid - base
		if i < 0 || i >= len(chain) || chain[i] == nil {
			return 0, nil, errors.New("no such process")
		}
		next := pid + 1
		if i == len(chain)-1 {
			next = 0 // the top of the tree
		}
		return next, chain[i], nil
	}, base
}

func argv(s string) []string { return strings.Fields(s) }

// pluginEnv is the environment the launcher gives the plugin's adapter: the
// plugin's version and its id.
func pluginEnv(id string) map[string]string {
	return map[string]string{version.EnvPluginVersion: "0.4.0", version.EnvPluginID: id}
}

func TestDecidePush_Detection(t *testing.T) {
	plain := argv("bash -l")
	plug := pluginEnv("peerbus@peerbus")
	tests := []struct {
		name   string
		env    map[string]string
		chain  [][]string
		on     bool
		reason string
	}{
		{
			"development flag, server entry", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, plugin entry under the plugin", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, the plugin loaded with --plugin-dir", pluginEnv("peerbus@inline"),
			[][]string{argv("claude --plugin-dir /src/peerbus --dangerously-load-development-channels plugin:peerbus@inline")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, the plugin from a fork's marketplace", pluginEnv("peerbus@example-org"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@example-org")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, a plugin of another name", pluginEnv("notes@example-org"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:notes@example-org")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, equals form", nil,
			[][]string{argv("claude --dangerously-load-development-channels=server:peerbus")},
			true, "channel flag found",
		},
		{
			"development flag, plugin entry, equals form", plug,
			[][]string{argv("claude --dangerously-load-development-channels=plugin:peerbus@peerbus")},
			true, "channel flag found",
		},
		{
			"several entries, ours last", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other server:peerbus --model x")},
			true, "channel flag found",
		},
		{
			"several entries, ours first, then another flag", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus server:other --verbose")},
			true, "channel flag found",
		},
		{
			"both flags, ours in the second", nil,
			[][]string{argv("claude --dangerously-load-development-channels plugin:other@example-org --dangerously-load-development-channels server:peerbus")},
			true, "channel flag found",
		},
		{
			"a prompt after the entry", nil,
			[][]string{{"claude", "--dangerously-load-development-channels", "server:peerbus", "fix the build"}},
			true, "channel flag found",
		},
		// --channels registers only what an organization allowlist lists, so
		// it never turns push on.
		{
			"channels flag, server entry", nil,
			[][]string{argv("claude --channels server:peerbus")},
			false, "only --dangerously-load-development-channels turns push on",
		},
		{
			"channels flag, plugin entry", plug,
			[][]string{argv("claude --channels plugin:peerbus@example-org")},
			false, "start with PEERBUS_PUSH=1",
		},
		{
			"channels flag, plugin entry, equals form", nil,
			[][]string{argv("claude --channels=plugin:peerbus@example-org")},
			false, "only --dangerously-load-development-channels turns push on",
		},
		{
			"channels flag for another server", nil,
			[][]string{argv("claude --channels plugin:other@example-org")},
			false, "no channel flag on Claude Code",
		},
		{
			"channels names us, the development flag another server", nil,
			[][]string{argv("claude --channels server:peerbus --dangerously-load-development-channels server:other")},
			false, "does not name",
		},
		{
			"channels alone on a process that is not Claude Code is looked through", nil,
			[][]string{argv("launcher --channels server:peerbus"), argv("claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 101",
		},
		// The entry kind has to match the launch.
		{
			"server entry under the plugin", plug,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "names a .mcp.json server; this adapter runs under the plugin",
		},
		{
			"plugin entry outside the plugin", nil,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@example-org")},
			false, "names a plugin; this adapter runs from .mcp.json",
		},
		{
			"both kinds under the plugin: the plugin entry pushes", plug,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus plugin:peerbus@peerbus")},
			true, "channel flag found",
		},
		{
			"both kinds outside the plugin: the server entry pushes", nil,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus server:peerbus")},
			true, "channel flag found",
		},
		{
			"plugin entry without a marketplace under the plugin", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus")},
			false, "does not name the plugin peerbus@peerbus",
		},
		{
			"another plugin under the plugin", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:other@peerbus")},
			false, "does not name the plugin peerbus@peerbus",
		},
		// Under the plugin the entry is the plugin's id exactly: Claude Code
		// registers a channel only for the plugin of that id, and an entry of
		// another marketplace names a plugin that is not this one.
		{
			"a typo in the marketplace", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbsu")},
			false, "names the plugin peerbus from another marketplace; this adapter is the plugin peerbus@peerbus",
		},
		{
			"a fork's marketplace, the plugin installed from this one", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@example-org")},
			false, "from another marketplace",
		},
		{
			"this marketplace, the plugin installed from a fork's", pluginEnv("peerbus@example-org"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "from another marketplace; this adapter is the plugin peerbus@example-org",
		},
		{
			"the inline entry, the plugin installed", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@inline")},
			false, "from another marketplace",
		},
		{
			"the installed entry, the plugin loaded with --plugin-dir", pluginEnv("peerbus@inline"),
			[][]string{argv("claude --plugin-dir /src/peerbus --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "from another marketplace; this adapter is the plugin peerbus@inline",
		},
		{
			"a marketplace that only starts like ours", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus-dev")},
			false, "from another marketplace",
		},
		{
			"another marketplace and ours: ours pushes", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@example-org plugin:peerbus@peerbus")},
			true, "channel flag found",
		},
		{
			"the id's marketplace is matched as a whole", plug,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus@x")},
			false, "from another marketplace",
		},
		{
			"another marketplace beats the other kind in the reason", plug,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus plugin:peerbus@example-org")},
			false, "from another marketplace",
		},
		{
			"channels names the plugin from another marketplace", plug,
			[][]string{argv("claude --channels plugin:peerbus@example-org")},
			false, "only --dangerously-load-development-channels turns push on",
		},
		// Under the plugin without a usable id no entry is known to name it.
		{
			"under the plugin without an id",
			map[string]string{version.EnvPluginVersion: "0.4.0"},
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "PEERBUS_PLUGIN_ID is unset",
		},
		{
			"under the plugin with a blank id", pluginEnv("  "),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "PEERBUS_PLUGIN_ID is unset",
		},
		{
			"an id without a marketplace", pluginEnv("peerbus"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "PEERBUS_PLUGIN_ID is not <plugin>@<marketplace>",
		},
		{
			"an id with an empty marketplace", pluginEnv("peerbus@"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@")},
			false, "PEERBUS_PLUGIN_ID is not",
		},
		{
			"an id with an empty plugin name", pluginEnv("@peerbus"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:@peerbus")},
			false, "PEERBUS_PLUGIN_ID is not",
		},
		{
			"an id with two marketplaces", pluginEnv("peerbus@peerbus@x"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus@x")},
			false, "PEERBUS_PLUGIN_ID is not",
		},
		{
			"an id with a space", pluginEnv("peer bus@peerbus"),
			[][]string{{"claude", "--dangerously-load-development-channels", "plugin:peer bus@peerbus"}},
			false, "PEERBUS_PLUGIN_ID is not",
		},
		{
			"an id with a comma", pluginEnv("peerbus@a,b"),
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@a,b")},
			false, "PEERBUS_PLUGIN_ID is not",
		},
		{
			"an id without the plugin version is no plugin",
			map[string]string{version.EnvPluginID: "peerbus@peerbus"},
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus")},
			false, "names a plugin; this adapter runs from .mcp.json",
		},
		{
			"an empty plugin version is no plugin",
			map[string]string{version.EnvPluginVersion: " "},
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus")},
			true, "channel flag found",
		},
		{
			"another server only", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other")},
			false, "does not name",
		},
		{
			"another plugin only", nil,
			[][]string{argv("claude --dangerously-load-development-channels plugin:other@example-org")},
			false, "does not name",
		},
		{
			"a name that only starts like ours", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus-two plugin:peerbus2@example-org")},
			false, "does not name",
		},
		{
			"plugin entry without a marketplace", nil,
			[][]string{argv("claude --dangerously-load-development-channels plugin:peerbus")},
			false, "does not name",
		},
		{
			"an entry of another kind", nil,
			[][]string{argv("claude --dangerously-load-development-channels other:peerbus")},
			false, "does not name",
		},
		{
			"empty equals form", nil,
			[][]string{argv("claude --dangerously-load-development-channels=")},
			false, "does not name",
		},
		{
			"a flag without an entry", nil,
			[][]string{argv("claude --dangerously-load-development-channels --verbose server:peerbus")},
			false, "does not name",
		},
		{
			"entries stop at the next option", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other --model server:peerbus")},
			false, "does not name",
		},
		{
			"server name override",
			map[string]string{version.EnvServerName: "notes"},
			[][]string{argv("claude --dangerously-load-development-channels server:notes")},
			true, "channel flag found",
		},
		{
			"server name override: the default name is another server",
			map[string]string{version.EnvServerName: "notes"},
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus")},
			false, `does not name the server "notes"`,
		},
		{
			"print mode, short", nil,
			[][]string{argv("claude -p --dangerously-load-development-channels server:peerbus")},
			false, "non-interactive",
		},
		{
			"print mode, long, after the flag", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus --print")},
			false, "non-interactive",
		},
		{
			"print mode ends the entries", nil,
			[][]string{{"claude", "--dangerously-load-development-channels", "server:peerbus", "-p", "say hi"}},
			false, "non-interactive",
		},
		{"no Claude Code at all", nil, [][]string{plain, plain}, false, "no Claude Code process found"},
		{
			"no Claude Code in five levels, one above", nil,
			[][]string{plain, plain, plain, plain, plain, argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "no Claude Code process found",
		},
		{
			"flag on the fifth level", nil,
			[][]string{plain, plain, plain, plain, argv("claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 104",
		},
		{
			"a wrapper between the adapter and Claude Code", nil,
			[][]string{argv("env FOO=1 peerbus adapter --adapter=cc"), argv("secret-launcher --profile work"), argv("node claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 102",
		},
		{
			"the first flagged process is Claude Code, whatever it names", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "does not name",
		},
		{
			"print mode of the first flagged process is not undone above it", nil,
			[][]string{argv("claude -p --dangerously-load-development-channels server:peerbus"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "non-interactive",
		},
		{
			"a reader error at level 2", nil,
			[][]string{plain, nil, argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "no Claude Code process found (process 101 could not be read)",
		},
		{
			"a reader error at level 1", nil,
			[][]string{nil},
			false, "process 100 could not be read",
		},
		{
			"the tree ends before five levels", nil,
			[][]string{plain, plain},
			false, "no Claude Code process found",
		},
		{
			"Claude Code without the flag", nil,
			[][]string{argv("claude --model opus")},
			false, "no channel flag on Claude Code (pid 100)",
		},
		// A Claude Code run started from inside a channel session (its Bash
		// tool runs `claude -p`) is the host of the adapter, and it did not
		// load the channel: the flag of the session above it does not count.
		{
			"claude -p under a channel session", nil,
			[][]string{{"claude", "-p", "summarise the diff"}, {"bash", "-c", "claude -p 'summarise the diff'"}, argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "Claude Code on pid 100 is a non-interactive run",
		},
		{
			"claude --print under a channel session", nil,
			[][]string{argv("claude --print"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "non-interactive",
		},
		{
			"a plain claude under a channel session", nil,
			[][]string{argv("claude"), argv("bash -l"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "no channel flag on Claude Code (pid 100)",
		},
		{
			"claude -p through node under a channel session", nil,
			[][]string{argv("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js -p hi"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "non-interactive",
		},
		{
			"a nested channel session for another server", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other"), argv("zsh"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "does not name",
		},
		{
			"a nested channel session for this server", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:peerbus"), argv("zsh"), argv("claude --dangerously-load-development-channels server:other")},
			true, "pid 100",
		},
		// A prompt is one argument, whatever it says.
		{
			"a prompt that holds the flag", nil,
			[][]string{{"claude", "Explain --dangerously-load-development-channels server:peerbus"}},
			false, "no channel flag on Claude Code",
		},
		{
			"the flag on a process that is not Claude Code", nil,
			[][]string{argv("launcher --dangerously-load-development-channels server:peerbus"), argv("claude --dangerously-load-development-channels server:peerbus")},
			false, "pid 100 is on a process that is not recognised as Claude Code",
		},
		{
			"the full path of the native build", nil,
			[][]string{argv("/home/alice/.local/bin/claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 100",
		},
		{
			"node with options before the script", nil,
			[][]string{argv("/usr/bin/node --max-old-space-size=4096 /usr/local/bin/claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 100",
		},
		{
			"bun running the npm package", nil,
			[][]string{argv("bun /opt/node_modules/@anthropic-ai/claude-code/cli.js --dangerously-load-development-channels server:peerbus")},
			true, "pid 100",
		},
		{
			"a runtime that runs another script is looked through", nil,
			[][]string{argv("node /srv/app/server.js"), argv("claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 101",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			read, first := fakeProcs(tc.chain...)
			got, err := decidePush(func(k string) string { return tc.env[k] }, read, first)
			if err != nil {
				t.Fatal(err)
			}
			if got.On != tc.on || !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("decision = %+v, want on=%v with a reason that contains %q", got, tc.on, tc.reason)
			}
		})
	}
}

// TestDecidePush_ReasonHasNoCommandLine: the reason goes to a log, and a
// command line may carry anything.
func TestDecidePush_ReasonHasNoCommandLine(t *testing.T) {
	for _, line := range []string{
		"claude --dangerously-load-development-channels server:peerbus --append-system-prompt hunter2-secret",
		"claude --dangerously-load-development-channels server:other --append-system-prompt hunter2-secret",
		"claude -p --dangerously-load-development-channels server:peerbus --append-system-prompt hunter2-secret",
		"claude --channels server:peerbus --append-system-prompt hunter2-secret",
		"tool --append-system-prompt hunter2-secret",
	} {
		read, first := fakeProcs(argv(line))
		got, err := decidePush(func(string) string { return "" }, read, first)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got.Reason, "hunter2") {
			t.Errorf("reason %q carries part of the command line %q", got.Reason, line)
		}
	}
	// Under the plugin an entry of another marketplace is named by the
	// plugin's own id, never by what the command line says.
	plug := pluginEnv("peerbus@peerbus")
	for _, line := range []string{
		"claude --dangerously-load-development-channels plugin:peerbus@hunter2-secret",
		"claude --dangerously-load-development-channels plugin:hunter2-secret@peerbus",
		"claude --dangerously-load-development-channels server:hunter2-secret",
	} {
		read, first := fakeProcs(argv(line))
		got, err := decidePush(func(k string) string { return plug[k] }, read, first)
		if err != nil {
			t.Fatal(err)
		}
		if got.On || strings.Contains(got.Reason, "hunter2") {
			t.Errorf("decision %+v for %q: want push off and no part of the command line", got, line)
		}
	}
	// An id that is not one is not repeated either.
	read, first := fakeProcs(argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus"))
	bad := pluginEnv("hunter2 secret")
	if got, err := decidePush(func(k string) string { return bad[k] }, read, first); err != nil || strings.Contains(got.Reason, "hunter2") {
		t.Errorf("decision %+v, %v: the reason repeats a bad plugin id", got, err)
	}
}

func TestDecidePush_Env(t *testing.T) {
	flagged, first := fakeProcs(argv("claude --dangerously-load-development-channels server:peerbus"))
	unflagged, _ := fakeProcs(argv("bash"))
	tests := []struct {
		name    string
		env     map[string]string
		read    procReader
		on      bool
		reason  string
		wantErr string
	}{
		{"1 forces push on without a flag", map[string]string{EnvPush: "1"}, unflagged, true, "PEERBUS_PUSH=1", ""},
		{"true", map[string]string{EnvPush: "true"}, unflagged, true, "PEERBUS_PUSH=true", ""},
		{"on, any case, padded", map[string]string{EnvPush: " ON "}, unflagged, true, "PEERBUS_PUSH=ON", ""},
		{"1 needs no reader", map[string]string{EnvPush: "1"}, nil, true, "PEERBUS_PUSH=1", ""},
		{"0 beats a detectable flag", map[string]string{EnvPush: "0"}, flagged, false, "PEERBUS_PUSH=0", ""},
		{"false", map[string]string{EnvPush: "false"}, flagged, false, "PEERBUS_PUSH=false", ""},
		{"off", map[string]string{EnvPush: "off"}, flagged, false, "PEERBUS_PUSH=off", ""},
		{"empty means detect: a flag", map[string]string{EnvPush: ""}, flagged, true, "channel flag found", ""},
		{"unset means detect: no Claude Code", nil, unflagged, false, "no Claude Code process found", ""},
		{"no detection on this platform", nil, nil, false, "detection is not available on this platform", ""},
		{"a bad value", map[string]string{EnvPush: "maybe"}, flagged, false, "", `PEERBUS_PUSH must be`},
		{"a bad value is not detected around", map[string]string{EnvPush: "2"}, nil, false, "", `got "2"`},
		{"a bad server name", map[string]string{version.EnvServerName: "my server"}, flagged, false, "", "PEERBUS_SERVER_NAME"},
		{"a server name with a colon", map[string]string{version.EnvServerName: "server:peerbus"}, flagged, false, "", "PEERBUS_SERVER_NAME"},
		{"a bad server name does not matter when push is forced", map[string]string{EnvPush: "1", version.EnvServerName: "a b"}, flagged, true, "PEERBUS_PUSH=1", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decidePush(func(k string) string { return tc.env[k] }, tc.read, first)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one that contains %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.On != tc.on || !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("decision = %+v, want on=%v with a reason that contains %q", got, tc.on, tc.reason)
			}
		})
	}
}

// TestDetectPush_StopsAtTheTop: a walk does not go past pid 0, and a start at
// pid 0 reads nothing.
func TestDetectPush_StopsAtTheTop(t *testing.T) {
	reads := 0
	read := func(int) (int, []string, error) {
		reads++
		return 0, []string{"init"}, nil
	}
	if got := detectPush(read, 1, launch{server: version.DefaultServerName}); got.On || reads != 1 {
		t.Fatalf("decision = %+v after %d reads, want push off after one", got, reads)
	}
	reads = 0
	if got := detectPush(read, 0, launch{server: version.DefaultServerName}); got.On || reads != 0 {
		t.Fatalf("decision = %+v after %d reads, want push off with none", got, reads)
	}
}

// TestIsClaudeCode: what counts as a Claude Code process. Taking another
// process for one only ends the walk with push off; missing one lets the
// walk reach a channel session further up.
func TestIsClaudeCode(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want bool
	}{
		{argv("claude"), true},
		{argv("claude -p hi"), true},
		{argv("/usr/local/bin/claude --dangerously-load-development-channels server:peerbus"), true},
		{argv("node /usr/local/bin/claude"), true},
		{argv("nodejs /usr/local/bin/claude"), true},
		{argv("node --inspect=127.0.0.1:41000 -r ./hook.js /usr/local/bin/claude"), true},
		{argv("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"), true},
		{argv("bun /opt/node_modules/@anthropic-ai/claude-code/cli.js"), true},
		{argv("deno run -A /x/claude"), true},
		{nil, false},
		{argv("bash -l"), false},
		{argv("env FOO=1 claude"), false},
		{argv("claude-wrapper --channels server:peerbus"), false},
		{argv("node /srv/app/server.js"), false},
		{argv("python3 claude"), false},
		{[]string{"bash", "-c", "claude -p hi"}, false},
	} {
		if got := isClaudeCode(tc.argv); got != tc.want {
			t.Errorf("isClaudeCode(%q) = %v, want %v", tc.argv, got, tc.want)
		}
	}
}

// TestSystemProcReader_ReadsItself: where there is a reader, it reads this
// process exactly: the parent the kernel reports and the argument vector the
// process was started with, argument by argument.
func TestSystemProcReader_ReadsItself(t *testing.T) {
	read := systemProcReader()
	if read == nil {
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			t.Fatalf("no process reader on %s", runtime.GOOS)
		}
		t.Skipf("no process reader on %s", runtime.GOOS)
	}
	ppid, args, err := read(os.Getpid())
	if err != nil {
		t.Fatalf("read(self): %v", err)
	}
	if ppid != os.Getppid() {
		t.Errorf("ppid = %d, want %d", ppid, os.Getppid())
	}
	if !slices.Equal(args, os.Args) {
		t.Errorf("argv = %q, want %q", args, os.Args)
	}
}

// TestDecidePush_EnvWinsOverTheOffRows: an explicit PEERBUS_PUSH=1 turns push
// on where the flags and entry kinds say off, and 0 turns it off where they
// say on.
func TestDecidePush_EnvWinsOverTheOffRows(t *testing.T) {
	plug := pluginEnv("peerbus@peerbus")
	for _, tc := range []struct {
		name string
		env  map[string]string
		line string
	}{
		{"channels, server entry", nil, "claude --channels server:peerbus"},
		{"channels, plugin entry", plug, "claude --channels plugin:peerbus@example-org"},
		{"server entry under the plugin", plug, "claude --dangerously-load-development-channels server:peerbus"},
		{"plugin entry outside the plugin", nil, "claude --dangerously-load-development-channels plugin:peerbus@example-org"},
		{"another marketplace under the plugin", plug, "claude --dangerously-load-development-channels plugin:peerbus@example-org"},
		{"under the plugin without an id", map[string]string{version.EnvPluginVersion: "0.4.0"}, "claude --dangerously-load-development-channels plugin:peerbus@peerbus"},
		{"under the plugin with a bad id", pluginEnv("peerbus"), "claude --dangerously-load-development-channels plugin:peerbus@peerbus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, first := fakeProcs(argv(tc.line))
			env := map[string]string{EnvPush: "1"}
			for k, v := range tc.env {
				env[k] = v
			}
			got, err := decidePush(func(k string) string { return env[k] }, read, first)
			if err != nil || !got.On || !strings.Contains(got.Reason, "PEERBUS_PUSH=1") {
				t.Fatalf("decision = %+v, %v, want push on because of PEERBUS_PUSH=1", got, err)
			}
		})
	}
	read, first := fakeProcs(argv("claude --dangerously-load-development-channels plugin:peerbus@peerbus"))
	off := pluginEnv("peerbus@peerbus")
	off[EnvPush] = "0"
	got, err := decidePush(func(k string) string { return off[k] }, read, first)
	if err != nil || got.On {
		t.Fatalf("decision = %+v, %v, want push off for PEERBUS_PUSH=0", got, err)
	}
}
