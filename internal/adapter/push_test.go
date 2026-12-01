package adapter

import (
	"errors"
	"os"
	"strings"
	"testing"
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

func TestDecidePush_Detection(t *testing.T) {
	plain := argv("bash -l")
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
			"channels flag, plugin entry", nil,
			[][]string{argv("claude --channels plugin:peerbus@example-org")},
			true, "channel flag found on pid 100",
		},
		{
			"development flag, equals form", nil,
			[][]string{argv("claude --dangerously-load-development-channels=server:peerbus")},
			true, "channel flag found",
		},
		{
			"channels flag, equals form", nil,
			[][]string{argv("claude --channels=plugin:peerbus@example-org")},
			true, "channel flag found",
		},
		{
			"several entries, ours last", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other server:peerbus --model x")},
			true, "channel flag found",
		},
		{
			"several entries, ours first, then another flag", nil,
			[][]string{argv("claude --channels plugin:peerbus@example-org server:other --verbose")},
			true, "channel flag found",
		},
		{
			"both flags, ours in the second", nil,
			[][]string{argv("claude --channels plugin:other@example-org --dangerously-load-development-channels server:peerbus")},
			true, "channel flag found",
		},
		{
			"a prompt after the entry", nil,
			[][]string{{"claude", "--channels", "server:peerbus", "fix the build"}},
			true, "channel flag found",
		},
		{
			"another server only", nil,
			[][]string{argv("claude --dangerously-load-development-channels server:other")},
			false, "does not name",
		},
		{
			"another plugin only", nil,
			[][]string{argv("claude --channels plugin:other@example-org")},
			false, "does not name",
		},
		{
			"a name that only starts like ours", nil,
			[][]string{argv("claude --channels server:peerbus-two plugin:peerbus2@example-org")},
			false, "does not name",
		},
		{
			"plugin entry without a marketplace", nil,
			[][]string{argv("claude --channels plugin:peerbus")},
			false, "does not name",
		},
		{
			"an entry of another kind", nil,
			[][]string{argv("claude --channels other:peerbus")},
			false, "does not name",
		},
		{
			"empty equals form", nil,
			[][]string{argv("claude --channels=")},
			false, "does not name",
		},
		{
			"a flag without an entry", nil,
			[][]string{argv("claude --channels --verbose server:peerbus")},
			false, "does not name",
		},
		{
			"entries stop at the next option", nil,
			[][]string{argv("claude --channels server:other --model server:peerbus")},
			false, "does not name",
		},
		{
			"server name override",
			map[string]string{EnvServerName: "notes"},
			[][]string{argv("claude --dangerously-load-development-channels server:notes")},
			true, "channel flag found",
		},
		{
			"server name override: the default name is another server",
			map[string]string{EnvServerName: "notes"},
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
			[][]string{argv("claude --channels server:peerbus --print")},
			false, "non-interactive",
		},
		{
			"print mode ends the entries", nil,
			[][]string{{"claude", "--channels", "server:peerbus", "-p", "say hi"}},
			false, "non-interactive",
		},
		{"no flag at all", nil, [][]string{plain, plain}, false, "no channel flag found"},
		{
			"no flag in five levels, one above", nil,
			[][]string{plain, plain, plain, plain, plain, argv("claude --channels server:peerbus")},
			false, "no channel flag found",
		},
		{
			"flag on the fifth level", nil,
			[][]string{plain, plain, plain, plain, argv("claude --channels server:peerbus")},
			true, "pid 104",
		},
		{
			"a wrapper between the adapter and Claude Code", nil,
			[][]string{argv("env FOO=1 peerbus adapter --adapter=cc"), argv("secret-launcher --profile work"), argv("node claude --dangerously-load-development-channels server:peerbus")},
			true, "pid 102",
		},
		{
			"the first flagged process is Claude Code, whatever it names", nil,
			[][]string{argv("claude --channels server:other"), argv("claude --channels server:peerbus")},
			false, "does not name",
		},
		{
			"print mode of the first flagged process is not undone above it", nil,
			[][]string{argv("claude -p --channels server:peerbus"), argv("claude --channels server:peerbus")},
			false, "non-interactive",
		},
		{
			"a reader error at level 2", nil,
			[][]string{plain, nil, argv("claude --channels server:peerbus")},
			false, "process 101 could not be read",
		},
		{
			"a reader error at level 1", nil,
			[][]string{nil},
			false, "process 100 could not be read",
		},
		{
			"the tree ends before five levels", nil,
			[][]string{plain, plain},
			false, "no channel flag found",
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
		"claude --channels server:peerbus --append-system-prompt hunter2-secret",
		"claude --channels server:other --append-system-prompt hunter2-secret",
		"claude -p --channels server:peerbus --append-system-prompt hunter2-secret",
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
}

func TestDecidePush_Env(t *testing.T) {
	flagged, first := fakeProcs(argv("claude --channels server:peerbus"))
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
		{"unset means detect: no flag", nil, unflagged, false, "no channel flag found", ""},
		{"no detection on this platform", nil, nil, false, "detection is not available on this platform", ""},
		{"a bad value", map[string]string{EnvPush: "maybe"}, flagged, false, "", `PEERBUS_PUSH must be`},
		{"a bad value is not detected around", map[string]string{EnvPush: "2"}, nil, false, "", `got "2"`},
		{"a bad server name", map[string]string{EnvServerName: "my server"}, flagged, false, "", "PEERBUS_SERVER_NAME"},
		{"a server name with a colon", map[string]string{EnvServerName: "server:peerbus"}, flagged, false, "", "PEERBUS_SERVER_NAME"},
		{"a bad server name does not matter when push is forced", map[string]string{EnvPush: "1", EnvServerName: "a b"}, flagged, true, "PEERBUS_PUSH=1", ""},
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
	if got := detectPush(read, 1, DefaultServerName); got.On || reads != 1 {
		t.Fatalf("decision = %+v after %d reads, want push off after one", got, reads)
	}
	reads = 0
	if got := detectPush(read, 0, DefaultServerName); got.On || reads != 0 {
		t.Fatalf("decision = %+v after %d reads, want push off with none", got, reads)
	}
}

func TestSystemProcReader_SeesItsParent(t *testing.T) {
	read := systemProcReader()
	if read == nil {
		t.Skip("no process reader on this platform")
	}
	ppid, args, err := read(os.Getpid())
	if err != nil {
		t.Skipf("the process table is not readable here: %v", err)
	}
	if ppid <= 0 || len(args) == 0 {
		t.Fatalf("read(self) = %d, %v, want a parent and an argument vector", ppid, args)
	}
}
