package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

var updateGoldens = flag.Bool("update", false, "rewrite the golden files of mcp-config")

const (
	fakeBinary = "/home/alice/.local/bin/peerbus"
	fakeToken  = "tok-0123456789abcdef-stored-in-the-file"
)

// mcpEnv is a test environment whose executable is fakeBinary, no peerbus
// on PATH, a broker address and a stored token.
func mcpEnv(t *testing.T) *cliEnv {
	t.Helper()
	env := newCLIEnv(t)
	env.set(EnvURL, "https://broker.example")
	return env
}

// runMCPConfig runs `mcp-config args...` with the executable and PATH hooks
// given (nil for the fakes).
func runMCPConfig(t *testing.T, env *cliEnv, executable string, lookPath func(string) (string, error), args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := RunContext(context.Background(), append([]string{"mcp-config"}, args...), Env{
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string { return env.vars[k] },
		Cwd:    env.cwd,
		Executable: func() (string, error) {
			return executable, nil
		},
		LookPath: lookPath,
	})
	return result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func notOnPath(string) (string, error) { return "", os.ErrNotExist }

func TestMCPConfigGolden(t *testing.T) {
	tests := []struct {
		name   string
		golden string
		args   []string
		stderr bool
	}{
		{"claude", "claude", []string{"claude"}, true},
		{"claude with a session", "claude-session", []string{"claude", "--session", "laptop"}, true},
		{"claude with another name", "claude-name", []string{"claude", "--session", "laptop", "--name", "bus-2"}, true},
		{"codex", "codex-session", []string{"codex", "--session", "codex"}, false},
		{"stdio", "stdio-session", []string{"stdio", "--session", "agent"}, false},
		{"remote", "remote-session", []string{"remote", "--session", "remote"}, false},
		{"remote with oauth", "remote-oauth", []string{"remote", "--session", "remote", "--oauth"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runMCPConfig(t, mcpEnv(t), fakeBinary, notOnPath, tt.args...)
			if res.code != ExitOK {
				t.Fatalf("exit %d: %s", res.code, res.stderr)
			}
			if tt.stderr != strings.Contains(res.stderr, "not needed with the plugin") {
				t.Errorf("stderr = %q, the note is wanted: %v", res.stderr, tt.stderr)
			}
			if strings.Contains(res.stdout, "\r") || !strings.HasSuffix(res.stdout, "\n") || strings.HasSuffix(res.stdout, "\n\n") {
				t.Errorf("stdout is not LF lines with one final newline: %q", res.stdout)
			}
			path := filepath.Join("testdata", "mcp-config", tt.golden+".golden")
			if *updateGoldens {
				if err := os.WriteFile(path, []byte(res.stdout), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if res.stdout != string(want) {
				t.Errorf("stdout differs from %s:\n%s\nwant:\n%s", path, res.stdout, want)
			}
		})
	}
}

// the same hosts without a session: only claude has one to leave out
func TestMCPConfigWithoutSession(t *testing.T) {
	res := runMCPConfig(t, mcpEnv(t), fakeBinary, notOnPath, "claude")
	if res.code != ExitOK || strings.Contains(res.stdout, `"env"`) {
		t.Errorf("claude without a session: exit %d, stdout %q", res.code, res.stdout)
	}
	// the session of PEERBUS_SESSION is the resolved one
	env := mcpEnv(t)
	env.set(EnvSession, "from-env")
	res = runMCPConfig(t, env, fakeBinary, notOnPath, "stdio")
	if res.code != ExitOK || !strings.Contains(res.stdout, `"PEERBUS_SESSION": "from-env"`) {
		t.Errorf("stdio with PEERBUS_SESSION: exit %d, stdout %q", res.code, res.stdout)
	}
}

func TestMCPConfigCodexWindowsPath(t *testing.T) {
	res := runMCPConfig(t, mcpEnv(t), `C:\Users\alice\bin\peerbus.exe`, notOnPath, "codex", "--session", "codex")
	if res.code != ExitOK {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	if want := `command = "C:\\Users\\alice\\bin\\peerbus.exe"` + "\n"; !strings.Contains(res.stdout, want) {
		t.Errorf("stdout = %q, want the line %q", res.stdout, want)
	}
}

func TestMCPConfigLookPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a symlink needs privileges on windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "Cellar", "1.2.3", "peerbus")
	other := filepath.Join(dir, "other", "peerbus")
	for _, p := range []string{target, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "bin", "peerbus")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		look func(string) (string, error)
		want string
	}{
		{"the same file through a link", func(string) (string, error) { return link, nil }, link},
		{"another file", func(string) (string, error) { return other, nil }, target},
		{"a path that does not exist", func(string) (string, error) { return filepath.Join(dir, "gone"), nil }, target},
		{"not on PATH", notOnPath, target},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runMCPConfig(t, mcpEnv(t), target, tt.look, "stdio", "--session", "agent")
			if res.code != ExitOK {
				t.Fatalf("exit %d: %s", res.code, res.stderr)
			}
			var cfg struct {
				Servers map[string]mcpServer `json:"mcpServers"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &cfg); err != nil {
				t.Fatal(err)
			}
			if got := cfg.Servers["peerbus"].Command; got != tt.want {
				t.Errorf("command = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMCPConfigRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*cliEnv)
		args  []string
		want  string
	}{
		{"unknown host", nil, []string{"vim"}, "unknown host"},
		{"no host", nil, nil, "usage:"},
		{"codex without a session", nil, []string{"codex"}, "no session is set"},
		{"stdio without a session", nil, []string{"stdio"}, "no session is set"},
		{"oauth with claude", nil, []string{"claude", "--oauth"}, "--oauth belongs to the remote host"},
		{"oauth with codex", nil, []string{"codex", "--session", "c", "--oauth"}, "--oauth belongs to the remote host"},
		{"oauth with stdio", nil, []string{"stdio", "--session", "c", "--oauth"}, "--oauth belongs to the remote host"},
		{"remote without a session", nil, []string{"remote"}, "no session is set"},
		{"invalid session", nil, []string{"claude", "--session", "Bad Name"}, "session name"},
		{"invalid session of the environment", func(e *cliEnv) { e.set(EnvSession, "UPPER") }, []string{"stdio"}, "session name"},
		{"name with a dot", nil, []string{"claude", "--name", "a.b"}, "--name"},
		{"empty name", nil, []string{"claude", "--name", ""}, "--name"},
		{"name too long", nil, []string{"claude", "--name", strings.Repeat("a", 65)}, "--name"},
		{"remote without a broker", func(e *cliEnv) { delete(e.vars, EnvURL) }, []string{"remote", "--session", "r"}, "no broker address"},
		{"remote, broker without a scheme", func(e *cliEnv) { e.set(EnvURL, "broker.example") }, []string{"remote", "--session", "r"}, "must start with http:// or https://"},
		{"remote, broker of another scheme", func(e *cliEnv) { e.set(EnvURL, "ftp://broker.example") }, []string{"remote", "--session", "r"}, "must start with http:// or https://"},
		{"remote, broker without a host", func(e *cliEnv) { e.set(EnvURL, "https:///peerbus") }, []string{"remote", "--session", "r"}, "has no host"},
		{"remote, broker that is no URL", func(e *cliEnv) { e.set(EnvURL, "https://broker.example/%zz") }, []string{"remote", "--session", "r"}, "not a URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := mcpEnv(t)
			if tt.setup != nil {
				tt.setup(env)
			}
			res := runMCPConfig(t, env, fakeBinary, notOnPath, tt.args...)
			if res.code != ExitUsage {
				t.Errorf("exit %d, want %d (stderr %q)", res.code, ExitUsage, res.stderr)
			}
			if res.stdout != "" {
				t.Errorf("stdout = %q, want nothing", res.stdout)
			}
			if !strings.Contains(res.stderr, tt.want) {
				t.Errorf("stderr = %q, want %q", res.stderr, tt.want)
			}
		})
	}
}

// the name is accepted at its bounds and with every allowed character
func TestMCPConfigName(t *testing.T) {
	for _, name := range []string{"a", "Bus_2-x", strings.Repeat("z", 64)} {
		res := runMCPConfig(t, mcpEnv(t), fakeBinary, notOnPath, "codex", "--session", "s", "--name", name)
		if res.code != ExitOK || !strings.HasPrefix(res.stdout, "[mcp_servers."+name+"]\n") {
			t.Errorf("name %q: exit %d, stdout %q", name, res.code, res.stdout)
		}
	}
}

// the outputs parse: JSON for the three JSON hosts, a minimal read of the
// four keys of the TOML
func TestMCPConfigOutputsParse(t *testing.T) {
	env := mcpEnv(t)
	for _, host := range []string{"claude", "stdio", "remote"} {
		res := runMCPConfig(t, env, fakeBinary, notOnPath, host, "--session", "s")
		var cfg struct {
			Servers map[string]json.RawMessage `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &cfg); err != nil || len(cfg.Servers) != 1 || cfg.Servers["peerbus"] == nil {
			t.Errorf("%s: not an mcpServers object with one peerbus server: %v, %q", host, err, res.stdout)
		}
	}
	res := runMCPConfig(t, env, fakeBinary, notOnPath, "codex", "--session", "s")
	lines := strings.Split(strings.TrimSuffix(res.stdout, "\n"), "\n")
	if len(lines) != 5 || lines[0] != "[mcp_servers.peerbus]" {
		t.Fatalf("codex output has %d lines: %q", len(lines), res.stdout)
	}
	for i, key := range []string{"command", "args", "env", "env_vars"} {
		if !strings.HasPrefix(lines[i+1], key+" = ") {
			t.Errorf("line %d = %q, want key %s", i+2, lines[i+1], key)
		}
	}
}

func TestMCPConfigEscapesToml(t *testing.T) {
	tests := map[string]string{
		`plain`:      `"plain"`,
		`a"b`:        `"a\"b"`,
		`C:\x`:       `"C:\\x"`,
		"a\nb\tc\rd": `"a\nb\tc\rd"`,
		"a\x01b\x7f": `"a\u0001b\u007F"`,
		"é":          `"é"`,
	}
	for in, want := range tests {
		if got := tomlString(in); got != want {
			t.Errorf("tomlString(%q) = %s, want %s", in, got, want)
		}
	}
}

// Every PEERBUS_ name that Codex is told to forward is a variable the client
// reads; the rest are the environment of the ssh agent and of the config
// directory.
func TestForwardedEnvIsRead(t *testing.T) {
	read := map[string]bool{}
	_, _ = Resolve(Flags{}, func(k string) string {
		read[k] = true
		return ""
	}, t.TempDir())
	for _, name := range forwardedEnv {
		if strings.HasPrefix(name, "PEERBUS_") && !read[name] {
			t.Errorf("%s is forwarded but the client does not read it", name)
		}
	}
	// and the other way: every client setting reaches a Codex server, but the
	// session, which the config sets itself
	for name := range read {
		if strings.HasPrefix(name, "PEERBUS_") && name != EnvSession && !slices.Contains(forwardedEnv, name) {
			t.Errorf("the client reads %s but a Codex server is not given it", name)
		}
	}
}

// TestMCPConfigRemoteURL: the /mcp path goes under the broker's own path,
// with or without a trailing slash, and the query and the fragment are
// dropped, the way every other command builds a broker URL.
func TestMCPConfigRemoteURL(t *testing.T) {
	for _, tc := range []struct{ broker, want string }{
		{"https://broker.example", "https://broker.example/mcp"},
		{"https://broker.example/", "https://broker.example/mcp"},
		{"http://127.0.0.1:47821", "http://127.0.0.1:47821/mcp"},
		{"https://broker.example/peerbus", "https://broker.example/peerbus/mcp"},
		{"https://broker.example/peerbus/", "https://broker.example/peerbus/mcp"},
		{"https://broker.example/peerbus?view=1", "https://broker.example/peerbus/mcp"},
		{"https://broker.example/peerbus#overview", "https://broker.example/peerbus/mcp"},
		{"https://broker.example/peerbus?view=1#overview", "https://broker.example/peerbus/mcp"},
		{"https://broker.example/peerbus/?", "https://broker.example/peerbus/mcp"},
	} {
		env := mcpEnv(t)
		env.set(EnvURL, tc.broker)
		r := runMCPConfig(t, env, fakeBinary, notOnPath, "remote", "--session", "remote").wantCode(t, 0)
		var cfg struct {
			MCPServers map[string]struct {
				URL string `json:"url"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &cfg); err != nil {
			t.Fatal(err)
		}
		if got := cfg.MCPServers["peerbus"].URL; got != tc.want {
			t.Errorf("broker %s: url = %q, want %q", tc.broker, got, tc.want)
		}
	}
}

// TestMCPConfigExecutableError: a binary that cannot find its own path
// prints no config.
func TestMCPConfigExecutableError(t *testing.T) {
	env := mcpEnv(t)
	var stdout, stderr bytes.Buffer
	code := RunContext(context.Background(), []string{"mcp-config", "stdio", "--session", "agent"}, Env{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Getenv:     func(k string) string { return env.vars[k] },
		Cwd:        env.cwd,
		Executable: func() (string, error) { return "", errors.New("no proc") },
		LookPath:   notOnPath,
	})
	if code != ExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), "cannot find the path of this binary") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

// No output holds the stored token, the value of a forwarded variable or
// PEERBUS_PUSH.
func TestMCPConfigLeaksNothing(t *testing.T) {
	env := mcpEnv(t)
	secrets := map[string]string{
		EnvToken:        fakeToken,
		EnvHMACSecret:   strings.Repeat("h", 40),
		EnvSSHKey:       "/home/alice/.ssh/secret-key",
		"SSH_AUTH_SOCK": "/run/user/1000/agent-secret.sock",
		EnvGitHubAPIURL: "https://api.ghe-secret.example",
	}
	for k, v := range secrets {
		env.set(k, v)
	}
	env.set("PEERBUS_PUSH", "1")
	if err := SaveCredentials(env.configDir(), Credentials{URL: "https://broker.example", Token: "stored-token-in-the-credentials-file"}); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"claude", "codex", "stdio", "remote"} {
		res := runMCPConfig(t, env, fakeBinary, notOnPath, host, "--session", "s")
		if res.code != ExitOK {
			t.Fatalf("%s: exit %d: %s", host, res.code, res.stderr)
		}
		all := res.stdout + res.stderr
		for _, secret := range append(mapValues(secrets), "stored-token-in-the-credentials-file", "PEERBUS_PUSH") {
			if strings.Contains(all, secret) {
				t.Errorf("%s: the output holds %q", host, secret)
			}
		}
	}
	// the remote config refers to the token by name
	res := runMCPConfig(t, env, fakeBinary, notOnPath, "remote", "--session", "s")
	if !strings.Contains(res.stdout, "Bearer ${PEERBUS_TOKEN}") || !strings.Contains(res.stdout, "https://broker.example/mcp") {
		t.Errorf("remote output = %q", res.stdout)
	}
}

func mapValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// the oauth entry has no Authorization header, keeps the session header and
// says how to sign in
func TestMCPConfigRemoteOAuth(t *testing.T) {
	res := runMCPConfig(t, mcpEnv(t), fakeBinary, notOnPath, "remote", "--session", "laptop", "--oauth", "--name", "bus-2")
	if res.code != ExitOK {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	if strings.Contains(res.stdout, "Authorization") || strings.Contains(res.stdout, EnvToken) {
		t.Errorf("stdout names a token: %q", res.stdout)
	}
	if !strings.Contains(res.stdout, `"X-Peerbus-Session": "laptop"`) {
		t.Errorf("stdout = %q", res.stdout)
	}
	for _, want := range []string{
		"sign in from the host: in Claude Code run /mcp and choose Authenticate, or claude mcp login bus-2",
		"the url https://broker.example/mcp must be the broker's public URL followed by /mcp",
	} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("stderr = %q, want %q", res.stderr, want)
		}
	}
	plain := runMCPConfig(t, mcpEnv(t), fakeBinary, notOnPath, "remote", "--session", "laptop")
	if strings.Contains(plain.stderr, "sign in") {
		t.Errorf("a config without --oauth says to sign in: %q", plain.stderr)
	}
}
