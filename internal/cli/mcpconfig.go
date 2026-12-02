package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The hosts `peerbus mcp-config` knows.
const (
	hostClaude = "claude"
	hostCodex  = "codex"
	hostStdio  = "stdio"
	hostRemote = "remote"
)

// defaultServerName is the key of the server in the printed config. The cc
// adapter's channel flag names it, so a different key must be told to the
// adapter (envServerName).
const defaultServerName = "peerbus"

// envServerName is the variable that tells the cc adapter the key of its
// server in the host's config (adapter.EnvServerName; cli does not import
// adapter).
const envServerName = "PEERBUS_SERVER_NAME"

// serverNamePattern is what a server key may be: a bare TOML key, and a
// subset of what the push detection takes.
var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// forwardedEnv is the list of variables a Codex stdio server is allowed to
// inherit (`env_vars`): the client's own settings and the two places
// os.UserConfigDir looks. Names only, never values.
var forwardedEnv = []string{
	EnvConfigDir, EnvURL, EnvToken, EnvHMACSecret, EnvSSHKey, EnvAccept, EnvGitHubAPIURL,
	"SSH_AUTH_SOCK", "XDG_CONFIG_HOME", "APPDATA",
}

// mcpServer is one server of the `mcpServers` shape. Field order is the
// order of the printed keys.
type mcpServer struct {
	Type    string            `json:"type,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	URL     string            `json:"url,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// mcpConfig implements `peerbus mcp-config claude|codex|stdio|remote`. It
// prints one config to stdout and changes nothing; it never prints a token
// and never sets PEERBUS_PUSH.
func (a *app) mcpConfig(_ context.Context, args []string) error {
	fs := a.commandFlags("mcp-config")
	session := fs.String("session", "", "session name (default: the resolved session)")
	name := fs.String("name", defaultServerName, "key of the server in the config")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	host := pos[0]
	switch host {
	case hostClaude, hostCodex, hostStdio, hostRemote:
	default:
		return usagef("unknown host %q: usage: %s %s", host, programName, usageOf("mcp-config"))
	}
	if !serverNamePattern.MatchString(*name) {
		return usagef("--name %q must match %s", *name, serverNamePattern)
	}
	r, err := a.resolve(Flags{Session: *session})
	if err != nil {
		return err
	}
	if r.Session != "" {
		if err := wire.ValidateSessionName(r.Session); err != nil {
			return usagef("%v", err)
		}
	}
	if r.Session == "" && host != hostClaude {
		return usagef("%s", hintNoSession+" or pass --session NAME")
	}

	var out []byte
	switch host {
	case hostClaude, hostStdio:
		cmd, err := a.binaryPath()
		if err != nil {
			return err
		}
		adapterName := "cc"
		env := map[string]string{}
		if r.Session != "" {
			env[EnvSession] = r.Session
		}
		if host == hostStdio {
			adapterName = "generic"
		} else if *name != defaultServerName {
			env[envServerName] = *name
		}
		out, err = jsonServers(*name, mcpServer{Command: cmd, Args: []string{"adapter", "--adapter=" + adapterName}, Env: env})
		if err != nil {
			return failWrap(err, "cannot encode the config")
		}
		if host == hostClaude {
			_, _ = fmt.Fprintf(a.stderr(), "%s: note: not needed with the plugin; two servers named %s would both run\n",
				programName, defaultServerName)
		}
	case hostCodex:
		cmd, err := a.binaryPath()
		if err != nil {
			return err
		}
		out = codexConfig(*name, cmd, r.Session)
	case hostRemote:
		if r.URL == "" {
			return usagef("%s", hintNoBroker)
		}
		out, err = jsonServers(*name, mcpServer{
			Type: "http",
			URL:  strings.TrimRight(r.URL, "/") + "/mcp",
			Headers: map[string]string{
				"Authorization":    "Bearer ${" + EnvToken + "}",
				wire.HeaderSession: r.Session,
			},
		})
		if err != nil {
			return failWrap(err, "cannot encode the config")
		}
	}
	_, err = a.stdout().Write(out)
	return err
}

// jsonServers renders `{"mcpServers": {name: server}}` the way the docs show
// it: two-space indent, the arguments on one line, the keys of env and
// headers sorted, a final newline.
func jsonServers(name string, server mcpServer) ([]byte, error) {
	var parts []string
	add := func(key string, value any) error {
		raw, err := jsonValue(value)
		if err != nil {
			return err
		}
		parts = append(parts, fmt.Sprintf("      %q: %s", key, raw))
		return nil
	}
	if server.Type != "" {
		if err := add("type", server.Type); err != nil {
			return nil, err
		}
	}
	if server.Command != "" {
		if err := add("command", server.Command); err != nil {
			return nil, err
		}
	}
	if len(server.Args) > 0 {
		quoted := make([]string, len(server.Args))
		for i, arg := range server.Args {
			raw, err := jsonValue(arg)
			if err != nil {
				return nil, err
			}
			quoted[i] = raw
		}
		parts = append(parts, fmt.Sprintf("      %q: [%s]", "args", strings.Join(quoted, ", ")))
	}
	if server.URL != "" {
		if err := add("url", server.URL); err != nil {
			return nil, err
		}
	}
	for _, m := range []struct {
		key    string
		values map[string]string
	}{{"headers", server.Headers}, {"env", server.Env}} {
		if len(m.values) == 0 {
			continue
		}
		keys := slices.Sorted(maps.Keys(m.values))
		lines := make([]string, len(keys))
		for i, k := range keys {
			raw, err := jsonValue(m.values[k])
			if err != nil {
				return nil, err
			}
			lines[i] = fmt.Sprintf("        %q: %s", k, raw)
		}
		parts = append(parts, fmt.Sprintf("      %q: {\n%s\n      }", m.key, strings.Join(lines, ",\n")))
	}
	// the key goes through jsonValue too: the pattern allows no escape, but
	// the quoting stays the encoder's
	key, err := jsonValue(name)
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("{\n  \"mcpServers\": {\n    %s: {\n%s\n    }\n  }\n}\n", key, strings.Join(parts, ",\n"))), nil
}

// jsonValue encodes one value without HTML escaping.
func jsonValue(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

// codexConfig renders the `[mcp_servers.NAME]` table of ~/.codex/config.toml.
func codexConfig(name, command, session string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "[mcp_servers.%s]\n", name)
	fmt.Fprintf(&b, "command = %s\n", tomlString(command))
	fmt.Fprintf(&b, "args = [%s, %s]\n", tomlString("adapter"), tomlString("--adapter=generic"))
	fmt.Fprintf(&b, "env = { %s = %s }\n", EnvSession, tomlString(session))
	quoted := make([]string, len(forwardedEnv))
	for i, v := range forwardedEnv {
		quoted[i] = tomlString(v)
	}
	fmt.Fprintf(&b, "env_vars = [%s]\n", strings.Join(quoted, ", "))
	return []byte(b.String())
}

// tomlString returns s as a TOML basic string: backslash, quote and control
// characters escaped.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// binaryPath returns the absolute path to put in a config as the command:
// the running binary, replaced by what `peerbus` finds on PATH when that is
// the same file, so a package manager's stable link survives an upgrade (a
// versioned path would not).
func (a *app) binaryPath() (string, error) {
	executable := os.Executable
	if a.env.Executable != nil {
		executable = a.env.Executable
	}
	self, err := executable()
	if err != nil {
		return "", failWrap(err, "cannot find the path of this binary")
	}
	lookPath := exec.LookPath
	if a.env.LookPath != nil {
		lookPath = a.env.LookPath
	}
	if found, err := lookPath(programName); err == nil && sameFile(found, self) {
		return found, nil
	}
	return self, nil
}

// sameFile reports whether the two paths name one file.
func sameFile(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(ia, ib)
}
