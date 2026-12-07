package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/adapter"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// adapterEnv builds the Env of an adapter run from a map of variables.
func adapterEnv(t *testing.T, vars map[string]string, stdin io.Reader) (cli.Env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	if _, ok := vars[cli.EnvConfigDir]; !ok {
		vars[cli.EnvConfigDir] = t.TempDir()
	}
	// the push mode of a cc adapter is explicit, or the tests would depend on
	// the processes above the test binary
	if _, ok := vars[adapter.EnvPush]; !ok {
		vars[adapter.EnvPush] = "1"
	}
	var out, errb bytes.Buffer
	return cli.Env{
		Stdin:  stdin,
		Stdout: &out,
		Stderr: &errb,
		Getenv: func(k string) string { return vars[k] },
		Cwd:    t.TempDir(),
	}, &out, &errb
}

// TestAdapterFailFast: every configuration problem ends the adapter with exit
// code 2 and a message that says what to do, before anything is started.
func TestAdapterFailFast(t *testing.T) {
	long := strings.Repeat("s", 32)
	tests := []struct {
		name string
		args []string
		vars map[string]string
		want string
	}{
		{"no mode", []string{}, map[string]string{}, "--adapter is required"},
		{"empty mode", []string{"--adapter="}, map[string]string{}, "--adapter is required"},
		{"unknown mode", []string{"--adapter=bogus"}, map[string]string{}, `unknown mode "bogus"`},
		{"stray argument", []string{"--adapter=generic", "extra"}, map[string]string{}, `unexpected argument "extra"`},
		{"unknown flag", []string{"--adapter=generic", "--nope"}, map[string]string{}, "flag provided but not defined"},
		{"v1 name variable", []string{"--adapter=generic"}, map[string]string{"PEERBUS_NAME": "x", "PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t"}, "PEERBUS_SESSION"},
		{"no url", []string{"--adapter=generic"}, map[string]string{"PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work"}, "no broker address"},
		{"no token", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_SESSION": "work"}, "not logged in"},
		{"short secret", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", "PEERBUS_HMAC_SECRET": "short"}, "shorter than 32 bytes"},
		{"generic without a session", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t"}, "the generic adapter needs a session: set PEERBUS_SESSION or run `peerbus session use NAME`"},
		{"invalid session name", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "Bad Name"}, "session name"},
		{"cc: no url", []string{"--adapter=cc"}, map[string]string{"PEERBUS_TOKEN": "t"}, "no broker address"},
		{"cc: no token", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example"}, "not logged in"},
		{"cc: short secret", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_HMAC_SECRET": "short"}, "shorter than 32 bytes"},
		{"cc: v1 name variable", []string{"--adapter=cc"}, map[string]string{"PEERBUS_NAME": "x", "PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t"}, "PEERBUS_SESSION"},
		{"cc: invalid session name", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "Bad Name"}, "session name"},
		{"cc: bad PEERBUS_PUSH", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_PUSH": "maybe"}, `PEERBUS_PUSH must be`},
		{"cc: bad PEERBUS_SERVER_NAME", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_PUSH": "", "PEERBUS_SERVER_NAME": "a b"}, `PEERBUS_SERVER_NAME`},
		{"unknown PEERBUS_ACCEPT", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", "PEERBUS_ACCEPT": "maybe"}, "PEERBUS_ACCEPT must be any or signed"},
		{"unusable ssh key", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", "PEERBUS_SSH_KEY": pastedKey}, "PEERBUS_SSH_KEY"},
		{"cc: a private key pasted in place of its path", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SSH_KEY": pastedKey}, "PEERBUS_SSH_KEY"},
		{"cc: unknown PEERBUS_ACCEPT", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_ACCEPT": "maybe"}, "PEERBUS_ACCEPT must be any or signed"},
		{"cc: ssh key that is no file", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SSH_KEY": "/no/such/key"}, "PEERBUS_SSH_KEY"},
		{"secret of the right length is not an error by itself", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_HMAC_SECRET": long}, "needs a session"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env, out, errb := adapterEnv(t, tc.vars, strings.NewReader(""))
			if code := adapterRun(context.Background(), tc.args, env); code != 2 {
				t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
			}
			if !strings.Contains(errb.String(), tc.want) {
				t.Fatalf("stderr = %q, want it to contain %q", errb.String(), tc.want)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing: it is the MCP channel", out.String())
			}
			// the key setting is never repeated: it may be the key itself
			if key := tc.vars["PEERBUS_SSH_KEY"]; key != "" {
				for _, part := range append(strings.Split(key, "\n"), "PRIVATE KEY") {
					if part = strings.TrimSpace(part); len(part) > 4 && strings.Contains(errb.String(), part) {
						t.Fatalf("stderr = %q repeats the key setting (%q)", errb.String(), part)
					}
				}
			}
		})
	}
}

// pastedKey is what PEERBUS_SSH_KEY holds when a private key is pasted in
// place of its path. The marker lines are split so no scanner takes the
// source for a key; the body is not a key either.
var pastedKey = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" +
	strings.Repeat("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB", 2) + "\n" +
	"-----END OPENSSH " + "PRIVATE KEY-----\n"

// TestAdapterStoredLoginIsNotSentToAnotherBroker: a stored login belongs to
// the broker that issued it. With PEERBUS_URL naming another address and no
// PEERBUS_TOKEN the adapter exits 2 and that address receives no request.
func TestAdapterStoredLoginIsNotSentToAnotherBroker(t *testing.T) {
	var requests atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer other.Close()

	dir := t.TempDir()
	if err := cli.SaveCredentials(dir, cli.Credentials{
		URL: "https://broker.example", Token: "stored-token-of-the-first-broker", Login: "alice",
	}); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{cli.EnvConfigDir: dir, cli.EnvURL: other.URL, cli.EnvSession: "work"}
	env, _, errb := adapterEnv(t, vars, strings.NewReader(""))

	if code := adapterRun(context.Background(), []string{"--adapter=generic"}, env); code != 2 {
		t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(errb.String(), "the stored login is for https://broker.example") {
		t.Fatalf("stderr = %q, want the hint about the stored login", errb.String())
	}
	if strings.Contains(errb.String(), "stored-token") {
		t.Fatalf("stderr leaks the stored token: %q", errb.String())
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the other broker received %d request(s), want none", n)
	}
}

// TestAdapterRunsAgainstABroker: with a valid configuration the generic
// adapter serves MCP until the host closes stdin, then exits 0. The login is
// taken from the broker when the credentials file holds none.
func TestAdapterRunsAgainstABroker(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{
		cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work",
	}
	inR, inW := io.Pipe()
	env, out, errb := adapterEnv(t, vars, inR)

	done := make(chan int, 1)
	go func() { done <- adapterRun(context.Background(), []string{"--adapter=generic"}, env) }()
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers"}}`+"\n")
	_ = inW.Close()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end after stdin closed")
	}
	if !strings.Contains(out.String(), `"id":1`) || !strings.Contains(out.String(), `alice/work`) {
		t.Fatalf("stdout = %q, want the answer of bus_peers naming alice/work", out.String())
	}
}

// heldStdin is the stdin of a host that keeps its end of the pipe open: Read
// hands out the lines written to it and blocks for good otherwise. It is not
// a Closer, so nothing but the context ends a server that reads it.
type heldStdin struct {
	lines chan string
	done  chan struct{}
}

func newHeldStdin(t *testing.T) *heldStdin {
	h := &heldStdin{lines: make(chan string, 8), done: make(chan struct{})}
	t.Cleanup(func() { close(h.done) })
	return h
}

func (h *heldStdin) Read(p []byte) (int, error) {
	select {
	case l := <-h.lines:
		return copy(p, l), nil
	case <-h.done:
		return 0, io.EOF
	}
}

// lineWriter is a stdout whose first line a test can wait for.
type lineWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	lines chan string
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		line, err := w.buf.ReadString('\n')
		if err != nil {
			w.buf.WriteString(line) // an incomplete line waits for its end
			return len(p), nil
		}
		w.lines <- line
	}
}

// TestAdapterEndsOnContextWithStdinOpen: the signal context of main ends an
// adapter with exit 0 while the host still holds the pipe open, in both
// modes. The context is cancelled only after the adapter has answered a
// request, so it is up and reading stdin; that read never returns, and what
// ends the process is the context alone.
func TestAdapterEndsOnContextWithStdinOpen(t *testing.T) {
	for _, mode := range []string{"generic", "cc"} {
		t.Run(mode, func(t *testing.T) {
			b := brokertest.New(t)
			vars := map[string]string{
				cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work",
			}
			in := newHeldStdin(t)
			env, _, errb := adapterEnv(t, vars, in)
			out := &lineWriter{lines: make(chan string, 16)}
			env.Stdout = out

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan int, 1)
			go func() { done <- adapterRun(ctx, []string{"--adapter=" + mode}, env) }()

			in.lines <- `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"bus_peers"}}` + "\n"
			select {
			case line := <-out.lines:
				if !strings.Contains(line, `"id":7`) || !strings.Contains(line, "alice/work") {
					t.Fatalf("first line = %q, want the answer of bus_peers", line)
				}
			case code := <-done:
				t.Fatalf("the adapter ended with exit %d before it answered (stderr=%q)", code, errb.String())
			case <-time.After(10 * time.Second):
				t.Fatalf("the adapter did not answer (stderr=%q)", errb.String())
			}
			select {
			case code := <-done:
				t.Fatalf("the adapter ended with exit %d although nothing told it to (stderr=%q)", code, errb.String())
			default:
			}

			cancel()
			select {
			case code := <-done:
				if code != 0 {
					t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the adapter did not end when its context was cancelled, with stdin open")
			}
		})
	}
}

// TestAdapterBrokerRefusesTheToken: a token the broker does not know ends the
// adapter with exit 1, not 2: the configuration is complete, the operation
// failed. It does so in both modes, with the host still there, and says what
// the broker answered.
func TestAdapterBrokerRefusesTheToken(t *testing.T) {
	for _, mode := range []string{"generic", "cc"} {
		t.Run(mode, func(t *testing.T) {
			b := brokertest.New(t)
			vars := map[string]string{
				cli.EnvURL: b.URL(), cli.EnvToken: "a-token-the-broker-has-never-issued-0123456789", cli.EnvSession: "work",
			}
			env, _, errb := adapterEnv(t, vars, newHeldStdin(t))
			done := make(chan int, 1)
			go func() { done <- adapterRun(context.Background(), []string{"--adapter=" + mode}, env) }()
			select {
			case code := <-done:
				if code != 1 {
					t.Fatalf("exit %d, want 1 (stderr=%q)", code, errb.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the adapter kept running with a token the broker refuses")
			}
			for _, want := range []string{"peerbus: adapter: ", "cannot tell who you are", "unauthorized"} {
				if !strings.Contains(errb.String(), want) {
					t.Fatalf("stderr = %q, want it to contain %q", errb.String(), want)
				}
			}
		})
	}
}

// TestAdapterSignsWhatItSends: with PEERBUS_HMAC_SECRET set the adapter
// signs its messages, so a receiver that holds the secret sees the tier
// signed. An adapter that only verified with the secret and sent unsigned
// would pass every other check.
func TestAdapterSignsWhatItSends(t *testing.T) {
	secret := strings.Repeat("shared-secret-", 3)
	for _, mode := range []string{"generic", "cc"} {
		t.Run(mode, func(t *testing.T) {
			b := brokertest.New(t)
			vars := map[string]string{
				cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work",
				cli.EnvHMACSecret: secret,
			}
			inR, inW := io.Pipe()
			env, out, errb := adapterEnv(t, vars, inR)
			done := make(chan int, 1)
			go func() { done <- adapterRun(context.Background(), []string{"--adapter=" + mode}, env) }()
			_, _ = io.WriteString(inW,
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_publish","arguments":{"topic":"signed/topic","body":"signed by the adapter"}}}`+"\n")
			_ = inW.Close()
			select {
			case code := <-done:
				if code != 0 {
					t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the adapter did not end after stdin closed")
			}
			if !strings.Contains(out.String(), `"published":true`) {
				t.Fatalf("stdout = %q, want the publish to succeed", out.String())
			}

			// what the broker stored carries a signature that verifies with
			// the secret
			c := client.New(b.URL(), b.Token("bob"))
			ctx := context.Background()
			if _, err := c.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "reader"}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Subscribe(ctx, wire.SubscribeRequest{Session: "reader", Topic: "signed/topic"}); err != nil {
				t.Fatal(err)
			}
			page, err := c.Pull(ctx, wire.PullRequest{Session: "reader"})
			if err != nil || len(page.Messages) != 1 {
				t.Fatalf("pull = %d messages, %v; want the one the adapter sent", len(page.Messages), err)
			}
			verifier, err := trust.NewHMACVerifier([]byte(secret))
			if err != nil {
				t.Fatal(err)
			}
			res := trust.Classify(page.Messages[0], "bob/reader", verifier)
			if res.Tier != trust.TierSigned {
				t.Fatalf("the adapter's message is %s (%s), want signed: it was sent without a signature", res.Tier, res.Note)
			}
		})
	}
}

// TestAdapterCCRunsWithoutASession: the cc adapter mints its own session name
// and serves MCP until the host closes stdin, then exits 0.
func TestAdapterCCRunsWithoutASession(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice")}
	inR, inW := io.Pipe()
	env, out, errb := adapterEnv(t, vars, inR)

	done := make(chan int, 1)
	go func() { done <- adapterRun(context.Background(), []string{"--adapter=cc"}, env) }()
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bus_peers"}}`+"\n")
	_ = inW.Close()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end after stdin closed")
	}
	if !strings.Contains(out.String(), "claude/channel") {
		t.Fatalf("stdout = %q, want an initialize answer with the channel capability", out.String())
	}
	if !regexp.MustCompile(`"self":"alice/[a-z]+-[a-z]+-[a-z0-9]{3}"`).MatchString(out.String()) {
		t.Fatalf("stdout = %q, want bus_peers to name a minted session of alice", out.String())
	}
	if want := "push is on for this session"; !strings.Contains(errb.String(), want) || !strings.Contains(errb.String(), "PEERBUS_PUSH=1") {
		t.Fatalf("stderr = %q, want one line that says %q and why", errb.String(), want)
	}
}

// TestAdapterCCPushOff: with PEERBUS_PUSH=0 the cc adapter is a drain adapter.
// It says so on stderr, does not declare the channel capability, lists
// bus_drain and tells the session in its instructions that push is off.
func TestAdapterCCPushOff(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), adapter.EnvPush: "0"}
	inR, inW := io.Pipe()
	env, out, errb := adapterEnv(t, vars, inR)

	done := make(chan int, 1)
	go func() { done <- adapterRun(context.Background(), []string{"--adapter=cc"}, env) }()
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	_ = inW.Close()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end after stdin closed")
	}
	for _, want := range []string{"Push is off for this session", "bus_drain"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout = %q, want it to contain %q", out.String(), want)
		}
	}
	if strings.Contains(out.String(), "claude/channel") {
		t.Errorf("stdout = %q, a drain adapter must not declare the channel capability", out.String())
	}
	if want := "push is off for this session"; !strings.Contains(errb.String(), want) || !strings.Contains(errb.String(), "PEERBUS_PUSH=0") {
		t.Errorf("stderr = %q, want one line that says %q and why", errb.String(), want)
	}
}

// TestAdapterStartLogPluginVersion: the push line of the start log carries
// plugin_version and plugin_id when the launcher set the variables, and no
// such attribute without them; plugin_id only under the plugin, and only an
// id that is <plugin>@<marketplace>: the line logs what the push decision
// parsed, never a malformed value.
func TestAdapterStartLogPluginVersion(t *testing.T) {
	for _, tc := range []struct {
		name        string
		version, id string
		wantVersion bool
		wantID      bool
	}{
		{"set by the launcher", "0.4.0", "peerbus@peerbus", true, true},
		{"the launcher could not tell the id", "0.4.0", "", true, false},
		{"unset", "", "", false, false},
		{"an id without the plugin version", "", "peerbus@peerbus", false, false},
		{"a malformed id is never repeated", "0.4.0", "peerbus-no-marketplace", true, false},
		{"a blank plugin version is unset", " ", "peerbus@peerbus", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			vars := map[string]string{cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), adapter.EnvPush: "0"}
			if tc.version != "" {
				vars[version.EnvPluginVersion] = tc.version
			}
			if tc.id != "" {
				vars[version.EnvPluginID] = tc.id
			}
			inR, inW := io.Pipe()
			env, _, errb := adapterEnv(t, vars, inR)
			_ = inW.Close()
			if code := adapterRun(context.Background(), []string{"--adapter=cc"}, env); code != 0 {
				t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
			}
			line := ""
			for _, l := range strings.Split(errb.String(), "\n") {
				if strings.Contains(l, "push is off for this session") {
					line = l
				}
			}
			if line == "" {
				t.Fatalf("stderr = %q, want the push line", errb.String())
			}
			if got := strings.Contains(line, "plugin_version="+tc.version); tc.wantVersion && !got || !tc.wantVersion && strings.Contains(line, "plugin_version") {
				t.Fatalf("push line = %q, plugin_version expected: %v", line, tc.wantVersion)
			}
			if got := strings.Contains(line, "plugin_id="+tc.id); tc.wantID && !got || !tc.wantID && strings.Contains(line, "plugin_id") {
				t.Fatalf("push line = %q, plugin_id expected: %v", line, tc.wantID)
			}
		})
	}
}

// TestAdapterStartLogNamesTheKeySource: the start log says how the adapter
// signs, where it takes the keys of its senders from and what it accepts, in
// the words of `peerbus status`, so a receiver with pins only is not taken
// for one that asks GitHub, and one that asks github.com for a GitHub
// Enterprise broker is warned.
func TestAdapterStartLogNamesTheKeySource(t *testing.T) {
	keyFile, keyFP := writeKeyFile(t)
	secret := strings.Repeat("s", 32)
	tests := []struct {
		name     string
		provider string
		vars     map[string]string
		want     []string
		notWant  []string
	}{
		{
			"pins only", "", nil,
			[]string{"pins only", "run `peerbus login` to enable GitHub keys", "accept=any", "signing=none"},
			[]string{"github.com"},
		},
		{
			"static recorded", "static", nil,
			[]string{"pins only (the static provider", "peerbus key pin"},
			[]string{"run `peerbus login`", "github.com"},
		},
		{
			"github recorded", "github",
			map[string]string{cli.EnvGitHubAPIURL: "https://github.example/api", cli.EnvAccept: "signed"},
			[]string{"pins, then GitHub (https://github.example/api)", "accept=signed"},
			[]string{"level=WARN"},
		},
		{
			"github recorded, looked up on github.com", "github", nil,
			[]string{"pins, then GitHub (https://api.github.com)", "level=WARN", "GitHub Enterprise", cli.EnvGitHubAPIURL},
			nil,
		},
		{
			"signing with an ssh key file", "",
			map[string]string{cli.EnvSSHKey: keyFile, cli.EnvHMACSecret: secret},
			[]string{`signing="ssh ` + keyFP + ` (key file `},
			[]string{"signing=hmac-sha256"},
		},
		{
			"signing with an hmac secret", "",
			map[string]string{cli.EnvHMACSecret: secret},
			[]string{"signing=hmac-sha256"},
			nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			dir := t.TempDir()
			vars := map[string]string{
				cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work",
				cli.EnvConfigDir: dir,
			}
			for k, v := range tc.vars {
				vars[k] = v
			}
			if tc.provider != "" {
				err := cli.UpdateCredentials(context.Background(), dir, func(c *cli.Credentials) error {
					c.URL, c.Provider = b.URL(), tc.provider
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			env, _, errb := adapterEnv(t, vars, strings.NewReader(""))
			if code := adapterRun(context.Background(), []string{"--adapter=generic"}, env); code != 0 {
				t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(errb.String(), w) {
					t.Errorf("stderr = %q, want it to contain %q", errb.String(), w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(errb.String(), w) {
					t.Errorf("stderr = %q, want it not to contain %q", errb.String(), w)
				}
			}
		})
	}
}

// writeKeyFile writes a new unencrypted ed25519 private key in the OpenSSH
// format (0600) and returns its path and fingerprint.
func writeKeyFile(t *testing.T) (path, fingerprint string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return path, ssh.FingerprintSHA256(signer.PublicKey())
}

// TestAdapterRefusesAKeyThatCannotSign: an SSH key that sshsig never signs
// with (an RSA key under 2048 bits) stops either mode at start with exit 2
// and a message that names the setting, instead of a start that reports
// signing and a send that fails every time.
func TestAdapterRefusesAKeyThatCannotSign(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id_rsa_weak")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"generic", "cc"} {
		t.Run(mode, func(t *testing.T) {
			vars := map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", cli.EnvSSHKey: keyFile, "SSH_AUTH_SOCK": ""}
			env, out, errb := adapterEnv(t, vars, strings.NewReader(""))
			if code := adapterRun(context.Background(), []string{"--adapter=" + mode}, env); code != 2 {
				t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
			}
			if msg := errb.String(); !strings.Contains(msg, cli.EnvSSHKey) || !strings.Contains(msg, "2048") || strings.Contains(msg, keyFile) {
				t.Fatalf("stderr = %q, want it to name %s and the reason, not the setting", msg, cli.EnvSSHKey)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing: it is the MCP channel", out.String())
			}
		})
	}
}

// TestAdapterRefusesABadGitHubAPIURL: a PEERBUS_GITHUB_API_URL that is no
// http or https URL with a host stops either mode at start with exit 2, like
// every other bad client setting, instead of a start whose every key lookup
// fails and holds signed messages back.
func TestAdapterRefusesABadGitHubAPIURL(t *testing.T) {
	for _, mode := range []string{"generic", "cc"} {
		t.Run(mode, func(t *testing.T) {
			vars := map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", cli.EnvGitHubAPIURL: "github.example/api/v3"}
			env, out, errb := adapterEnv(t, vars, strings.NewReader(""))
			if code := adapterRun(context.Background(), []string{"--adapter=" + mode}, env); code != 2 {
				t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
			}
			if msg := errb.String(); !strings.Contains(msg, "GitHub API address") {
				t.Fatalf("stderr = %q, want it to say what is wrong with the GitHub API address", msg)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout = %q, want nothing: it is the MCP channel", out.String())
			}
		})
	}
}

// TestAdapterAcceptReachesTheReceivers: PEERBUS_ACCEPT of the shipped
// adapter reaches the receiver of its mode. Under signed, an unsigned message
// is never handed to the host and is acked all the same (the generic adapter
// acks a batch at the next drain); under any it is handed over attested.
func TestAdapterAcceptReachesTheReceivers(t *testing.T) {
	const body = "an unsigned message from bob"
	for _, tc := range []struct {
		accept string
		shown  bool
	}{{"signed", false}, {"any", true}} {
		t.Run(tc.accept, func(t *testing.T) {
			b := brokertest.New(t)
			ctx := context.Background()
			alice := client.New(b.URL(), b.Token("alice"))
			if _, err := alice.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "work"}); err != nil {
				t.Fatal(err)
			}
			if _, err := alice.Subscribe(ctx, wire.SubscribeRequest{Session: "work", Topic: "accept/topic"}); err != nil {
				t.Fatal(err)
			}
			bob := client.New(b.URL(), b.Token("bob"))
			if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
				t.Fatal(err)
			}
			s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk"}
			if _, err := s.Send(ctx, wire.KindTopic, "accept/topic", []byte(`"`+body+`"`)); err != nil {
				t.Fatal(err)
			}

			vars := map[string]string{
				cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work", cli.EnvAccept: tc.accept,
			}
			in := newHeldStdin(t)
			env, _, errb := adapterEnv(t, vars, in)
			out := &lineWriter{lines: make(chan string, 16)}
			env.Stdout = out
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan int, 1)
			go func() { done <- adapterRun(runCtx, []string{"--adapter=generic"}, env) }()

			drain := func(id int) string {
				t.Helper()
				in.lines <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"bus_drain"}}`+"\n", id)
				select {
				case line := <-out.lines:
					return line
				case code := <-done:
					t.Fatalf("the adapter ended with exit %d (stderr=%q)", code, errb.String())
				case <-time.After(10 * time.Second):
					t.Fatalf("no answer to bus_drain (stderr=%q)", errb.String())
				}
				return ""
			}
			first := drain(1)
			if strings.Contains(first, body) != tc.shown {
				t.Fatalf("PEERBUS_ACCEPT=%s: first drain = %q, shown %v", tc.accept, first, !tc.shown)
			}
			if tc.shown && !strings.Contains(first, `"tier":"attested"`) {
				t.Fatalf("first drain = %q, want the message attested", first)
			}
			second := drain(2)
			if strings.Contains(second, body) {
				t.Fatalf("second drain = %q, the message came again", second)
			}
			b.WaitCursor("alice", "work", wire.LogRef{Kind: wire.KindTopic, Name: "accept/topic"}, 1)

			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the adapter did not end")
			}
		})
	}
}
