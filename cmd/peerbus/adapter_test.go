package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/nnemirovsky/peerbus/internal/wire"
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
		{"unusable ssh key", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "work", "PEERBUS_SSH_KEY": "-----BEGIN PRIVATE KEY-----"}, "PEERBUS_SSH_KEY"},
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
		})
	}
}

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

// TestAdapterStartLogNamesTheKeySource: the start log says where the adapter
// takes the keys of its senders from, and what it accepts, so a receiver with
// pins only is not taken for one that asks GitHub.
func TestAdapterStartLogNamesTheKeySource(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		vars     map[string]string
		want     []string
	}{
		{"pins only", "", nil, []string{"pins only", "run `peerbus login` to enable GitHub keys", "accept=any"}},
		{
			"github recorded", "github",
			map[string]string{cli.EnvGitHubAPIURL: "https://github.example/api", cli.EnvAccept: "signed"},
			[]string{"pins, then GitHub (https://github.example/api)", "accept=signed"},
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
		})
	}
}
