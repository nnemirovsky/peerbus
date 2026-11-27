package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/cli"
)

// adapterEnv builds the Env of an adapter run from a map of variables.
func adapterEnv(t *testing.T, vars map[string]string, stdin io.Reader) (cli.Env, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	if _, ok := vars[cli.EnvConfigDir]; !ok {
		vars[cli.EnvConfigDir] = t.TempDir()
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
		{"generic without a session", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t"}, "needs a session"},
		{"invalid session name", []string{"--adapter=generic"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "Bad Name"}, "session name"},
		{"cc: no url", []string{"--adapter=cc"}, map[string]string{"PEERBUS_TOKEN": "t"}, "no broker address"},
		{"cc: no token", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example"}, "not logged in"},
		{"cc: short secret", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_HMAC_SECRET": "short"}, "shorter than 32 bytes"},
		{"cc: v1 name variable", []string{"--adapter=cc"}, map[string]string{"PEERBUS_NAME": "x", "PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t"}, "PEERBUS_SESSION"},
		{"cc: invalid session name", []string{"--adapter=cc"}, map[string]string{"PEERBUS_URL": "http://broker.example", "PEERBUS_TOKEN": "t", "PEERBUS_SESSION": "Bad Name"}, "session name"},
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
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n")
	_ = inW.Close()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end after stdin closed")
	}
	if !strings.Contains(out.String(), `"id":1`) {
		t.Fatalf("stdout = %q, want the answer to the ping", out.String())
	}
}

// TestAdapterEndsOnContextWithStdinOpen: the signal context of main ends the
// adapter with exit 0 while the host still holds the pipe open.
func TestAdapterEndsOnContextWithStdinOpen(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{
		cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work",
	}
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	env, _, errb := adapterEnv(t, vars, inR)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- adapterRun(ctx, []string{"--adapter=generic"}, env) }()
	cancel()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end when its context was cancelled")
	}
}

// TestAdapterBrokerRefusesTheToken: a token the broker does not know ends the
// adapter with exit 1, not 2: the configuration is complete, the operation
// failed.
func TestAdapterBrokerRefusesTheToken(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{
		cli.EnvURL: b.URL(), cli.EnvToken: "a-token-the-broker-has-never-issued-0123456789", cli.EnvSession: "work",
	}
	env, _, errb := adapterEnv(t, vars, strings.NewReader(""))
	if code := adapterRun(context.Background(), []string{"--adapter=generic"}, env); code != 1 {
		t.Fatalf("exit %d, want 1 (stderr=%q)", code, errb.String())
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
}

// TestAdapterCCEndsOnContextWithStdinOpen: the signal context of main ends the
// cc adapter with exit 0 while the host still holds the pipe open.
func TestAdapterCCEndsOnContextWithStdinOpen(t *testing.T) {
	b := brokertest.New(t)
	vars := map[string]string{cli.EnvURL: b.URL(), cli.EnvToken: b.Token("alice"), cli.EnvSession: "work"}
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	env, _, errb := adapterEnv(t, vars, inR)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- adapterRun(ctx, []string{"--adapter=cc"}, env) }()
	cancel()

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, want 0 (stderr=%q)", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the adapter did not end when its context was cancelled")
	}
}
