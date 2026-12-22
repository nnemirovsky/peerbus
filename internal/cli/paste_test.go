package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
)

// recorder is an HTTP listener that records what reaches it.
type recorder struct {
	srv    *httptest.Server
	mu     sync.Mutex
	uris   []string
	status int
	hits   atomic.Int32
}

func newRecorder(t *testing.T, status int) *recorder {
	t.Helper()
	r := &recorder{status: status}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.hits.Add(1)
		r.mu.Lock()
		r.uris = append(r.uris, req.Method+" "+req.RequestURI)
		r.mu.Unlock()
		if r.status == http.StatusFound {
			w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recorder) port() string {
	_, p, _ := net.SplitHostPort(r.srv.Listener.Addr().String())
	return p
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.uris...)
}

func TestPasteToken(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.stdin = "  " + b.Token("alice") + " \r\nignored second line\n"
	r := runCLI(t, env, "login", "--url", b.URL(), "--paste").wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged in to "+b.URL()+" as alice") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if !strings.Contains(r.stderr, "paste a peerbus token") {
		t.Errorf("stderr = %q, the prompt is wanted", r.stderr)
	}
	got := mustCreds(t, env)
	if got.URL != b.URL() || got.Token != b.Token("alice") || got.Login != "alice" {
		t.Fatalf("credentials = %+v", got)
	}
	// a token without a line end, as a pipe gives it
	env2 := newCLIEnv(t)
	env2.stdin = b.Token("bob")
	runCLI(t, env2, "login", "--url", b.URL(), "--paste").wantCode(t, 0)
	if mustCreds(t, env2).Login != "bob" {
		t.Errorf("credentials = %+v", mustCreds(t, env2))
	}
}

func TestPasteTokenRefusals(t *testing.T) {
	b := brokertest.New(t)
	tests := []struct {
		name, stdin string
		code        int
		want        string
	}{
		{"line of 4097 bytes", strings.Repeat("a", 4097) + "\n", 2, "longer than 4096"},
		{"line of 4097 bytes without a line end", strings.Repeat("a", 4097), 2, "longer than 4096"},
		{"empty line", "\n", 2, "no token pasted"},
		{"wrong token", "not-a-token-of-this-broker-0123456789\n", 1, "did not accept the token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newCLIEnv(t)
			env.stdin = tt.stdin
			r := runCLI(t, env, "login", "--url", b.URL(), "--paste").wantCode(t, tt.code)
			if !strings.Contains(r.stderr, tt.want) {
				t.Errorf("stderr = %q, want %q", r.stderr, tt.want)
			}
		})
	}
	// a line of exactly 4096 bytes is read whole
	env := newCLIEnv(t)
	env.stdin = strings.Repeat("a", 4096) + "\n"
	r := runCLI(t, env, "login", "--url", b.URL(), "--paste").wantCode(t, 1)
	if !strings.Contains(r.stderr, "did not accept the token") {
		t.Errorf("stderr = %q", r.stderr)
	}
}

func TestPasteDeliversTheRedirect(t *testing.T) {
	rec := newRecorder(t, http.StatusOK)
	tests := []struct {
		name string
		host string
		path string
	}{
		{"127.0.0.1", "127.0.0.1", "/callback?code=abc%2Fdef&state=s%20t"},
		{"error response", "127.0.0.1", "/cb?error=access_denied&state=x"},
		{"localhost", "localhost", "/callback?code=abc&state=s"},
		{"path with escapes", "127.0.0.1", "/a%2Fb/c?code=x%3Dy&z=%E2%9C%93"},
		// A registered query the broker kept byte for byte: a pair Go's
		// query parser refuses does not hide the code the broker added.
		{"a registered query with a semicolon", "127.0.0.1", "/callback?tenant=a;b&code=abc&state=s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(rec.requests())
			env := newCLIEnv(t)
			env.stdin = "http://" + tt.host + ":" + rec.port() + tt.path + "\n"
			r := runCLI(t, env, "login", "--paste").wantCode(t, 0)
			want := "delivered the sign-in to the client on localhost:" + rec.port() + " (HTTP 200)\n"
			if r.stdout != want {
				t.Errorf("stdout = %q, want %q", r.stdout, want)
			}
			got := rec.requests()
			if len(got) != before+1 || got[before] != "GET "+tt.path {
				t.Errorf("requests = %q, want GET %s", got, tt.path)
			}
			for _, secret := range []string{"abc", "access_denied", "state"} {
				if strings.Contains(r.stdout+r.stderr, secret) {
					t.Errorf("output holds %q: %q %q", secret, r.stdout, r.stderr)
				}
			}
			if c := mustCreds(t, env); c.Token != "" {
				t.Errorf("a delivery stored credentials: %+v", c)
			}
		})
	}
}

func TestPasteDeliversToIPv6Loopback(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	var got atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		got.Store(req.RequestURI)
	}))
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(l.Addr().String())
	env := newCLIEnv(t)
	env.stdin = "http://[::1]:" + port + "/cb?code=x\n"
	runCLI(t, env, "login", "--paste").wantCode(t, 0)
	if got.Load() != "/cb?code=x" {
		t.Errorf("request = %v", got.Load())
	}
}

func TestPasteDeliveryFailures(t *testing.T) {
	t.Run("server error", func(t *testing.T) {
		rec := newRecorder(t, http.StatusInternalServerError)
		env := newCLIEnv(t)
		env.stdin = "http://127.0.0.1:" + rec.port() + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 1)
		if want := "the client on localhost:" + rec.port() + " answered HTTP 500"; !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
	})
	t.Run("closed port", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(l.Addr().String())
		_ = l.Close()
		env := newCLIEnv(t)
		env.stdin = "http://127.0.0.1:" + port + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 1)
		if want := "nobody listens on localhost:" + port + ": is the client still waiting?"; !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
		if strings.Contains(r.stderr, "code=x") {
			t.Errorf("stderr holds the query: %q", r.stderr)
		}
	})
	// A client that takes the connection and never answers is not "nobody
	// listens": the message says it did not answer, and the wait is bounded.
	t.Run("stalled listener", func(t *testing.T) {
		port, release := stalledListener(t)
		defer release()
		env := newCLIEnv(t)
		env.pasteTimeout = 50 * time.Millisecond
		env.stdin = "http://127.0.0.1:" + port + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 1)
		want := "the client on localhost:" + port + " took the connection and gave no answer: is it still waiting?"
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
		if strings.Contains(r.stderr, "nobody listens") || strings.Contains(r.stderr, "code=x") {
			t.Errorf("stderr = %q", r.stderr)
		}
	})
	t.Run("listener that closes without an answer", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		env := newCLIEnv(t)
		env.stdin = "http://127.0.0.1:" + port + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 1)
		if want := "took the connection and gave no answer"; !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
	})
	t.Run("redirect is not followed", func(t *testing.T) {
		rec := newRecorder(t, http.StatusFound)
		env := newCLIEnv(t)
		env.stdin = "http://127.0.0.1:" + rec.port() + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 0)
		if !strings.Contains(r.stdout, "(HTTP 302)") {
			t.Errorf("stdout = %q", r.stdout)
		}
		if n := len(rec.requests()); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
	t.Run("a name that resolves elsewhere", func(t *testing.T) {
		rec := newRecorder(t, http.StatusOK)
		env := newCLIEnv(t)
		env.lookupIP = func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("192.0.2.7")}, nil
		}
		env.stdin = "http://localhost:" + rec.port() + "/cb?code=x\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 1)
		if !strings.Contains(r.stderr, "does not lead to this machine") {
			t.Errorf("stderr = %q", r.stderr)
		}
		if n := rec.hits.Load(); n != 0 {
			t.Errorf("%d requests reached the listener", n)
		}
	})
}

func TestPasteRefusesOtherAddresses(t *testing.T) {
	var brokerHits atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { brokerHits.Add(1) }))
	t.Cleanup(broker.Close)
	rec := newRecorder(t, http.StatusOK)
	lines := []string{
		"https://127.0.0.1:" + rec.port() + "/cb?code=x",
		"http://broker.example/cb?code=x",
		"http://127.0.0.1/cb?code=x",
		"http://127.0.0.1:" + rec.port() + "/cb?state=only",
		"http://127.0.0.1:99999/%zz?code=x",
		"http://127.0.0.1:0/cb?code=x",
		"http://user:pw@127.0.0.1:" + rec.port() + "/cb?code=x",
		"http://127.0.0.1:" + rec.port() + "/cb?code=x;y",
		"abc://def",
	}
	for _, line := range lines {
		env := newCLIEnv(t)
		env.stdin = line + "\n"
		r := runCLI(t, env, "login", "--url", broker.URL, "--paste").wantCode(t, 2)
		if !strings.Contains(r.stderr, msgNotASignIn) {
			t.Errorf("%q: stderr = %q", line, r.stderr)
		}
		for _, part := range []string{"code=x", "pw", "%zz", "invalid", "parse"} {
			if strings.Contains(r.stdout+r.stderr, part) {
				t.Errorf("%q: output holds %q: %q", line, part, r.stdout+r.stderr)
			}
		}
	}
	if n := brokerHits.Load() + rec.hits.Load(); n != 0 {
		t.Errorf("%d requests were made", n)
	}
}

func TestPasteExclusions(t *testing.T) {
	for _, extra := range [][]string{{"--token-stdin"}, {"--start"}, {"--finish"}, {"--json"}, {"--wait", "5s"}} {
		env := newCLIEnv(t)
		args := append([]string{"login", "--paste"}, extra...)
		r := runCLI(t, env, args...).wantCode(t, 2)
		if !strings.Contains(r.stderr, "--paste cannot be combined") {
			t.Errorf("%v: stderr = %q", extra, r.stderr)
		}
	}
}

func TestPasteAndOAuthAreCommandFlags(t *testing.T) {
	flags := map[string][]string{}
	for _, c := range Commands() {
		flags[c.Name] = c.Flags
	}
	for name, flag := range map[string]string{"login": "paste", "mcp-config": "oauth"} {
		found := false
		for _, f := range flags[name] {
			found = found || f == flag
		}
		if !found {
			t.Errorf("%s flags = %v, want %s", name, flags[name], flag)
		}
	}
}

// stalledListener listens on a loopback port, takes every connection and
// answers none of them until release is called.
func stalledListener(t *testing.T) (port string, release func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var conns sync.WaitGroup
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conns.Done()
				<-done
				_ = c.Close()
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	var once sync.Once
	release = func() {
		once.Do(func() {
			_ = l.Close()
			close(done)
			conns.Wait()
		})
	}
	t.Cleanup(release)
	return port, release
}

// The token paths of `login --paste` that end before a token is checked: no
// broker address, a broker that cannot be reached, and an interrupt while
// stdin is still being waited on. None of them repeats the line.
func TestPasteTokenWithoutABroker(t *testing.T) {
	const token = "a-token-that-is-never-checked-0123456789"
	t.Run("no broker address", func(t *testing.T) {
		env := newCLIEnv(t)
		env.stdin = token + "\n"
		r := runCLI(t, env, "login", "--paste").wantCode(t, 2)
		if want := "no broker address: pass --url or set " + EnvURL; !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
		if strings.Contains(r.stdout+r.stderr, token) {
			t.Errorf("the output repeats the token: %q", r.stdout+r.stderr)
		}
	})
	t.Run("unreachable broker", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		url := "http://" + l.Addr().String()
		_ = l.Close()
		env := newCLIEnv(t)
		env.stdin = token + "\n"
		r := runCLI(t, env, "login", "--url", url, "--paste").wantCode(t, 1)
		if want := "cannot reach the broker at " + url; !strings.Contains(r.stderr, want) {
			t.Errorf("stderr = %q, want %q", r.stderr, want)
		}
		if strings.Contains(r.stdout+r.stderr, token) {
			t.Errorf("the output repeats the token: %q", r.stdout+r.stderr)
		}
		if _, err := os.Stat(filepath.Join(env.configDir(), "credentials.json")); !os.IsNotExist(err) {
			t.Errorf("credentials written: %v", err)
		}
	})
	t.Run("interrupt while waiting on stdin", func(t *testing.T) {
		stdin, w := io.Pipe()
		t.Cleanup(func() { _ = w.Close() })
		ctx, cancel := context.WithCancel(context.Background())
		var stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- RunContext(ctx, []string{"login", "--url", "http://127.0.0.1:1", "--paste"}, Env{
				Stdin: stdin, Stdout: io.Discard, Stderr: &stderr,
				Getenv: func(k string) string {
					if k == EnvConfigDir {
						return filepath.Join(t.TempDir(), "config")
					}
					return ""
				},
				Cwd: t.TempDir(),
			})
		}()
		cancel()
		select {
		case code := <-done:
			if code != ExitFailed {
				t.Errorf("exit %d, want %d: %s", code, ExitFailed, stderr.String())
			}
			if !strings.Contains(stderr.String(), "cannot read stdin") {
				t.Errorf("stderr = %q", stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Fatal("login --paste did not end on its context")
		}
	})
}
