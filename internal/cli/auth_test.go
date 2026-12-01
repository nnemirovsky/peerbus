package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// deadURL returns the address of a port nothing listens on.
func deadURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return "http://" + addr
}

func mustCreds(t *testing.T, env *cliEnv) Credentials {
	t.Helper()
	c, err := LoadCredentials(env.configDir())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func githubBroker(t *testing.T) *brokertest.Broker {
	t.Helper()
	b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedUsers: []string{"alice"}}))
	b.GitHub().SetInterval(1)
	b.GitHub().AddUser("alice", 1)
	b.GitHub().AddUser("mallory", 2)
	return b
}

// TestLoginStaticToken: a static broker takes the token from stdin, checks it
// with whoami and stores URL, token and login.
func TestLoginStaticToken(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.stdin = b.Token("alice") + "\n"
	r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged in to "+b.URL()+" as alice") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	got := mustCreds(t, env)
	if got.URL != b.URL() || got.Token != b.Token("alice") || got.Login != "alice" {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestLoginKeepsTheHMACSecret: logging in again replaces the token and
// leaves the signing secret alone.
func TestLoginKeepsTheHMACSecret(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	if err := SaveCredentials(env.configDir(), Credentials{HMACSecret: secret32}); err != nil {
		t.Fatal(err)
	}
	env.stdin = b.Token("bob")
	runCLI(t, env, "login", "--url", b.URL(), "--token-stdin").wantCode(t, 0)
	got := mustCreds(t, env)
	if got.HMACSecret != secret32 || got.Login != "bob" {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestLoginURLFromEnvironmentAndFile: the address can come from the
// environment or from an earlier login.
func TestLoginURLFromEnvironmentAndFile(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.set(EnvURL, b.URL())
	env.stdin = b.Token("alice")
	runCLI(t, env, "login").wantCode(t, 0)

	delete(env.vars, EnvURL)
	env.stdin = b.Token("bob")
	runCLI(t, env, "login").wantCode(t, 0)
	if got := mustCreds(t, env); got.Login != "bob" || got.URL != b.URL() {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestLoginFailures: every way a login can fail leaves the credentials file
// untouched and uses the exit code of its class.
func TestLoginFailures(t *testing.T) {
	b := brokertest.New(t)
	tests := []struct {
		name  string
		args  []string
		stdin string
		code  int
		want  string
	}{
		{"wrong token", []string{"login", "--url", b.URL()}, "not-a-token-of-this-broker-0123456789", 1, "did not accept the token"},
		{"no token on stdin", []string{"login", "--url", b.URL()}, "", 2, "no token on stdin"},
		{"blank token on stdin", []string{"login", "--url", b.URL(), "--token-stdin"}, " \n", 2, "no token on stdin"},
		{"no url", []string{"login"}, "", 2, "no broker address"},
		{"url without a scheme", []string{"login", "--url", "broker.example:47821"}, "", 1, "cannot reach the broker"},
		{"broker down", []string{"login", "--url", deadURL(t)}, "", 1, "cannot reach the broker"},
		{"start on a static broker", []string{"login", "--url", b.URL(), "--start"}, "", 1, "no device-flow login"},
		{"start with finish", []string{"login", "--start", "--finish"}, "", 2, "cannot be combined"},
		{"start with token-stdin", []string{"login", "--start", "--token-stdin"}, "", 2, "cannot be combined"},
		{"json without start", []string{"login", "--json"}, "", 2, "--json belongs to --start"},
		{"wait without finish", []string{"login", "--wait", "5s"}, "", 2, "--wait belongs to --finish"},
		{"extra argument", []string{"login", "now"}, "", 2, "usage: peerbus login"},
		{"unknown flag", []string{"login", "--nope"}, "", 2, "flag provided but not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newCLIEnv(t)
			env.stdin = tt.stdin
			r := runCLI(t, env, tt.args...).wantCode(t, tt.code)
			if !strings.Contains(r.stderr, tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", r.stderr, tt.want)
			}
			if _, err := os.Stat(filepath.Join(env.configDir(), credentialsFile)); err == nil {
				t.Fatal("a failed login wrote the credentials file")
			}
		})
	}
}

// TestLoginDeviceFlow: the plain login shows the code, polls at the broker's
// interval and stores the token once the code was approved. The Sleep of the
// run approves, denies or expires the code.
func TestLoginDeviceFlow(t *testing.T) {
	tests := []struct {
		name  string
		act   func(b *brokertest.Broker, code string)
		code  int
		want  string
		login string
	}{
		{"approved", func(b *brokertest.Broker, code string) { b.GitHub().Approve(code, "alice") }, 0, "as alice", "alice"},
		{"denied", func(b *brokertest.Broker, code string) { b.GitHub().Deny(code) }, 1, "expired or was refused", ""},
		{"expired", func(b *brokertest.Broker, code string) { b.GitHub().Expire(code) }, 1, "expired or was refused", ""},
		{"not allowed", func(b *brokertest.Broker, code string) { b.GitHub().Approve(code, "mallory") }, 1, "not allowed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := githubBroker(t)
			env := newCLIEnv(t)
			var acted bool
			env.onSleep = func(stderr string) {
				if !acted {
					acted = true
					tt.act(b, userCode(t, stderr))
				}
			}
			r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, tt.code)
			if !strings.Contains(r.stdout+r.stderr, tt.want) {
				t.Fatalf("output %q %q does not contain %q", r.stdout, r.stderr, tt.want)
			}
			if !strings.Contains(r.stderr, "Open ") || !strings.Contains(r.stderr, "enter the code") {
				t.Fatalf("the code was not shown on stderr: %q", r.stderr)
			}
			if got := mustCreds(t, env); got.Login != tt.login {
				t.Fatalf("credentials = %+v, want login %q", got, tt.login)
			}
		})
	}
}

// TestLoginDeviceFlowTimesOut: a code nobody approves ends the login at the
// broker's expiry time.
func TestLoginDeviceFlowTimesOut(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 1)
	if !strings.Contains(r.stderr, "expired or was refused") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if elapsed := env.clock.Now().Sub(time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)); elapsed < 900*time.Second {
		t.Fatalf("gave up after %s, before the code expired", elapsed)
	}
}

// startLogin runs `login --start --json` and returns what it printed.
func startLogin(t *testing.T, env *cliEnv, url string) (userCode string) {
	t.Helper()
	r := runCLI(t, env, "login", "--url", url, "--start", "--json").wantCode(t, 0)
	var out struct {
		VerificationURI string    `json:"verification_uri"`
		UserCode        string    `json:"user_code"`
		ExpiresAt       time.Time `json:"expires_at"`
		ExpiresIn       int       `json:"expires_in"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("--start --json printed %q: %v", r.stdout, err)
	}
	if out.UserCode == "" || out.VerificationURI == "" || out.ExpiresIn <= 0 || !out.ExpiresAt.After(env.clock.Now()) {
		t.Fatalf("--start --json = %+v", out)
	}
	if strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Fatalf("--json printed more than one line: %q", r.stdout)
	}
	return out.UserCode
}

// TestLoginStartFinish: --start prints the code and stores the handle,
// --finish completes it once the code was approved in between.
func TestLoginStartFinish(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	code := startLogin(t, env, b.URL())

	var pending pendingLogin
	data, err := os.ReadFile(filepath.Join(env.configDir(), pendingLoginFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &pending); err != nil {
		t.Fatal(err)
	}
	if pending.URL != b.URL() || pending.Handle == "" || pending.Interval < 1 || !pending.ExpiresAt.After(env.clock.Now()) {
		t.Fatalf("pending login = %+v", pending)
	}
	if got := mustCreds(t, env); got.Token != "" {
		t.Fatalf("--start stored a token: %+v", got)
	}

	b.GitHub().Approve(code, "alice")
	r := runCLI(t, env, "login", "--finish").wantCode(t, 0)
	if !strings.Contains(r.stdout, "as alice") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if got := mustCreds(t, env); got.Login != "alice" || got.URL != b.URL() || got.Token == "" {
		t.Fatalf("credentials = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(env.configDir(), pendingLoginFile)); !os.IsNotExist(err) {
		t.Fatalf("the pending file is still there: %v", err)
	}
}

// TestLoginStartHumanOutput: without --json the start output names the
// address, the code and the next command.
func TestLoginStartHumanOutput(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	r := runCLI(t, env, "login", "--url", b.URL(), "--start").wantCode(t, 0)
	for _, want := range []string{"Open ", "enter the code ", "expires at", "peerbus login --finish"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout %q does not contain %q", r.stdout, want)
		}
	}
}

// TestLoginFinishPending: while the code is not approved, --finish exits 1
// with the retry hint, keeps the pending file and waits no longer than
// --wait.
func TestLoginFinishPending(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	code := startLogin(t, env, b.URL())

	r := runCLI(t, env, "login", "--finish", "--wait", "0s").wantCode(t, 1)
	if !strings.Contains(r.stderr, "not approved yet, run `peerbus login --finish` again") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if _, err := os.Stat(filepath.Join(env.configDir(), pendingLoginFile)); err != nil {
		t.Fatalf("the pending file is gone: %v", err)
	}

	before := env.clock.Now()
	runCLI(t, env, "login", "--finish", "--wait", "5s").wantCode(t, 1)
	if waited := env.clock.Now().Sub(before); waited < 5*time.Second || waited > 6*time.Second {
		t.Fatalf("--wait 5s waited %s", waited)
	}

	// The same pending login still completes later. The broker asks GitHub
	// no more often than its interval, on the broker's own clock.
	b.GitHub().Approve(code, "alice")
	b.Advance(time.Minute)
	runCLI(t, env, "login", "--finish").wantCode(t, 0)
}

// TestLoginFinishApprovedWhileWaiting: --finish polls inside its wait and
// takes an approval that arrives meanwhile.
func TestLoginFinishApprovedWhileWaiting(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	code := startLogin(t, env, b.URL())
	var approved bool
	env.onSleep = func(string) {
		if !approved {
			approved = true
			b.GitHub().Approve(code, "alice")
			b.Advance(time.Minute)
		}
	}
	runCLI(t, env, "login", "--finish", "--wait", "30s").wantCode(t, 0)
	if got := mustCreds(t, env); got.Login != "alice" {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestLoginFinishEnded: a handle that expired or was refused ends the
// pending login: exit 1 and the file is removed.
func TestLoginFinishEnded(t *testing.T) {
	tests := []struct {
		name string
		act  func(b *brokertest.Broker, env *cliEnv, code string)
		want string
	}{
		{"expired by the clock", func(_ *brokertest.Broker, env *cliEnv, _ string) { env.clock.Advance(time.Hour) }, "expired or was refused"},
		{"expired at the provider", func(b *brokertest.Broker, _ *cliEnv, code string) { b.GitHub().Expire(code) }, "expired or was refused"},
		{"denied", func(b *brokertest.Broker, _ *cliEnv, code string) { b.GitHub().Deny(code) }, "expired or was refused"},
		{"not allowed", func(b *brokertest.Broker, _ *cliEnv, code string) { b.GitHub().Approve(code, "mallory") }, "not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := githubBroker(t)
			env := newCLIEnv(t)
			code := startLogin(t, env, b.URL())
			tt.act(b, env, code)
			r := runCLI(t, env, "login", "--finish", "--wait", "0s").wantCode(t, 1)
			if !strings.Contains(r.stderr, tt.want) {
				t.Fatalf("stderr = %q, want %q", r.stderr, tt.want)
			}
			if _, err := os.Stat(filepath.Join(env.configDir(), pendingLoginFile)); !os.IsNotExist(err) {
				t.Fatalf("the pending file is still there: %v", err)
			}
			if got := mustCreds(t, env); got.Token != "" {
				t.Fatalf("a token was stored: %+v", got)
			}
		})
	}
}

// TestLoginFinishNothingStarted: --finish without --start says so.
func TestLoginFinishNothingStarted(t *testing.T) {
	env := newCLIEnv(t)
	r := runCLI(t, env, "login", "--finish").wantCode(t, 1)
	if !strings.Contains(r.stderr, "no login is in progress") {
		t.Fatalf("stderr = %q", r.stderr)
	}
}

// TestLoginFinishCorruptPending: a damaged pending file is reported with
// its path.
func TestLoginFinishCorruptPending(t *testing.T) {
	env := newCLIEnv(t)
	if err := os.MkdirAll(env.configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(env.configDir(), pendingLoginFile)
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, env, "login", "--finish").wantCode(t, 2)
	if !strings.Contains(r.stderr, path) {
		t.Fatalf("stderr = %q does not name %s", r.stderr, path)
	}
}

// TestLogoutRevokesAndForgets: the token stops working on the broker and the
// file keeps the address and the secret.
func TestLogoutRevokesAndForgets(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	code := startLogin(t, env, b.URL())
	b.GitHub().Approve(code, "alice")
	runCLI(t, env, "login", "--finish").wantCode(t, 0)
	creds := mustCreds(t, env)
	creds.HMACSecret = secret32
	if err := SaveCredentials(env.configDir(), creds); err != nil {
		t.Fatal(err)
	}

	r := runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged out") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if _, err := client.New(b.URL(), creds.Token).WhoAmI(context.Background()); err == nil {
		t.Fatal("the token still works after logout")
	}
	got := mustCreds(t, env)
	if got.Token != "" || got.Login != "" || got.URL != b.URL() || got.HMACSecret != secret32 {
		t.Fatalf("credentials after logout = %+v", got)
	}
}

// TestLogoutStaticToken: the broker refuses to revoke a configured token;
// the local copy is removed all the same and that is not a failure.
func TestLogoutStaticToken(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.stdin = b.Token("alice")
	runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
	r := runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged out locally") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if got := mustCreds(t, env); got.Token != "" {
		t.Fatalf("credentials after logout = %+v", got)
	}
}

// TestLogoutBrokerUnreachable: the token is removed from the file even when
// the revoke cannot be sent, and the command says it failed.
func TestLogoutBrokerUnreachable(t *testing.T) {
	env := newCLIEnv(t)
	url := deadURL(t)
	if err := SaveCredentials(env.configDir(), Credentials{URL: url, Token: "t0k3n", Login: "alice"}); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, env, "logout").wantCode(t, 1)
	if !strings.Contains(r.stderr, "could not revoke") || strings.Contains(r.stderr, "t0k3n") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	got := mustCreds(t, env)
	if got.Token != "" || got.URL != url {
		t.Fatalf("credentials after logout = %+v", got)
	}
}

// githubLogin logs alice in to b through the device flow in a fresh
// environment and returns it. Every call gives a token of its own.
func githubLogin(t *testing.T, b *brokertest.Broker) *cliEnv {
	t.Helper()
	env := newCLIEnv(t)
	code := startLogin(t, env, b.URL())
	b.GitHub().Approve(code, "alice")
	runCLI(t, env, "login", "--finish").wantCode(t, 0)
	return env
}

// works reports whether the broker accepts token.
func works(b *brokertest.Broker, token string) bool {
	_, err := client.New(b.URL(), token).WhoAmI(context.Background())
	return err == nil
}

// TestLogoutWithATokenInTheEnvironment: logout revokes and forgets the stored
// login. A token in PEERBUS_TOKEN is another login: it is not sent to the
// logout call, stays valid, and the command says that it is still in use.
func TestLogoutWithATokenInTheEnvironment(t *testing.T) {
	b := githubBroker(t)
	env := githubLogin(t, b)
	stored := mustCreds(t, env).Token
	inEnv := mustCreds(t, githubLogin(t, b)).Token
	if stored == inEnv || !works(b, stored) || !works(b, inEnv) {
		t.Fatal("the two logins do not have a working token each")
	}
	env.set(EnvToken, inEnv)

	r := runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged out") {
		t.Errorf("stdout = %q", r.stdout)
	}
	if !strings.Contains(r.stderr, EnvToken) || !strings.Contains(r.stderr, "not revoked") {
		t.Errorf("stderr does not say that the environment's token stays: %q", r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, stored) || strings.Contains(r.stdout+r.stderr, inEnv) {
		t.Error("the output holds a token")
	}
	if works(b, stored) {
		t.Error("the stored token was forgotten here but still works on the broker")
	}
	if !works(b, inEnv) {
		t.Error("the token of the environment was revoked")
	}
	if got := mustCreds(t, env); got.Token != "" || got.Login != "" || got.URL != b.URL() {
		t.Errorf("credentials after logout = %+v", got)
	}

	// nothing stored any more: the environment's token is left alone again
	r = runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "no stored login") || !strings.Contains(r.stdout, EnvToken) || !works(b, inEnv) {
		t.Errorf("second logout: stdout = %q, the environment's token works: %v", r.stdout, works(b, inEnv))
	}
}

// TestLogoutGoesToTheBrokerOfTheStoredLogin: PEERBUS_URL names another host.
// The stored login is revoked where it was issued, and the other host hears
// nothing.
func TestLogoutGoesToTheBrokerOfTheStoredLogin(t *testing.T) {
	b := githubBroker(t)
	env := githubLogin(t, b)
	stored := mustCreds(t, env).Token
	other := newOtherHost(t)
	env.set(EnvURL, other.URL)
	// a problem with another value does not keep anyone from logging out
	env.set(EnvHMACSecret, "too-short")

	r := runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "logged out") {
		t.Errorf("stdout = %q", r.stdout)
	}
	if works(b, stored) {
		t.Error("the stored token still works on its broker")
	}
	if paths, _ := other.requests(); len(paths) != 0 {
		t.Errorf("the other host was asked for %v", paths)
	}
}

// TestLogoutKeepsALoginStoredMeanwhile: the file is changed under the lock
// and only the token that was revoked is removed from it.
func TestLogoutKeepsALoginStoredMeanwhile(t *testing.T) {
	env := newCLIEnv(t)
	// The broker's answer takes long enough for another login to land: here
	// it is stored by the handler itself, before the revoke is answered.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		err := UpdateCredentials(context.Background(), env.configDir(), func(c *Credentials) error {
			c.Token, c.Login = "a-newer-token", "bob"
			return nil
		})
		if err != nil {
			t.Errorf("store the newer login: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	if err := SaveCredentials(env.configDir(), Credentials{URL: srv.URL, Token: "the-old-token", Login: "alice"}); err != nil {
		t.Fatal(err)
	}
	runCLI(t, env, "logout").wantCode(t, 0)
	if got := mustCreds(t, env); got.Token != "a-newer-token" || got.Login != "bob" {
		t.Fatalf("credentials after logout = %+v, want the newer login kept", got)
	}
}

// TestLogoutWhenNotLoggedIn: nothing to do is not an error.
func TestLogoutWhenNotLoggedIn(t *testing.T) {
	env := newCLIEnv(t)
	r := runCLI(t, env, "logout").wantCode(t, 0)
	if !strings.Contains(r.stdout, "not logged in") {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

// TestHMACSetAndClear: the secret is read from stdin, stored with the rest
// of the credentials and removed again.
func TestHMACSetAndClear(t *testing.T) {
	env := newCLIEnv(t)
	if err := SaveCredentials(env.configDir(), Credentials{URL: "http://x", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	env.stdin = secret32 + "\n"
	runCLI(t, env, "hmac", "set").wantCode(t, 0)
	if got := mustCreds(t, env); got.HMACSecret != secret32 || got.Token != "t" || got.URL != "http://x" {
		t.Fatalf("credentials = %+v", got)
	}
	runCLI(t, env, "hmac", "clear").wantCode(t, 0)
	if got := mustCreds(t, env); got.HMACSecret != "" || got.Token != "t" {
		t.Fatalf("credentials after clear = %+v", got)
	}
}

// TestHMACSetFirstCredentials: with no credentials file at all, set creates
// it.
func TestHMACSetFirstCredentials(t *testing.T) {
	env := newCLIEnv(t)
	env.stdin = secret32
	runCLI(t, env, "hmac", "set").wantCode(t, 0)
	if got := mustCreds(t, env); got.HMACSecret != secret32 {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestHMACSetReplacesAShortSecret: a short secret that is stored already
// does not stop the command that replaces it.
func TestHMACSetReplacesAShortSecret(t *testing.T) {
	env := newCLIEnv(t)
	if err := SaveCredentials(env.configDir(), Credentials{HMACSecret: "short"}); err != nil {
		t.Fatal(err)
	}
	env.stdin = secret32
	runCLI(t, env, "hmac", "set").wantCode(t, 0)
	if got := mustCreds(t, env); got.HMACSecret != secret32 {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestHMACFailures: a short secret, a missing one and bad usage exit 2 and
// change nothing.
func TestHMACFailures(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{"short secret", []string{"hmac", "set"}, "short", "at least 32 bytes"},
		{"empty stdin", []string{"hmac", "set"}, "", "at least 32 bytes"},
		{"too long", []string{"hmac", "set"}, strings.Repeat("x", 5000), "longer than"},
		{"no verb", []string{"hmac"}, "", "usage: peerbus hmac set|clear"},
		{"unknown verb", []string{"hmac", "rotate"}, "", "usage: peerbus hmac set|clear"},
		{"extra argument", []string{"hmac", "set", "now"}, "", "usage: peerbus hmac set|clear"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newCLIEnv(t)
			if err := SaveCredentials(env.configDir(), Credentials{HMACSecret: secret32}); err != nil {
				t.Fatal(err)
			}
			env.stdin = tt.stdin
			r := runCLI(t, env, tt.args...).wantCode(t, 2)
			if !strings.Contains(r.stderr, tt.want) {
				t.Fatalf("stderr = %q, want %q", r.stderr, tt.want)
			}
			if got := mustCreds(t, env); got.HMACSecret != secret32 {
				t.Fatalf("a failed command changed the secret: %+v", got)
			}
		})
	}
}

// TestStoredLoginIsValid: the login a login command stores is a valid login
// name, the form peer names are built from.
func TestStoredLoginIsValid(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.stdin = b.Token("alice")
	runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
	if err := wire.ValidateLogin(mustCreds(t, env).Login); err != nil {
		t.Fatal(err)
	}
}

// TestLoginRecordsTheProvider: every way of logging in records the provider
// the broker named, next to the URL it logged in to.
func TestLoginRecordsTheProvider(t *testing.T) {
	t.Run("token on stdin, static broker", func(t *testing.T) {
		b := brokertest.New(t)
		env := newCLIEnv(t)
		env.stdin = b.Token("alice") + "\n"
		runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
		if got := mustCreds(t, env); got.Provider != "static" {
			t.Fatalf("provider = %q, want static", got.Provider)
		}
	})
	t.Run("device flow", func(t *testing.T) {
		b := githubBroker(t)
		env := newCLIEnv(t)
		var acted bool
		env.onSleep = func(stderr string) {
			if !acted {
				acted = true
				b.GitHub().Approve(userCode(t, stderr), "alice")
			}
		}
		runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
		if got := mustCreds(t, env); got.Provider != "github" || got.URL != b.URL() {
			t.Fatalf("credentials = %+v, want provider github", got)
		}
	})
	t.Run("start and finish", func(t *testing.T) {
		b := githubBroker(t)
		env := newCLIEnv(t)
		b.GitHub().Approve(startLogin(t, env, b.URL()), "alice")
		runCLI(t, env, "login", "--finish").wantCode(t, 0)
		if got := mustCreds(t, env); got.Provider != "github" {
			t.Fatalf("provider = %q, want github", got.Provider)
		}
	})
	t.Run("a login to another broker replaces the provider", func(t *testing.T) {
		gh := githubBroker(t)
		st := brokertest.New(t)
		env := newCLIEnv(t)
		gh.GitHub().Approve(startLogin(t, env, gh.URL()), "alice")
		runCLI(t, env, "login", "--finish").wantCode(t, 0)
		env.stdin = st.Token("alice") + "\n"
		runCLI(t, env, "login", "--url", st.URL()).wantCode(t, 0)
		if got := mustCreds(t, env); got.Provider != "static" || got.URL != st.URL() {
			t.Fatalf("credentials = %+v, want provider static for %s", got, st.URL())
		}
	})
}

// TestLoginRecordsTheGitHubAPIURL: the GitHub API address of a GitHub
// Enterprise broker is recorded at login from the user's own flag or
// environment, never from the broker, for a github provider only, and a
// login again to the same broker keeps it.
func TestLoginRecordsTheGitHubAPIURL(t *testing.T) {
	const ghe = "https://github.example/api/v3"
	t.Run("the flag of a start-and-finish login", func(t *testing.T) {
		b := githubBroker(t)
		env := newCLIEnv(t)
		r := runCLI(t, env, "login", "--url", b.URL(), "--start", "--github-api-url", ghe+"/").wantCode(t, 0)
		b.GitHub().Approve(userCode(t, r.stdout), "alice")
		runCLI(t, env, "login", "--finish").wantCode(t, 0)
		if got := mustCreds(t, env); got.GitHubAPIURL != ghe {
			t.Fatalf("github api url = %q, want %q", got.GitHubAPIURL, ghe)
		}
		// a login again without it keeps it
		b.GitHub().Approve(startLogin(t, env, b.URL()), "alice")
		runCLI(t, env, "login", "--finish").wantCode(t, 0)
		if got := mustCreds(t, env); got.GitHubAPIURL != ghe {
			t.Fatalf("after a login again: github api url = %q, want %q", got.GitHubAPIURL, ghe)
		}
	})
	t.Run("the environment of a device-flow login", func(t *testing.T) {
		b := githubBroker(t)
		env := newCLIEnv(t)
		env.set(EnvGitHubAPIURL, ghe)
		var acted bool
		env.onSleep = func(stderr string) {
			if !acted {
				acted = true
				b.GitHub().Approve(userCode(t, stderr), "alice")
			}
		}
		runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
		if got := mustCreds(t, env); got.GitHubAPIURL != ghe {
			t.Fatalf("github api url = %q, want %q", got.GitHubAPIURL, ghe)
		}
	})
	t.Run("not for a static broker", func(t *testing.T) {
		b := brokertest.New(t)
		env := newCLIEnv(t)
		env.stdin = b.Token("alice") + "\n"
		runCLI(t, env, "login", "--url", b.URL(), "--token-stdin", "--github-api-url", ghe).wantCode(t, 0)
		if got := mustCreds(t, env); got.GitHubAPIURL != "" {
			t.Fatalf("github api url = %q on a static broker, want none", got.GitHubAPIURL)
		}
	})
	t.Run("an address that is no URL", func(t *testing.T) {
		env := newCLIEnv(t)
		r := runCLI(t, env, "login", "--url", "http://broker.example", "--github-api-url", "github.example")
		r.wantCode(t, 2)
		if !strings.Contains(r.stderr, "http or https URL") {
			t.Fatalf("stderr = %q", r.stderr)
		}
	})
}

// TestLogoutKeepsTheProvider: the provider belongs to the broker address, not
// to the token.
func TestLogoutKeepsTheProvider(t *testing.T) {
	b := githubBroker(t)
	env := newCLIEnv(t)
	b.GitHub().Approve(startLogin(t, env, b.URL()), "alice")
	runCLI(t, env, "login", "--finish").wantCode(t, 0)
	runCLI(t, env, "logout").wantCode(t, 0)
	if got := mustCreds(t, env); got.Token != "" || got.Provider != "github" || got.URL != b.URL() {
		t.Fatalf("credentials after logout = %+v", got)
	}
}
