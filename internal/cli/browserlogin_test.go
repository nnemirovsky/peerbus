package cli

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

var (
	signInPattern     = regexp.MustCompile(`sign in: (\S+)`)
	refreshMetaRegexp = regexp.MustCompile(`<meta http-equiv="refresh" content="3;url=([^"]*)">`)
	longTokenPattern  = regexp.MustCompile(`[A-Za-z0-9_-]{43}`)
)

func oidcPolicy() identity.OIDCPolicy { return identity.OIDCPolicy{AllowedGroups: []string{"eng"}} }

// oidcBroker is a broker that runs the OIDC provider. withDevice and
// withBrowser pick what it offers.
func oidcBroker(t *testing.T, withDevice, withBrowser bool) *brokertest.Broker {
	t.Helper()
	var fake []oidcfake.Option
	if !withDevice {
		fake = append(fake, oidcfake.WithoutDevice())
	}
	opts := []brokertest.Option{brokertest.WithOIDC(oidcPolicy(), fake...)}
	if withBrowser {
		opts = append(opts, brokertest.WithOAuth())
	}
	b := brokertest.New(t, opts...)
	b.OIDC().SetInterval(1)
	return b
}

// browserRun is a `login --browser` that waits for its callback.
type browserRun struct {
	t        *testing.T
	env      *cliEnv
	cmd      *running
	cancel   context.CancelFunc
	signIn   string
	listener string
	expire   chan time.Time
	asked    chan time.Duration
}

// startBrowserLogin runs `peerbus <args>` against b and waits until it printed
// the sign-in address. The listener is recorded and the expiry is the test's.
func startBrowserLogin(t *testing.T, b *brokertest.Broker, args ...string) *browserRun {
	t.Helper()
	return startBrowserLoginAt(t, b.URL(), args...)
}

// startBrowserLoginAt is startBrowserLogin against the broker at brokerURL.
func startBrowserLoginAt(t *testing.T, brokerURL string, args ...string) *browserRun {
	t.Helper()
	env := newCLIEnv(t)
	run := &browserRun{t: t, env: env, expire: make(chan time.Time), asked: make(chan time.Duration, 1)}
	addr := make(chan string, 1)
	env.listen = func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err == nil {
			addr <- ln.Addr().String()
		}
		return ln, err
	}
	env.after = func(d time.Duration) <-chan time.Time {
		run.asked <- d
		return run.expire
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	run.cancel = cancel
	run.cmd = startCLI(ctx, env, append([]string{"login", "--url", brokerURL}, args...)...)
	brokertest.Eventually(t, 20*time.Second, "the sign-in address", func() bool {
		if m := signInPattern.FindStringSubmatch(run.cmd.stderr.String()); m != nil {
			run.signIn = m[1]
		}
		select {
		case run.listener = <-addr:
		default:
		}
		return run.signIn != "" && run.listener != ""
	})
	return run
}

// browse signs in with a browser that keeps cookies and follows redirects,
// and returns the loopback address the result page names and its page.
func browse(t *testing.T, signIn string) (*url.URL, string) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	resp, err := c.Get(signIn)
	if err != nil {
		t.Fatalf("the browser: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	m := refreshMetaRegexp.FindSubmatch(body)
	if m == nil {
		t.Fatalf("no loopback address in the page (status %d):\n%s", resp.StatusCode, body)
	}
	target, err := url.Parse(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatal(err)
	}
	return target, string(body)
}

// reach is what the browser does with the loopback address: it requests it.
func reach(t *testing.T, target string) (int, string) {
	t.Helper()
	c := &http.Client{Timeout: 20 * time.Second}
	resp, err := c.Get(target)
	if err != nil {
		t.Fatalf("the loopback request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

// TestLoginDeviceOnlyBrokerRunsTheDeviceFlow: an OIDC broker without the
// browser login takes `login` through the device flow.
func TestLoginDeviceOnlyBrokerRunsTheDeviceFlow(t *testing.T) {
	b := oidcBroker(t, true, false)
	env := newCLIEnv(t)
	var once sync.Once
	env.onSleep = func(stderr string) {
		if strings.Contains(stderr, "enter the code") {
			once.Do(func() { b.OIDC().ApproveDevice(userCode(t, stderr), "sub-alice") })
		}
	}
	r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
	if !strings.Contains(r.stdout, "as alice") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	if got := mustCreds(t, env); got.Provider != "oidc" || got.Login != "alice" || got.GitHubAPIURL != "" {
		t.Fatalf("credentials = %+v", got)
	}
}

// TestLoginBrowserOnlyBrokerRunsTheBrowserLogin: with no device flow, plain
// `login` runs the browser login, and the test plays the browser through the
// printed address.
func TestLoginBrowserOnlyBrokerRunsTheBrowserLogin(t *testing.T) {
	b := oidcBroker(t, false, true)
	b.OIDC().AuthorizeAs("sub-alice")
	run := startBrowserLogin(t, b, "--github-api-url", "https://github.example/api/v3")
	for _, want := range []string{"Open this address in a browser to sign in: ", "expires at", "peerbus login --paste"} {
		if !strings.Contains(run.cmd.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, run.cmd.stderr.String())
		}
	}
	if d := <-run.asked; d <= 0 {
		t.Errorf("the wait was bound to %v", d)
	}
	target, _ := browse(t, run.signIn)
	if got := target.Host; got != run.listener {
		t.Fatalf("the result page names %s, the client listens on %s", got, run.listener)
	}
	if status, body := reach(t, target.String()); status != http.StatusOK || !strings.Contains(body, "you can close this tab") {
		t.Fatalf("the loopback answered %d %q", status, body)
	}
	r := run.cmd.wait(t).wantCode(t, 0)
	if !strings.Contains(r.stdout, "as alice") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	// saveLogin records the provider and no GitHub API address
	creds := mustCreds(t, run.env)
	if creds.Provider != "oidc" || creds.Login != "alice" || creds.GitHubAPIURL != "" || creds.URL != b.URL() {
		t.Fatalf("credentials = %+v", creds)
	}
	// nothing secret reaches the terminal
	q := target.Query()
	for name, secret := range map[string]string{"code": q.Get("code"), "state": q.Get("state"), "token": creds.Token} {
		if secret == "" {
			t.Fatalf("the %s is empty", name)
		}
		if strings.Contains(r.stdout, secret) || strings.Contains(r.stderr, secret) {
			t.Errorf("the %s is in the output:\n%s\n%s", name, r.stdout, r.stderr)
		}
	}
	if m := longTokenPattern.FindString(r.stdout + r.stderr); m != "" {
		t.Errorf("a long token is in the output: %q", m)
	}
	// the listener is closed with the command
	if conn, err := net.DialTimeout("tcp", run.listener, 2*time.Second); err == nil {
		_ = conn.Close()
		t.Error("the loopback listener is still open")
	}
}

// TestLoginBrowserFlagOnABrokerWithBoth: `--browser` picks the browser login
// where the device flow is the default.
func TestLoginBrowserFlagOnABrokerWithBoth(t *testing.T) {
	b := oidcBroker(t, true, true)
	b.OIDC().AuthorizeAs("sub-bob")
	run := startBrowserLogin(t, b, "--browser")
	target, _ := browse(t, run.signIn)
	reach(t, target.String())
	r := run.cmd.wait(t).wantCode(t, 0)
	if !strings.Contains(r.stdout, "as bob") {
		t.Fatalf("stdout = %q", r.stdout)
	}
}

// TestLoginDefaultOnABrokerWithBothIsTheDeviceFlow.
func TestLoginDefaultOnABrokerWithBothIsTheDeviceFlow(t *testing.T) {
	b := oidcBroker(t, true, true)
	env := newCLIEnv(t)
	var once sync.Once
	env.onSleep = func(stderr string) {
		if strings.Contains(stderr, "enter the code") {
			once.Do(func() { b.OIDC().ApproveDevice(userCode(t, stderr), "sub-alice") })
		}
	}
	r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
	if strings.Contains(r.stderr, "Open this address in a browser") {
		t.Fatalf("the browser login ran:\n%s", r.stderr)
	}
}

// TestLoginBrowserRefusals: --browser needs a browser login on the broker,
// --start needs a device flow, and the flag excludes the other modes.
func TestLoginBrowserRefusals(t *testing.T) {
	deviceOnly := oidcBroker(t, true, false)
	browserOnly := oidcBroker(t, false, true)
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"browser on a device-only broker", []string{"login", "--url", deviceOnly.URL(), "--browser"}, 1, "this broker has no browser login"},
		{"start on a browser-only broker", []string{"login", "--url", browserOnly.URL(), "--start"}, 1, "peerbus login --browser"},
		{"browser with token-stdin", []string{"login", "--browser", "--token-stdin"}, 2, "cannot be combined"},
		{"browser with paste", []string{"login", "--browser", "--paste"}, 2, "cannot be combined"},
		{"browser with start", []string{"login", "--browser", "--start"}, 2, "cannot be combined"},
		{"browser with finish", []string{"login", "--browser", "--finish"}, 2, "cannot be combined"},
		{"browser with wait", []string{"login", "--browser", "--wait", "1s"}, 2, "cannot be combined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newCLIEnv(t)
			r := runCLI(t, env, tt.args...).wantCode(t, tt.code)
			if !strings.Contains(r.stderr, tt.want) {
				t.Errorf("stderr = %q, want %q", r.stderr, tt.want)
			}
			if got := mustCreds(t, env); got.Token != "" {
				t.Errorf("a refused login stored %+v", got)
			}
		})
	}
}

// TestLoginBrowserStrayRequestsAreRefused: a request with another state, or
// for another path, gets a 400 and the wait goes on to the real callback.
func TestLoginBrowserStrayRequestsAreRefused(t *testing.T) {
	b := oidcBroker(t, false, true)
	b.OIDC().AuthorizeAs("sub-alice")
	run := startBrowserLogin(t, b)
	base := "http://" + run.listener
	for _, stray := range []string{
		base + "/callback?code=stray&state=" + strings.Repeat("a", 32),
		base + "/callback?code=stray",
		base + "/elsewhere?code=stray",
		base + "/callback?state=" + strings.Repeat("a", 32),
	} {
		if status, _ := reach(t, stray); status != http.StatusBadRequest {
			t.Errorf("%s answered %d, want 400", stray, status)
		}
	}
	select {
	case code := <-run.cmd.done:
		t.Fatalf("the command ended with %d after a stray request", code)
	default:
	}
	target, _ := browse(t, run.signIn)
	reach(t, target.String())
	run.cmd.wait(t).wantCode(t, 0)
}

// TestCallbackHandlerTakesOneCallback: the loopback takes one GET of the
// callback path with the login's state; a second one with the right state, the
// right state with another method or on another path, and a wrong or missing
// state get a 400 and hand nothing to the wait.
func TestCallbackHandlerTakesOneCallback(t *testing.T) {
	state := strings.Repeat("s", 43)
	got := make(chan callbackResult, 2)
	h := callbackHandler(state, got)
	serve := func(method, target string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		return rec.Code, rec.Body.String()
	}
	right := callbackPath + "?code=c1&state=" + state
	for _, stray := range []struct{ method, target string }{
		{http.MethodPost, right},
		{http.MethodHead, right},
		{http.MethodGet, "/elsewhere?code=c1&state=" + state},
		{http.MethodGet, callbackPath + "/?code=c1&state=" + state},
		{http.MethodGet, callbackPath + "?code=c1&state=" + strings.Repeat("a", 43)},
		{http.MethodGet, callbackPath + "?code=c1"},
		{http.MethodGet, callbackPath + "?state=" + state},
	} {
		if status, body := serve(stray.method, stray.target); status != http.StatusBadRequest || !strings.Contains(body, "not the sign-in") {
			t.Errorf("%s %s answered %d %q", stray.method, stray.target, status, body)
		}
	}
	if status, body := serve(http.MethodGet, right); status != http.StatusOK || body != msgCallbackDone {
		t.Fatalf("the callback answered %d %q", status, body)
	}
	if status, body := serve(http.MethodGet, callbackPath+"?code=c2&state="+state); status != http.StatusBadRequest || !strings.Contains(body, "received already") {
		t.Errorf("the second callback answered %d %q", status, body)
	}
	if res := <-got; res.code != "c1" || res.errCode != "" {
		t.Errorf("the wait got %+v, want the first callback", res)
	}
	select {
	case res := <-got:
		t.Errorf("the wait got a second result %+v", res)
	default:
	}
}

// TestLoginBrowserDenied: error=access_denied ends the login with its message.
func TestLoginBrowserDenied(t *testing.T) {
	b := oidcBroker(t, false, true)
	b.OIDC().DenyAuthorize()
	run := startBrowserLogin(t, b)
	target, _ := browse(t, run.signIn)
	if target.Query().Get("error") != "access_denied" {
		t.Fatalf("the loopback address = %s", target.Redacted())
	}
	reach(t, target.String())
	r := run.cmd.wait(t).wantCode(t, 1)
	if !strings.Contains(r.stderr, msgBrowserDenied) {
		t.Errorf("stderr = %q", r.stderr)
	}
	if got := mustCreds(t, run.env); got.Token != "" {
		t.Errorf("a denied login stored %+v", got)
	}
}

// TestLoginBrowserOtherErrorCodes: any other error code gets the one fixed
// message, which repeats nothing the callback carried.
func TestLoginBrowserOtherErrorCodes(t *testing.T) {
	b := oidcBroker(t, false, true)
	run := startBrowserLogin(t, b)
	// the state is never printed: a denied sign-in shows it on the result
	// page, and the test turns that callback into another error code
	b.OIDC().DenyAuthorize()
	target, _ := browse(t, run.signIn)
	q := target.Query()
	q.Set("error", "server_error<script>")
	target.RawQuery = q.Encode()
	reach(t, target.String())
	r := run.cmd.wait(t).wantCode(t, 1)
	if !strings.Contains(r.stderr, msgBrowserFailed) || strings.Contains(r.stderr, "server_error") {
		t.Errorf("stderr = %q", r.stderr)
	}
}

// TestLoginBrowserExpires: the expiry ends the wait.
func TestLoginBrowserExpires(t *testing.T) {
	b := oidcBroker(t, false, true)
	run := startBrowserLogin(t, b)
	if d := <-run.asked; d != 10*time.Minute {
		t.Errorf("the wait is bound to %v, want the broker's 10 minutes", d)
	}
	close(run.expire)
	r := run.cmd.wait(t).wantCode(t, 1)
	if !strings.Contains(r.stderr, "expired") {
		t.Errorf("stderr = %q", r.stderr)
	}
	if conn, err := net.DialTimeout("tcp", run.listener, 2*time.Second); err == nil {
		_ = conn.Close()
		t.Error("the loopback listener is still open")
	}
}

// TestLoginBrowserInterruptClosesTheListener.
func TestLoginBrowserInterruptClosesTheListener(t *testing.T) {
	b := oidcBroker(t, false, true)
	run := startBrowserLogin(t, b)
	run.cancel()
	run.cmd.wait(t).wantCode(t, 1)
	if conn, err := net.DialTimeout("tcp", run.listener, 2*time.Second); err == nil {
		_ = conn.Close()
		t.Error("the loopback listener is still open")
	}
	if got := mustCreds(t, run.env); got.Token != "" {
		t.Errorf("an interrupted login stored %+v", got)
	}
}

// TestLoginBrowserPasteFromAnotherProcess: the address the browser ended on,
// pasted into `login --paste` of a second process, completes the login.
func TestLoginBrowserPasteFromAnotherProcess(t *testing.T) {
	b := oidcBroker(t, false, true)
	b.OIDC().AuthorizeAs("sub-alice")
	run := startBrowserLogin(t, b)
	target, _ := browse(t, run.signIn)

	other := newCLIEnv(t)
	other.stdin = target.String() + "\n"
	p := runCLI(t, other, "login", "--paste").wantCode(t, 0)
	if !strings.Contains(p.stdout, "delivered the sign-in") {
		t.Fatalf("paste stdout = %q", p.stdout)
	}
	run.cmd.wait(t).wantCode(t, 0)
	if got := mustCreds(t, run.env); got.Login != "alice" || got.Provider != "oidc" {
		t.Fatalf("credentials = %+v", got)
	}
	if got := mustCreds(t, other); got.Token != "" {
		t.Errorf("the pasting process stored %+v", got)
	}
}

// TestLoginBrowserPolicyRefusal: an account the policy refuses ends with the
// not-allowed message, and nothing is stored.
func TestLoginBrowserPolicyRefusal(t *testing.T) {
	b := brokertest.New(t, brokertest.WithOAuth(), brokertest.WithOIDC(
		identity.OIDCPolicy{AllowedGroups: []string{"nobody"}}, oidcfake.WithoutDevice()))
	b.OIDC().AuthorizeAs("sub-alice")
	run := startBrowserLogin(t, b)
	target, _ := browse(t, run.signIn)
	reach(t, target.String())
	r := run.cmd.wait(t)
	if r.code != 1 || !strings.Contains(r.stderr, "not allowed") {
		t.Fatalf("code %d, stderr %q", r.code, r.stderr)
	}
	if got := mustCreds(t, run.env); got.Token != "" {
		t.Errorf("a refused login stored %+v", got)
	}
}

// TestLoginBrowserNameTakenByAnotherAccount: the issuer admits an account
// whose login name another account of the same issuer holds on the broker,
// so the finish is not_allowed. The login ends with the not-allowed message of
// the finish (not the one of a sign-in refused at the issuer), nothing is
// stored, and the name stays with its holder.
func TestLoginBrowserNameTakenByAnotherAccount(t *testing.T) {
	b := oidcBroker(t, true, true)
	b.Token("alice") // the account sub-alice holds the name alice
	b.OIDC().AddUser("sub-alice2", oidcfake.Claims{"preferred_username": "alice", "groups": []string{"eng"}})
	b.OIDC().AuthorizeAs("sub-alice2")
	run := startBrowserLogin(t, b, "--browser")
	target, page := browse(t, run.signIn)
	if target.Query().Get("code") == "" {
		t.Fatalf("the issuer did not admit the account: the page is\n%s", page)
	}
	reach(t, target.String())
	r := run.cmd.wait(t).wantCode(t, 1)
	if !strings.Contains(r.stderr, errLoginDenied.Error()) || strings.Contains(r.stderr, msgBrowserDenied) {
		t.Errorf("stderr = %q, want the not-allowed message of the finish", r.stderr)
	}
	if got := mustCreds(t, run.env); got.Token != "" {
		t.Errorf("a refused login stored %+v", got)
	}
	id, err := b.Store().GetIdentity("alice")
	if err != nil || !strings.HasSuffix(id.Subject, "#sub-alice") {
		t.Errorf("identity = %+v, %v: the newcomer took the name", id, err)
	}
}

// TestLoginBrowserFinishAfterTheLoginExpired: the broker forgets the approved
// login before the browser reaches the loopback, so the finish is
// unknown_handle and the login ends with the expired-or-used message.
func TestLoginBrowserFinishAfterTheLoginExpired(t *testing.T) {
	b := oidcBroker(t, false, true)
	b.OIDC().AuthorizeAs("sub-alice")
	run := startBrowserLogin(t, b)
	target, _ := browse(t, run.signIn)
	// past the longest life of a browser login on the broker (its pending
	// and approved lives, 15 minutes from its start); the client's own
	// expiry is the test's and stays off
	b.Advance(16 * time.Minute)
	reach(t, target.String())
	r := run.cmd.wait(t).wantCode(t, 1)
	if !strings.Contains(r.stderr, msgBrowserGone) {
		t.Errorf("stderr = %q, want %q", r.stderr, msgBrowserGone)
	}
	if got := mustCreds(t, run.env); got.Token != "" {
		t.Errorf("an expired login stored %+v", got)
	}
}

// TestLoginBrowserStartRefused: a broker that refuses the start (here its
// limit of started logins is used up) ends the login with the refusal, and
// the loopback listener is closed.
func TestLoginBrowserStartRefused(t *testing.T) {
	b := oidcBroker(t, false, true)
	req := wire.BrowserStartRequest{
		RedirectURI: "http://127.0.0.1:1" + callbackPath, State: strings.Repeat("s", 32),
		CodeChallenge: oauth.S256(strings.Repeat("v", 43)), CodeChallengeMethod: oauth.MethodS256,
	}
	// the clock of the broker stands still, so the limit does not refill
	for i := 0; ; i++ {
		_, err := b.Service().BrowserStart(req)
		if wire.IsCode(err, wire.CodeRateLimited) {
			break
		}
		if err != nil || i == 1000 {
			t.Fatalf("start %d: %v, want the limit to be reached", i, err)
		}
	}
	env := newCLIEnv(t)
	listened := make(chan string, 1)
	env.listen = func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err == nil {
			listened <- ln.Addr().String()
		}
		return ln, err
	}
	r := runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 1)
	if !strings.Contains(r.stderr, "cannot start the login") || !strings.Contains(r.stderr, wire.CodeRateLimited) {
		t.Errorf("stderr = %q", r.stderr)
	}
	if strings.Contains(r.stderr, "Open this address") {
		t.Errorf("a refused start printed a sign-in address:\n%s", r.stderr)
	}
	if got := mustCreds(t, env); got.Token != "" {
		t.Errorf("a refused login stored %+v", got)
	}
	select {
	case addr := <-listened:
		if conn, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
			_ = conn.Close()
			t.Error("the loopback listener is still open")
		}
	default:
		t.Error("the login did not listen on the loopback address")
	}
}

// fakeBrowserBroker is a broker that offers only the browser login: it takes
// any start, keeps the request, and answers every finish with finish.
type fakeBrowserBroker struct {
	*httptest.Server
	started  chan wire.BrowserStartRequest
	finished chan wire.BrowserFinishRequest
}

func newFakeBrowserBroker(t *testing.T, finish http.HandlerFunc) *fakeBrowserBroker {
	t.Helper()
	f := &fakeBrowserBroker{
		started:  make(chan wire.BrowserStartRequest, 1),
		finished: make(chan wire.BrowserFinishRequest, 1),
	}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", wire.ContentTypeJSON)
		if err := json.NewEncoder(w).Encode(v); err != nil {
			t.Errorf("the fake broker: %v", err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		reply(w, wire.InfoReply{ProtocolVersion: wire.ProtocolVersion, Auth: wire.InfoAuth{Provider: "oidc", BrowserLogin: true}})
	})
	mux.HandleFunc("POST "+wire.PathBrowserStart, func(w http.ResponseWriter, r *http.Request) {
		var req wire.BrowserStartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("the start request: %v", err)
		}
		f.started <- req
		reply(w, wire.BrowserStartReply{Handle: "the-handle", URL: "https://broker.example/oidc/login?b=the-handle", ExpiresIn: 600})
	})
	mux.HandleFunc("POST "+wire.PathBrowserFinish, func(w http.ResponseWriter, r *http.Request) {
		var req wire.BrowserFinishRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("the finish request: %v", err)
		}
		f.finished <- req
		finish(w, r)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// TestLoginBrowserFinishAnswers: what the client makes of the broker's answer
// to the finish of a browser login. The fake broker hands out the sign-in, the
// test delivers the callback with the state the client started with, and the
// finish answer decides the message; nothing is stored.
func TestLoginBrowserFinishAnswers(t *testing.T) {
	jsonReply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", wire.ContentTypeJSON)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	tests := []struct {
		name   string
		finish http.HandlerFunc
		want   string
		absent string
	}{
		{
			"a broker error", jsonReply(http.StatusInternalServerError, `{"error":{"code":"internal","message":"the store failed"}}`),
			"cannot complete the login", msgBrowserFailed,
		},
		{
			"not allowed", jsonReply(http.StatusForbidden, `{"error":{"code":"not_allowed","message":"no"}}`),
			errLoginDenied.Error(), "cannot complete the login",
		},
		{
			"unknown handle", jsonReply(http.StatusNotFound, `{"error":{"code":"unknown_handle","message":"no"}}`),
			msgBrowserGone, "cannot complete the login",
		},
		{
			"ok without a token", jsonReply(http.StatusOK, `{"status":"ok","token":"","login":"alice"}`),
			msgBrowserFailed, "cannot complete the login",
		},
		{
			"a token that is not ok", jsonReply(http.StatusOK, `{"status":"pending","token":"a-token","login":"alice"}`),
			msgBrowserFailed, "cannot complete the login",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeBrowserBroker(t, tt.finish)
			run := startBrowserLoginAt(t, f.URL)
			started := <-f.started
			callback := "http://" + run.listener + callbackPath + "?code=the-code&state=" + url.QueryEscape(started.State)
			if started.RedirectURI != "http://"+run.listener+callbackPath {
				t.Fatalf("the redirect is %q, the client listens on %s", started.RedirectURI, run.listener)
			}
			if status, body := reach(t, callback); status != http.StatusOK || body != msgCallbackDone {
				t.Fatalf("the loopback answered %d %q", status, body)
			}
			r := run.cmd.wait(t).wantCode(t, 1)
			if !strings.Contains(r.stderr, tt.want) || strings.Contains(r.stderr, tt.absent) {
				t.Errorf("stderr = %q, want %q and not %q", r.stderr, tt.want, tt.absent)
			}
			finished := <-f.finished
			if finished.Handle != "the-handle" || finished.Code != "the-code" || oauth.S256(finished.CodeVerifier) != started.CodeChallenge {
				t.Errorf("the finish request = %+v, the start request = %+v", finished, started)
			}
			if got := mustCreds(t, run.env); got.Token != "" {
				t.Errorf("a failed login stored %+v", got)
			}
		})
	}
}

// TestCommandsIncludeBrowser: the flag is in the command table and the usage.
func TestCommandsIncludeBrowser(t *testing.T) {
	for _, c := range Commands() {
		if c.Name != "login" {
			continue
		}
		for _, f := range c.Flags {
			if f == "browser" {
				return
			}
		}
		t.Fatalf("login flags = %v, want browser", c.Flags)
	}
	t.Fatal("no login command")
}

// TestDescribeKeysOIDC: the wording for an OIDC broker.
func TestDescribeKeysOIDC(t *testing.T) {
	d := DescribeKeys(Resolved{Provider: "oidc"}, "", "")
	want := "pins only (the oidc provider recorded at login has no key server: " +
		"pin the keys of your senders with `peerbus key pin`, and ask the operator to list yours for the broker's own check)"
	if d.SenderKeys != want || d.Warning != "" {
		t.Errorf("description = %+v", d)
	}
}

// TestStatusAndKeyShowForOIDC: status and key show say pins only for oidc.
func TestStatusAndKeyShowForOIDC(t *testing.T) {
	k := newKeyEnv(t, "oidc")
	r := runCLI(t, k.env, "status").wantCode(t, ExitOK)
	for _, want := range []string{"provider: oidc (recorded at login)", "sender keys: pins only (the oidc provider recorded at login has no key server"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}
	if rep := statusJSON(t, k.env); rep.Signing.Provider != "oidc" || !strings.HasPrefix(rep.Signing.SenderKeys, "pins only") || rep.Signing.GitHubAPIURL != "" {
		t.Errorf("signing = %+v", rep.Signing)
	}
	runCLI(t, k.env, "key", "init").wantCode(t, ExitOK)
	shown := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
	if !strings.Contains(shown.stdout, "the broker uses the oidc provider, which has no key server") {
		t.Errorf("key show:\n%s", shown.stdout)
	}
}
