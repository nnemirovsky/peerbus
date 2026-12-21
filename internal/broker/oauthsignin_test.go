package broker

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const signinTimeout = 10 * time.Second

// githubBroker is a broker on the GitHub provider with the facade on, a fake
// GitHub that answers every poll (no interval) and the accounts alice (id 1)
// and bob (id 2).
func githubBroker(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	opts = append([]brokerOption{
		withGitHub(identity.Policy{AllowedUsers: []string{"alice", "bob", "alicia"}}), withOAuth(""),
	}, opts...)
	tb := newTestBroker(t, opts...)
	tb.gh.SetInterval(0)
	tb.gh.AddUser("alice", 1)
	tb.gh.AddUser("bob", 2)
	tb.gh.AddUser("mallory", 3)
	return tb
}

// oauthClient returns a harness client that has discovered the broker and
// registered a client.
func (tb *testBroker) oauthClient(t *testing.T) *oauthtest.Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), signinTimeout)
	defer cancel()
	c := oauthtest.New(nil)
	if _, err := c.Discover(ctx, tb.srv.URL+wire.PathMCP); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if _, err := c.Register(ctx, oauthtest.RegisterOptions{Name: "Test Client"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return c
}

// authorizeAs runs the whole authorization of the client with the GitHub
// sign-in of login.
func (tb *testBroker) authorizeAs(t *testing.T, c *oauthtest.Client, login string) *oauthtest.Authorization {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), signinTimeout)
	defer cancel()
	a, err := c.Authorize(ctx, oauthtest.GitHub(func(userCode string) { tb.gh.Approve(userCode, login) }))
	if err != nil {
		t.Fatalf("Authorize as %s: %v", login, err)
	}
	if a.Code == "" {
		t.Fatalf("Authorize as %s: no code, error %q", login, a.ErrorCode)
	}
	return a
}

func codeRow(t *testing.T, tb *testBroker, code string) store.Code {
	t.Helper()
	row, err := tb.store.GetCode(identity.HashToken(code))
	if err != nil {
		t.Fatalf("GetCode: %v", err)
	}
	return row
}

// startAuth makes an authorization request of a new client and returns the
// pending entry it created.
func (tb *testBroker) startAuth(t *testing.T) pendingAuth {
	t.Helper()
	id := tb.registerClient(t, "Raw Client", authRedirect)
	before := tb.pendingCount()
	r, _ := tb.authorize(t, tb.authParams(id, authRedirect))
	if r.status != http.StatusOK {
		t.Fatalf("authorize: %d %s", r.status, r.body)
	}
	if tb.pendingCount() != before+1 {
		t.Fatalf("pending authorizations: %d, want %d", tb.pendingCount(), before+1)
	}
	var found pendingAuth
	tb.svc.pending.mu.Lock()
	defer tb.svc.pending.mu.Unlock()
	for _, p := range tb.svc.pending.entries {
		if p.ClientID == id {
			found = *p
		}
	}
	return found
}

func (p pendingAuth) cookie() *http.Cookie {
	return &http.Cookie{Name: cookiePrefix + p.ID, Value: p.Binding}
}

// postForm posts a page form of the entry with its cookie and CSRF field.
func (tb *testBroker) postForm(t *testing.T, path string, p pendingAuth, extra url.Values) reply {
	t.Helper()
	v := url.Values{"p": {p.ID}, "csrf": {p.CSRF}}
	for k, vs := range extra {
		v[k] = vs
	}
	r, _ := tb.roundTrip(t, http.MethodPost, path, map[string]string{"Content-Type": formContentType},
		[]*http.Cookie{p.cookie()}, v.Encode())
	return r
}

// waitPage loads the wait page of the entry.
func (tb *testBroker) waitPage(t *testing.T, p pendingAuth) reply {
	t.Helper()
	r, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/wait?p="+url.QueryEscape(p.ID), nil, []*http.Cookie{p.cookie()}, "")
	return r
}

// entry returns the current state of an entry.
func (tb *testBroker) entry(t *testing.T, p pendingAuth) pendingAuth {
	t.Helper()
	got, ok := tb.svc.pending.snapshot(p.ID, tb.clock.Now())
	if !ok {
		t.Fatal("the pending authorization is gone")
	}
	return got
}

func tokenRequests(tb *testBroker) int {
	n := 0
	for _, r := range tb.gh.Requests() {
		if strings.HasSuffix(r, "/login/oauth/access_token") {
			n++
		}
	}
	return n
}

func mustStatus(t *testing.T, r reply, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
}

// mustSeeWait fails the test unless a form post answered a 303 to the wait
// page of its own entry on this broker: no form post leads to another origin.
func mustSeeWait(t *testing.T, r reply, p pendingAuth) {
	t.Helper()
	mustStatus(t, r, http.StatusSeeOther)
	if got, want := r.header.Get("Location"), "/oauth/authorize/wait?p="+url.QueryEscape(p.ID); got != want {
		t.Fatalf("Location %q, want %q", got, want)
	}
}

func TestSignIn_GitHubApproval(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	a := tb.authorizeAs(t, c, "alice")

	row := codeRow(t, tb, a.Code)
	if row.Login != "alice" || row.Provider != "github" || row.Subject != "1" || row.Method != "github" || row.Parent != "" {
		t.Errorf("code row = %+v", row)
	}
	if row.ClientID != c.ClientID || row.ClientName != "Test Client" || row.Challenge != oauth.S256(a.Verifier) ||
		row.Resource != tb.publicURL()+"/mcp" || row.Scope != oauth.ScopeBus {
		t.Errorf("code row binds %+v", row)
	}
	if row.RedirectURI != a.RedirectURI || !row.Used.IsZero() {
		t.Errorf("code row redirect %q used %v", row.RedirectURI, row.Used)
	}
	if got := row.Expires.Sub(tb.clock.Now()); got != codeLife {
		t.Errorf("the code lives %v, want %v", got, codeLife)
	}
	if !strings.HasPrefix(a.Code, codePrefix) {
		t.Errorf("code %q has no prefix", a.Code[:4])
	}
	events := strings.Join(tb.auditEvents(t), "\n")
	if strings.Count(events, `"event":"login"`) != 1 || !strings.Contains(events, `"login":"alice"`) {
		t.Errorf("audit events:\n%s", events)
	}
}

func TestSignIn_PollsNoMoreOftenThanTheInterval(t *testing.T) {
	tb := githubBroker(t)
	tb.gh.SetInterval(5)
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)

	for range 4 {
		r := tb.waitPage(t, p)
		mustStatus(t, r, http.StatusOK)
		if !strings.Contains(string(r.body), "checks again every 5 seconds") {
			t.Fatalf("not the wait page: %s", pageText(r.body))
		}
	}
	if got := tokenRequests(tb); got != 1 {
		t.Fatalf("GitHub was asked %d times in one interval, want 1", got)
	}
	tb.clock.Advance(5 * time.Second)
	tb.waitPage(t, p)
	if got := tokenRequests(tb); got != 2 {
		t.Fatalf("GitHub was asked %d times after the interval, want 2", got)
	}
}

// flowProvider is a provider with a device flow a test controls: the wire of
// GitHub is replaced by functions.
type flowProvider struct {
	start func(context.Context) (identity.DeviceStart, error)
	poll  func(context.Context, string) (identity.Identity, bool, error)
}

func (flowProvider) Name() string                                              { return identity.ProviderGitHub }
func (flowProvider) Allowed(identity.Identity) error                           { return nil }
func (f flowProvider) Start(ctx context.Context) (identity.DeviceStart, error) { return f.start(ctx) }

func (f flowProvider) Poll(ctx context.Context, h string) (identity.Identity, bool, error) {
	return f.poll(ctx, h)
}

func newFlow(poll func(context.Context, string) (identity.Identity, bool, error)) flowProvider {
	return flowProvider{
		start: func(context.Context) (identity.DeviceStart, error) {
			return identity.DeviceStart{
				Handle: "h-1", UserCode: "ABCD-1234", VerificationURI: "https://github.example/device",
				Interval: 5 * time.Second, ExpiresIn: 15 * time.Minute,
			}, nil
		},
		poll: poll,
	}
}

var carol = identity.Identity{Login: "carol", Provider: identity.ProviderGitHub, Subject: "77", Via: "user"}

func TestSignIn_SecondLoadWhilePollIsInFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var polls atomic.Int32
	flow := newFlow(func(context.Context, string) (identity.Identity, bool, error) {
		polls.Add(1)
		close(entered)
		<-release
		return carol, false, nil
	})
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)

	first := make(chan reply, 1)
	go func() { first <- tb.waitPage(t, p) }()
	select {
	case <-entered:
	case <-time.After(signinTimeout):
		t.Fatal("the poll did not start")
	}
	// Another tab loads the page while the poll is in flight: it shows the
	// wait page and polls nothing.
	r := tb.waitPage(t, p)
	mustStatus(t, r, http.StatusOK)
	if !strings.Contains(pageText(r.body), "ABCD-1234") {
		t.Errorf("not the wait page: %s", pageText(r.body))
	}
	if polls.Load() != 1 {
		t.Fatalf("%d polls, want 1", polls.Load())
	}
	close(release)
	select {
	case <-first:
	case <-time.After(signinTimeout):
		t.Fatal("the first load did not return")
	}
	got := tb.entry(t, p)
	if got.Status != statusApproved || got.Login != "carol" || got.Code == "" {
		t.Fatalf("entry = %+v, want approved for carol", got)
	}
	if row := codeRow(t, tb, got.Code); row.Login != "carol" || row.Subject != "77" {
		t.Errorf("code row = %+v", row)
	}
}

func TestSignIn_GitHubErrorOnPollStaysInDevice(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	tb.gh.FailNextAt("/login/oauth/access_token", http.StatusInternalServerError)

	r := tb.waitPage(t, p)
	mustStatus(t, r, http.StatusOK)
	if !strings.Contains(pageText(r.body), noticeGitHubRetry) {
		t.Errorf("no notice: %s", pageText(r.body))
	}
	if got := tb.entry(t, p); got.Status != statusDevice || got.Polling {
		t.Fatalf("entry = %+v, want device and not polling", got)
	}
	tb.gh.Approve(tb.entry(t, p).Device.UserCode, "alice")
	tb.waitPage(t, p)
	if got := tb.entry(t, p); got.Status != statusApproved || got.Login != "alice" {
		t.Fatalf("entry = %+v, want approved for alice", got)
	}
}

func TestSignIn_CancelledRequestDoesNotLoseTheApproval(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var ctxEnded atomic.Bool
	flow := newFlow(func(ctx context.Context, _ string) (identity.Identity, bool, error) {
		close(entered)
		<-release
		ctxEnded.Store(ctx.Err() != nil)
		return carol, false, nil
	})
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tb.srv.URL+"/oauth/authorize/wait?p="+url.QueryEscape(p.ID), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(p.cookie())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(signinTimeout):
		t.Fatal("the poll did not start")
	}
	cancel() // the tab is closed
	<-done
	close(release)
	waitUntil(t, "the approval", func() bool { return tb.entry(t, p).Status == statusApproved })
	if ctxEnded.Load() {
		t.Error("the poll's context ended with the request")
	}
}

func TestSignIn_DenyAndExpireOnGitHub(t *testing.T) {
	for name, end := range map[string]func(tb *testBroker, userCode string){
		"deny":   func(tb *testBroker, userCode string) { tb.gh.Deny(userCode) },
		"expire": func(tb *testBroker, userCode string) { tb.gh.Expire(userCode) },
	} {
		t.Run(name, func(t *testing.T) {
			tb := githubBroker(t)
			p := tb.startAuth(t)
			mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
			end(tb, tb.entry(t, p).Device.UserCode)

			r := tb.waitPage(t, p)
			mustStatus(t, r, http.StatusOK)
			text := pageText(r.body)
			if !strings.Contains(text, noticeCodeGone) || !strings.Contains(text, "Sign in with GitHub") {
				t.Fatalf("not the choose page with the notice: %s", text)
			}
			if got := tb.entry(t, p); got.Status != statusChoose || got.Device.Handle != "" {
				t.Fatalf("entry = %+v", got)
			}
			// Starting again works.
			mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
			tb.gh.Approve(tb.entry(t, p).Device.UserCode, "bob")
			tb.waitPage(t, p)
			if got := tb.entry(t, p); got.Status != statusApproved || got.Login != "bob" {
				t.Fatalf("entry = %+v, want approved for bob", got)
			}
		})
	}
}

func TestSignIn_StartFailures(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	tb.gh.FailNextAt("/login/device/code", http.StatusInternalServerError)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	if got := tb.entry(t, p); got.Status != statusChoose || got.Notice != noticeGitHubDown {
		t.Fatalf("entry = %+v", got)
	}
	r := tb.waitPage(t, p)
	if !strings.Contains(pageText(r.body), noticeGitHubDown) {
		t.Errorf("the choose page shows no notice: %s", pageText(r.body))
	}

	// The shared limiter: the next start is refused, the entry stays in choose.
	for range deviceStartLimit {
		tb.svc.deviceStarts.take(tb.clock.Now())
	}
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	if got := tb.entry(t, p); got.Status != statusChoose || got.Notice != noticeStartsBusy {
		t.Fatalf("entry = %+v", got)
	}
}

func TestSignIn_DeniedLoginLeadsToAccessDenied(t *testing.T) {
	tb := githubBroker(t, withGitHub(identity.Policy{AllowedUsers: []string{"alice"}}))
	c := tb.oauthClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), signinTimeout)
	defer cancel()
	a, err := c.Authorize(ctx, oauthtest.GitHub(func(userCode string) { tb.gh.Approve(userCode, "mallory") }))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if a.Code != "" || a.ErrorCode != oauth.CodeAccessDenied {
		t.Fatalf("authorization = %+v, want access_denied at the client's listener", a)
	}
	if n, _ := tb.store.CountCodes("mallory"); n != 0 {
		t.Errorf("mallory has %d codes", n)
	}
}

func TestSignIn_TwoTabsYieldOneCode(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	tb.gh.Approve(tb.entry(t, p).Device.UserCode, "alice")

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tb.waitPage(t, p)
		}()
	}
	wg.Wait()
	got := tb.entry(t, p)
	if got.Status != statusApproved {
		t.Fatalf("entry = %+v", got)
	}
	if n, _ := tb.store.CountCodes("alice"); n != 1 {
		t.Fatalf("%d codes, want 1", n)
	}
	if got := strings.Count(strings.Join(tb.auditEvents(t), "\n"), `"event":"login"`); got != 1 {
		t.Errorf("%d login events, want 1", got)
	}
	// The done page can be shown again while the code lives.
	r := tb.waitPage(t, p)
	if !strings.Contains(string(r.body), got.Code) {
		t.Error("the done page does not hold the code")
	}
}

func TestSignIn_CancelDuringDevice(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	userCode := tb.entry(t, p).Device.UserCode
	r := tb.postForm(t, "/oauth/authorize/cancel", p, nil)
	mustStatus(t, r, http.StatusSeeOther)
	if got := tb.entry(t, p); got.Status != statusCancelled {
		t.Fatalf("entry = %+v", got)
	}
	// The user approves on GitHub anyway: the wait page no longer polls.
	tb.gh.Approve(userCode, "alice")
	tb.waitPage(t, p)
	if tokenRequests(tb) != 0 {
		t.Error("GitHub was polled for a cancelled sign-in")
	}
}

func TestSignIn_ApprovalAfterTheEntryEndedStoresNoCode(t *testing.T) {
	for _, how := range []string{"cancelled", "expired"} {
		t.Run(how, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			flow := newFlow(func(context.Context, string) (identity.Identity, bool, error) {
				close(entered)
				<-release
				return carol, false, nil
			})
			tb := newTestBroker(t, withOAuth(""), withProvider(flow))
			p := tb.startAuth(t)
			mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
			done := make(chan struct{})
			go func() { defer close(done); tb.waitPage(t, p) }()
			<-entered
			if how == "cancelled" {
				mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", p, nil), http.StatusSeeOther)
			} else {
				tb.clock.Advance(pendingMaxLife + time.Second)
			}
			close(release)
			<-done
			// The login was approved and is recorded; no code is left.
			if _, err := tb.store.GetIdentity("carol"); err != nil {
				t.Errorf("the login was not recorded: %v", err)
			}
			if n, err := tb.store.CountCodes("carol"); err != nil || n != 0 {
				t.Errorf("%d codes for carol, %v, want none", n, err)
			}
		})
	}
}

func TestSignIn_EntryOutlivesFifteenMinutesWhileTheDeviceCodeLives(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	tb.clock.Advance(14 * time.Minute)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	if got := tb.entry(t, p); !got.Expires.Equal(p.Created.Add(14*time.Minute + 15*time.Minute)) {
		t.Fatalf("expires %v, want the device code's expiry %v", got.Expires, p.Created.Add(29*time.Minute))
	}
	tb.clock.Advance(10 * time.Minute) // 24 minutes after the start
	r := tb.waitPage(t, p)
	mustStatus(t, r, http.StatusOK)
	tb.clock.Advance(6 * time.Minute) // past 30
	r = tb.waitPage(t, p)
	mustStatus(t, r, http.StatusBadRequest)
}

func TestSignIn_HandOverDuringDeviceFlow(t *testing.T) {
	tb := githubBroker(t)
	c := tb.oauthClient(t)
	oldToken := tb.login(t, "alice")
	first := tb.authorizeAs(t, c, "alice")
	if row := codeRow(t, tb, first.Code); row.Subject != "1" {
		t.Fatalf("first code = %+v", row)
	}

	// The login "alice" now belongs to another GitHub account.
	tb.gh.Rename("alice", "alicia")
	tb.gh.AddUser("alice", 4)
	second := tb.authorizeAs(t, c, "alice")

	row := codeRow(t, tb, second.Code)
	if row.Login != "alice" || row.Subject != "4" {
		t.Errorf("the new code = %+v, want the new holder's", row)
	}
	if _, err := tb.store.GetCode(identity.HashToken(first.Code)); !errors.Is(err, store.ErrCodeInvalid) {
		t.Errorf("the former holder's code: %v, want it gone", err)
	}
	if n, _ := tb.store.CountCodes("alice"); n != 1 {
		t.Errorf("%d codes for alice, want 1", n)
	}
	wantError(t, tb.whoami(t, oldToken), wire.CodeUnauthorized)
	events := strings.Join(tb.auditEvents(t), "\n")
	if !strings.Contains(events, "subject_changed") {
		t.Errorf("no hand-over in the audit log:\n%s", events)
	}
}

// pasteOn pastes a token on the entry's page and returns the entry afterwards.
func (tb *testBroker) pasteOn(t *testing.T, p pendingAuth, token string) pendingAuth {
	t.Helper()
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/token", p, url.Values{"token": {token}}), p)
	return tb.entry(t, p)
}

func TestSignIn_TokenPaste(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuth(t)
	token := tb.token(t, "alice")
	got := tb.pasteOn(t, p, "  "+token+"\n")
	if got.Status != statusApproved || got.Login != "alice" {
		t.Fatalf("entry = %+v", got)
	}
	row := codeRow(t, tb, got.Code)
	if row.Method != "token" || row.Parent != identity.HashToken(token) || row.Login != "alice" ||
		row.Provider != identity.ProviderStatic || row.ClientID != p.ClientID || row.ClientName != "Raw Client" {
		t.Errorf("code row = %+v", row)
	}
	// A paste on a done entry changes nothing.
	again := tb.pasteOn(t, p, tb.token(t, "bob"))
	if again.Code != got.Code || again.Login != "alice" {
		t.Errorf("a second paste changed the entry: %+v", again)
	}
}

func TestSignIn_RefusedTokensCountAndFailTheEntry(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuth(t)
	refused := []string{
		"garbage",
		"pbat_" + strings.Repeat("a", 43), // shaped like a facade token the store does not know
		"pbt_" + strings.Repeat("b", 43),
		staticToken("nobody"),
	}
	for i, token := range refused {
		got := tb.pasteOn(t, p, token)
		if got.Status != statusChoose || got.PasteFailures != i+1 || got.Notice != noticeBadToken {
			t.Fatalf("after %d failures: %+v", i+1, got)
		}
	}
	r := tb.waitPage(t, p)
	if !strings.Contains(pageText(r.body), noticeBadToken) {
		t.Errorf("no notice: %s", pageText(r.body))
	}
	got := tb.pasteOn(t, p, "one more")
	if got.Status != statusFailed {
		t.Fatalf("entry = %+v, want failed after five", got)
	}
	// A good token no longer helps: the entry is failed.
	if got := tb.pasteOn(t, p, tb.token(t, "alice")); got.Status != statusFailed || got.Code != "" {
		t.Fatalf("entry = %+v", got)
	}
	r = tb.waitPage(t, p)
	if !strings.Contains(pageText(r.body), "Too many failed tries") {
		t.Errorf("not the failed page: %s", pageText(r.body))
	}
	if n, _ := tb.store.CountCodes("alice"); n != 0 {
		t.Errorf("%d codes for alice", n)
	}
}

func TestSignIn_LoggedOutTokenIsRefused(t *testing.T) {
	tb := githubBroker(t)
	token := tb.login(t, "alice")
	mustStatus(t, tb.post(t, wire.PathLogout, token, wire.Empty{}), http.StatusOK)
	p := tb.startAuth(t)
	if got := tb.pasteOn(t, p, token); got.Status != statusChoose || got.PasteFailures != 1 {
		t.Fatalf("entry = %+v", got)
	}
	// A live token of the GitHub broker is taken.
	live := tb.login(t, "bob")
	got := tb.pasteOn(t, p, live)
	if got.Status != statusApproved || got.Login != "bob" {
		t.Fatalf("entry = %+v", got)
	}
}

func TestSignIn_BrokerWideFailureLimit(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	// 30 failures over seven entries (five each at most).
	failures := 0
	for failures < pasteBrokerLimit {
		p := tb.startAuth(t)
		for i := 0; i < pasteFailureLimit && failures < pasteBrokerLimit; i++ {
			tb.pasteOn(t, p, "wrong")
			failures++
		}
	}
	p := tb.startAuth(t)
	got := tb.pasteOn(t, p, tb.token(t, "alice"))
	if got.Status != statusChoose || got.Notice != noticePasteBusy || got.PasteFailures != 0 {
		t.Fatalf("entry = %+v, want the broker-wide notice and no check", got)
	}
	tb.clock.Advance(time.Minute)
	if got := tb.pasteOn(t, p, tb.token(t, "alice")); got.Status != statusApproved {
		t.Fatalf("entry = %+v, want approved after the minute", got)
	}
}

func TestSignIn_PasteOnlyOnTheChoosePage(t *testing.T) {
	tb := githubBroker(t)
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	got := tb.pasteOn(t, p, tb.login(t, "bob"))
	if got.Status != statusDevice || got.PasteFailures != 0 {
		t.Fatalf("entry = %+v", got)
	}
}

func TestSignIn_StaticBrokerHasNoGitHub(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	if got := tb.entry(t, p); got.Status != statusChoose || got.Notice != noticeNoGitHub {
		t.Fatalf("entry = %+v", got)
	}
}

func TestSignIn_SecretsOnlyWhereIntended(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuth(t)
	token := tb.token(t, "alice")

	// The pages and answers before the code exists.
	var seen []string
	collect := func(r reply) { seen = append(seen, string(r.body)+headerText(r.header)) }
	wrongToken := "wrong-" + token
	collect(tb.postForm(t, "/oauth/authorize/token", p, url.Values{"token": {wrongToken}}))
	collect(tb.waitPage(t, p))
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/token", p, url.Values{"token": {token}}), p)
	got := tb.entry(t, p)
	done := tb.waitPage(t, p)
	mustStatus(t, done, http.StatusOK)
	if !strings.Contains(string(done.body), got.Code) {
		t.Fatal("the done page holds no code")
	}
	if strings.Contains(string(done.body), token) {
		t.Error("the done page holds the pasted token")
	}
	// The same code in the redirect the browser is sent to: the meta refresh
	// target is the matched redirect URI with code, state and iss.
	if want := authRedirect + "?code=" + got.Code + "&iss=" + url.QueryEscape(tb.publicURL()) + "&state=st-1"; !strings.Contains(html2(done.body), "url="+want) {
		t.Errorf("the redirect is not %s", want)
	}
	// Every other answer holds neither, and neither does the log.
	collect(tb.postForm(t, "/oauth/authorize/cancel", p, nil))
	for i, text := range seen {
		assertNoSecret(t, "answer "+string(rune('a'+i)), text, got.Code, token, wrongToken)
	}
	assertNoSecret(t, "log", tb.log.String(), got.Code, token, wrongToken)
	rows, err := tb.store.AuditRows()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		assertNoSecret(t, "audit row", string(row.Event), got.Code, token, wrongToken)
	}
}

func headerText(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		b.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
	}
	return b.String()
}

// html2 returns the body with the entities of attribute values decoded.
func html2(body []byte) string { return strings.ReplaceAll(string(body), "&amp;", "&") }
