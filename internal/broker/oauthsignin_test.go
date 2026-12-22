package broker

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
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

// released waits until release is closed. A fake that blocks on it gives up
// after signinTimeout with an error of its own, so a test that fails before
// it closes release does not leave a handler blocked and the package hanging
// in the server's cleanup.
func released(release <-chan struct{}) error {
	select {
	case <-release:
		return nil
	case <-time.After(signinTimeout):
		return errors.New("fake flow: never released")
	}
}

var carol = identity.Identity{Login: "carol", Provider: identity.ProviderGitHub, Subject: "77", Via: "user"}

func TestSignIn_SecondLoadWhilePollIsInFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var polls atomic.Int32
	flow := newFlow(func(context.Context, string) (identity.Identity, bool, error) {
		polls.Add(1)
		close(entered)
		if err := released(release); err != nil {
			return identity.Identity{}, false, err
		}
		return carol, false, nil
	})
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)

	first := tb.goWaitPage(p)
	awaitSignal(t, entered, "the poll")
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
	mustStatus(t, await(t, first, "the first load"), http.StatusOK)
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
		if err := released(release); err != nil {
			return identity.Identity{}, false, err
		}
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
	awaitSignal(t, done, "the cancelled request")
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

	loads := make([]<-chan answered, 8)
	for i := range loads {
		loads[i] = tb.goWaitPage(p)
	}
	for _, load := range loads {
		mustStatus(t, await(t, load, "a load of the wait page"), http.StatusOK)
	}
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
				if err := released(release); err != nil {
					return identity.Identity{}, false, err
				}
				return carol, false, nil
			})
			tb := newTestBroker(t, withOAuth(""), withProvider(flow))
			p := tb.startAuth(t)
			mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
			done := tb.goWaitPage(p)
			awaitSignal(t, entered, "the poll")
			if how == "cancelled" {
				mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", p, nil), http.StatusSeeOther)
			} else {
				tb.clock.Advance(pendingMaxLife + time.Second)
			}
			close(release)
			await(t, done, "the load that polled")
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
	if _, err := tb.store.GetCode(identity.HashToken(first.Code)); !errors.Is(err, store.ErrGrantInvalid) {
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

// answered is a reply, or the error of a request that got none, from a
// request a goroutine sent.
type answered struct {
	r   reply
	err error
}

// tryRoundTrip is roundTrip for a goroutine: it fails nothing and returns the
// error instead.
func (tb *testBroker) tryRoundTrip(method, path string, header map[string]string, cookies []*http.Cookie, body string) (reply, error) {
	req, err := http.NewRequest(method, tb.srv.URL+path, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	client := &http.Client{
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return reply{}, err
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: raw}, nil
}

// goRoundTrip sends a request on a goroutine of its own and returns where
// its answer arrives.
func (tb *testBroker) goRoundTrip(method, path string, header map[string]string, cookies []*http.Cookie, body string) <-chan answered {
	ch := make(chan answered, 1)
	go func() {
		r, err := tb.tryRoundTrip(method, path, header, cookies, body)
		ch <- answered{r, err}
	}()
	return ch
}

// goWaitPage loads the wait page of the entry on a goroutine of its own.
func (tb *testBroker) goWaitPage(p pendingAuth) <-chan answered {
	return tb.goRoundTrip(http.MethodGet, "/oauth/authorize/wait?p="+url.QueryEscape(p.ID), nil, []*http.Cookie{p.cookie()}, "")
}

// goPostForm posts a page form of the entry on a goroutine of its own.
func (tb *testBroker) goPostForm(path string, p pendingAuth, extra url.Values) <-chan answered {
	v := url.Values{"p": {p.ID}, "csrf": {p.CSRF}}
	for k, vs := range extra {
		v[k] = vs
	}
	return tb.goRoundTrip(http.MethodPost, path, map[string]string{"Content-Type": formContentType},
		[]*http.Cookie{p.cookie()}, v.Encode())
}

// goTokenPost posts a form to the token endpoint on a goroutine of its own.
func (tb *testBroker) goTokenPost(v url.Values) <-chan answered {
	return tb.goRoundTrip(http.MethodPost, "/oauth/token", map[string]string{"Content-Type": formContentType}, nil, v.Encode())
}

// await waits for the answer of a request a goroutine sent, at most
// signinTimeout, and fails the test (on its own goroutine) when it has none.
func await(t *testing.T, ch <-chan answered, what string) reply {
	t.Helper()
	select {
	case a := <-ch:
		if a.err != nil {
			t.Fatalf("%s: %v", what, a.err)
		}
		return a.r
	case <-time.After(signinTimeout):
		t.Fatalf("%s: no answer", what)
	}
	return reply{}
}

// awaitSignal waits for ch to be closed or to send, at most signinTimeout.
func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(signinTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// notYet fails the test when ch answers within a short window: the request
// is expected to wait for something the test holds.
func notYet(t *testing.T, ch <-chan answered, what string) {
	t.Helper()
	select {
	case a := <-ch:
		t.Fatalf("%s did not wait: %d %s %v", what, a.r.status, a.r.body, a.err)
	case <-time.After(100 * time.Millisecond):
	}
}

// gateProvider is a static provider whose policy a test can stop or fail at
// one call. Every other call admits the login. A token paste asks it twice:
// first when the token is looked up, then when the caller is held.
type gateProvider struct {
	mu      sync.Mutex
	calls   int
	at      int
	fail    error
	entered chan struct{}
	release chan struct{}
}

func (g *gateProvider) Name() string { return identity.ProviderStatic }

func (g *gateProvider) Allowed(identity.Identity) error {
	g.mu.Lock()
	if g.at == 0 {
		g.mu.Unlock()
		return nil
	}
	g.calls++
	if g.calls != g.at {
		g.mu.Unlock()
		return nil
	}
	fail, entered, release := g.fail, g.entered, g.release
	g.at = 0
	g.mu.Unlock()
	if entered != nil {
		close(entered)
		select {
		case <-release:
		case <-time.After(signinTimeout):
			return errors.New("gate: never released")
		}
	}
	return fail
}

// failAt makes call at (counted from now, from 1) answer fail.
func (g *gateProvider) failAt(at int, fail error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls, g.at, g.fail, g.entered, g.release = 0, at, fail, nil, nil
}

// stopAt makes call at (counted from now) wait until release is called, and
// returns the channel that is closed when it is reached.
func (g *gateProvider) stopAt(t *testing.T, at int) (entered <-chan struct{}, release func()) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	in, out := make(chan struct{}), make(chan struct{})
	g.calls, g.at, g.fail, g.entered, g.release = 0, at, nil, in, out
	var once sync.Once
	release = func() { once.Do(func() { close(out) }) }
	t.Cleanup(release)
	return in, release
}

// failCodeInserts makes every insert of a code row fail, as a store that
// cannot write would.
func failCodeInserts(t *testing.T, tb *testBroker) {
	t.Helper()
	if _, err := rawDB(t, tb).Exec(`CREATE TRIGGER fail_codes BEFORE INSERT ON oauth_codes BEGIN SELECT RAISE(ABORT, 'no codes'); END`); err != nil {
		t.Fatalf("create the trigger: %v", err)
	}
}

// pasteBudgetFull reports whether the broker-wide paste budget is untouched.
func (tb *testBroker) pasteBudgetFull() bool { return tb.svc.pasteFailures.full(tb.clock.Now()) }

// pasteBudgetUsed is how much of the broker-wide paste budget is used, on a
// clock that has not moved since it was full.
func (tb *testBroker) pasteBudgetUsed() float64 {
	b := tb.svc.pasteFailures
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.capacity - b.tokens
}

// TestSignIn_PastesInFlightCount: pastes sent at once all find the entry in
// choose, and the entry still checks at most pasteFailureLimit tokens, the
// ones in flight counted. A refused paste keeps its cost of the broker-wide
// budget when another one ended the entry meanwhile.
func TestSignIn_PastesInFlightCount(t *testing.T) {
	gate := &gateProvider{}
	tb := newTestBroker(t, withOAuth(""), withProvider(gate))
	p := tb.startAuth(t)
	alice := tb.token(t, "alice")
	entered, release := gate.stopAt(t, 2)
	ch := tb.goPostForm("/oauth/authorize/token", p, url.Values{"token": {alice}})
	awaitSignal(t, entered, "the hold's check")

	// One paste is in flight: four more are checked, a fifth is not.
	for i := range pasteFailureLimit - 1 {
		if got := tb.pasteOn(t, p, "wrong"); got.Status != statusChoose || got.PasteFailures != i+1 {
			t.Fatalf("paste %d: %+v", i+1, got)
		}
	}
	got := tb.pasteOn(t, p, "wrong")
	if got.Status != statusChoose || got.PasteFailures != pasteFailureLimit-1 || got.PastesInFlight != 1 {
		t.Fatalf("a paste past the limit of the entry was checked: %+v", got)
	}
	if used := tb.pasteBudgetUsed(); used != pasteFailureLimit {
		t.Fatalf("budget used %v, want %d: one per check", used, pasteFailureLimit)
	}

	// The paste in flight is refused under the hold: it is the fifth
	// failure, ends the entry and keeps its cost.
	if _, err := tb.store.RevokeToken(identity.HashToken(alice)); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	release()
	mustSeeWait(t, await(t, ch, "the paste in flight"), p)
	got = tb.entry(t, p)
	if got.Status != statusFailed || got.PasteFailures != pasteFailureLimit || got.PastesInFlight != 0 {
		t.Fatalf("entry = %+v, want failed after %d refused pastes", got, pasteFailureLimit)
	}
	if used := tb.pasteBudgetUsed(); used != pasteFailureLimit {
		t.Errorf("budget used %v, want %d", used, pasteFailureLimit)
	}
}

// TestSignIn_PageFormBodies: a form that carries a token of 4096 bytes (the
// most `login --paste` reads) fits the limit of a page form and is checked
// like any token; a body past the limit and one that is no form are the 400
// page, and the entry is untouched.
func TestSignIn_PageFormBodies(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuth(t)
	got := tb.pasteOn(t, p, strings.Repeat("t", 4096))
	if got.Status != statusChoose || got.PasteFailures != 1 || got.Notice != noticeBadToken {
		t.Fatalf("entry after a 4096-byte token = %+v, want one refused paste", got)
	}

	q := tb.startAuth(t)
	post := func(body string) reply {
		r, _ := tb.roundTrip(t, http.MethodPost, "/oauth/authorize/token",
			map[string]string{"Content-Type": formContentType}, []*http.Cookie{q.cookie()}, body)
		return r
	}
	fields := url.Values{"p": {q.ID}, "csrf": {q.CSRF}}.Encode() + "&token="
	tooLong := fields + strings.Repeat("t", formBodyLimit+1-len(fields))
	if len(tooLong) != formBodyLimit+1 {
		t.Fatalf("the body has %d bytes", len(tooLong))
	}
	for name, body := range map[string]string{"one byte past the limit": tooLong, "no form": fields + "%zz"} {
		text := wantPage(t, post(body), http.StatusBadRequest)
		if !strings.Contains(text, msgRequest) {
			t.Errorf("%s: not the request error page: %s", name, text)
		}
	}
	if got := tb.entry(t, q); got.Status != statusChoose || got.PasteFailures != 0 || got.Notice != "" {
		t.Errorf("the entry changed: %+v", got)
	}
	// Exactly the limit is read.
	exact := fields + strings.Repeat("t", formBodyLimit-len(fields))
	mustSeeWait(t, post(exact), q)
	if got := tb.entry(t, q); got.PasteFailures != 1 {
		t.Errorf("a body of exactly the limit: %+v", got)
	}
}

// startAuthWithout makes an authorization request of a new client without
// the given parameters and returns the entry it created.
func (tb *testBroker) startAuthWithout(t *testing.T, params ...string) pendingAuth {
	t.Helper()
	id := tb.registerClient(t, "Raw Client", authRedirect)
	q := tb.authParams(id, authRedirect)
	for _, name := range params {
		q.Del(name)
	}
	r, _ := tb.authorize(t, q)
	mustStatus(t, r, http.StatusOK)
	tb.svc.pending.mu.Lock()
	defer tb.svc.pending.mu.Unlock()
	for _, p := range tb.svc.pending.entries {
		if p.ClientID == id {
			return *p
		}
	}
	t.Fatal("no pending authorization for the client")
	return pendingAuth{}
}

// TestSignIn_NoStateNoStateBack: a client that sent no state gets none back,
// on the done page's redirect and on the return page's (RFC 6749 section
// 4.1.2).
func TestSignIn_NoStateNoStateBack(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	p := tb.startAuthWithout(t, "state")
	got := tb.pasteOn(t, p, tb.token(t, "alice"))
	if got.Status != statusApproved {
		t.Fatalf("entry = %+v", got)
	}
	done := tb.waitPage(t, p)
	mustStatus(t, done, http.StatusOK)
	want := authRedirect + "?code=" + got.Code + "&iss=" + url.QueryEscape(tb.publicURL())
	if body := html2(done.body); !strings.Contains(body, "url="+want+`"`) || strings.Contains(body, "state") {
		t.Errorf("the done page's redirect is not %s with no state:\n%s", want, body)
	}

	c := tb.startAuthWithout(t, "state")
	mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", c, nil), http.StatusSeeOther)
	ret, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/return?p="+url.QueryEscape(c.ID), nil, []*http.Cookie{c.cookie()}, "")
	mustStatus(t, ret, http.StatusOK)
	body := html2(ret.body)
	if !strings.Contains(body, "url="+authRedirect+"?error=access_denied") || strings.Contains(body, "state") {
		t.Errorf("the return page's redirect carries a state or no error:\n%s", body)
	}
}

// TestSignIn_GoodPastesGiveTheBudgetBack: only failed pastes use the
// broker-wide budget up. After one failure short of the limit, good pastes
// leave the next failure still checked.
func TestSignIn_GoodPastesGiveTheBudgetBack(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	failures := 0
	for failures < pasteBrokerLimit-1 {
		p := tb.startAuth(t)
		for i := 0; i < pasteFailureLimit-1 && failures < pasteBrokerLimit-1; i++ {
			if got := tb.pasteOn(t, p, "wrong"); got.Notice != noticeBadToken {
				t.Fatalf("failure %d: %+v", failures+1, got)
			}
			failures++
		}
	}
	for i := range 3 {
		if got := tb.pasteOn(t, tb.startAuth(t), tb.token(t, "alice")); got.Status != statusApproved {
			t.Fatalf("good paste %d: %+v", i+1, got)
		}
	}
	got := tb.pasteOn(t, tb.startAuth(t), "wrong")
	if got.PasteFailures != 1 || got.Notice != noticeBadToken {
		t.Fatalf("the failure after the good pastes = %+v, want it checked", got)
	}
	// That was the last one the minute takes.
	if got := tb.pasteOn(t, tb.startAuth(t), tb.token(t, "alice")); got.Notice != noticePasteBusy {
		t.Fatalf("past the budget: %+v", got)
	}
}

// TestSignIn_PasteErrorPaths: what a paste comes to when the token is empty,
// when the hold refuses the caller or fails, when the token stops working
// under the hold, when the code cannot be stored, and when the entry ends
// while the code is made. Only a refused token counts as a failed paste, and
// no code is left behind.
func TestSignIn_PasteErrorPaths(t *testing.T) {
	newBroker := func(t *testing.T) (*testBroker, *gateProvider) {
		gate := &gateProvider{}
		return newTestBroker(t, withOAuth(""), withProvider(gate)), gate
	}
	noCodes := func(t *testing.T, tb *testBroker) {
		t.Helper()
		if n, err := tb.store.CountCodes("alice"); err != nil || n != 0 {
			t.Errorf("%d codes for alice (%v), want none", n, err)
		}
	}
	// notCounted: the paste is no failure, and costs the budget nothing.
	notCounted := func(t *testing.T, tb *testBroker, got pendingAuth, notice string) {
		t.Helper()
		if got.Status != statusChoose || got.PasteFailures != 0 || got.Notice != notice {
			t.Errorf("entry = %+v, want choose with %q and no failure", got, notice)
		}
		if !tb.pasteBudgetFull() {
			t.Error("the paste used the broker-wide budget")
		}
	}
	// refused: the paste is one refused token.
	refused := func(t *testing.T, tb *testBroker, got pendingAuth) {
		t.Helper()
		if got.Status != statusChoose || got.PasteFailures != 1 || got.Notice != noticeBadToken {
			t.Errorf("entry = %+v, want one refused paste", got)
		}
		if tb.pasteBudgetFull() {
			t.Error("a refused paste did not use the broker-wide budget")
		}
	}

	t.Run("empty token", func(t *testing.T) {
		tb, _ := newBroker(t)
		p := tb.startAuth(t)
		notCounted(t, tb, tb.pasteOn(t, p, "  \n "), noticeNoToken)
	})
	t.Run("the policy refuses the caller under the hold", func(t *testing.T) {
		tb, gate := newBroker(t)
		p := tb.startAuth(t)
		gate.failAt(2, identity.ErrNotAllowed)
		refused(t, tb, tb.pasteOn(t, p, tb.token(t, "alice")))
		noCodes(t, tb)
	})
	t.Run("the hold fails", func(t *testing.T) {
		tb, gate := newBroker(t)
		p := tb.startAuth(t)
		gate.failAt(2, errors.New("the policy source is down"))
		notCounted(t, tb, tb.pasteOn(t, p, tb.token(t, "alice")), noticeCouldNotSign)
		noCodes(t, tb)
		if !strings.Contains(tb.log.String(), "oauth token paste could not be checked") {
			t.Errorf("the failure is not logged: %s", tb.log.String())
		}
	})
	t.Run("the lookup fails", func(t *testing.T) {
		tb, gate := newBroker(t)
		p := tb.startAuth(t)
		gate.failAt(1, errors.New("the policy source is down"))
		notCounted(t, tb, tb.pasteOn(t, p, tb.token(t, "alice")), noticeCouldNotSign)
		noCodes(t, tb)
	})
	t.Run("the token is revoked under the hold", func(t *testing.T) {
		tb, gate := newBroker(t)
		p := tb.startAuth(t)
		entered, release := gate.stopAt(t, 2)
		ch := tb.goPostForm("/oauth/authorize/token", p, url.Values{"token": {tb.token(t, "alice")}})
		awaitSignal(t, entered, "the hold's check")
		if _, err := tb.store.RevokeToken(identity.HashToken(tb.token(t, "alice"))); err != nil {
			t.Fatalf("RevokeToken: %v", err)
		}
		release()
		mustSeeWait(t, await(t, ch, "the paste"), p)
		refused(t, tb, tb.entry(t, p))
		noCodes(t, tb)
	})
	t.Run("the code cannot be stored", func(t *testing.T) {
		tb, _ := newBroker(t)
		p := tb.startAuth(t)
		failCodeInserts(t, tb)
		notCounted(t, tb, tb.pasteOn(t, p, tb.token(t, "alice")), noticeCouldNotSign)
		if !strings.Contains(tb.log.String(), "oauth code could not be stored") {
			t.Errorf("the failure is not logged: %s", tb.log.String())
		}
	})
	for _, how := range []string{"cancelled", "expired"} {
		t.Run("the entry is "+how+" while the code is made", func(t *testing.T) {
			tb, gate := newBroker(t)
			p := tb.startAuth(t)
			entered, release := gate.stopAt(t, 2)
			ch := tb.goPostForm("/oauth/authorize/token", p, url.Values{"token": {tb.token(t, "alice")}})
			awaitSignal(t, entered, "the hold's check")
			if how == "cancelled" {
				mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", p, nil), http.StatusSeeOther)
			} else {
				tb.clock.Advance(pendingLife)
			}
			release()
			mustSeeWait(t, await(t, ch, "the paste"), p)
			// The code was stored and then deleted: nobody can be handed it.
			noCodes(t, tb)
			if how == "cancelled" {
				if got := tb.entry(t, p); got.Status != statusCancelled || got.Code != "" {
					t.Errorf("entry = %+v", got)
				}
			}
			if !tb.pasteBudgetFull() {
				t.Error("a good token used the broker-wide budget")
			}
		})
	}
}

// TestSignIn_DeviceApprovalThatCannotBeRecorded: a GitHub approval whose
// login and code cannot be stored sends the entry back to choose with a
// notice, and records nothing.
func TestSignIn_DeviceApprovalThatCannotBeRecorded(t *testing.T) {
	flow := newFlow(func(context.Context, string) (identity.Identity, bool, error) { return carol, false, nil })
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	failCodeInserts(t, tb)

	r := tb.waitPage(t, p)
	mustStatus(t, r, http.StatusOK)
	if text := pageText(r.body); !strings.Contains(text, noticeCouldNotSign) {
		t.Errorf("the choose page shows no notice: %s", text)
	}
	if got := tb.entry(t, p); got.Status != statusChoose || got.Device.Handle != "" || got.Notice != noticeCouldNotSign || got.Polling {
		t.Fatalf("entry = %+v, want choose with the notice", got)
	}
	if _, err := tb.store.GetIdentity("carol"); !errors.Is(err, store.ErrUnknownIdentity) {
		t.Errorf("carol was recorded without her code: %v", err)
	}
	if !strings.Contains(tb.log.String(), "oauth sign-in could not be recorded") {
		t.Errorf("the failure is not logged: %s", tb.log.String())
	}
}

// TestSignIn_DevicePollIsBounded: a poll of the device flow runs on a context
// with a deadline of devicePollTimeout, so a GitHub that hangs cannot keep the
// entry polling for good.
func TestSignIn_DevicePollIsBounded(t *testing.T) {
	deadlines := make(chan time.Duration, 1)
	flow := newFlow(func(ctx context.Context, _ string) (identity.Identity, bool, error) {
		dl, ok := ctx.Deadline()
		if !ok {
			deadlines <- -1
		} else {
			deadlines <- time.Until(dl)
		}
		return identity.Identity{}, true, nil
	})
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/github", p, nil), p)
	mustStatus(t, tb.waitPage(t, p), http.StatusOK)
	select {
	case left := <-deadlines:
		if left <= 0 || left > devicePollTimeout || left < devicePollTimeout-requestTimeout {
			t.Errorf("the poll has %v left, want a deadline of %v", left, devicePollTimeout)
		}
	case <-time.After(signinTimeout):
		t.Fatal("no poll")
	}
}

// otherDevice is a provider other than GitHub that offers a device flow. It
// counts Start calls.
type otherDevice struct {
	identity.Provider
	starts atomic.Int32
}

func (o *otherDevice) Name() string { return "other" }

func (o *otherDevice) Start(context.Context) (identity.DeviceStart, error) {
	o.starts.Add(1)
	return identity.DeviceStart{}, errors.New("must not be started")
}

func (o *otherDevice) Poll(context.Context, string) (identity.Identity, bool, error) {
	return identity.Identity{}, false, identity.ErrUnknownHandle
}

func TestSignIn_GitHubFormIsGitHubOnly(t *testing.T) {
	flow := &otherDevice{Provider: identity.NewStatic(nil)}
	tb := newTestBroker(t, withOAuth(""), withProvider(flow))
	p := tb.startAuth(t)

	r, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/wait?p="+url.QueryEscape(p.ID), nil, []*http.Cookie{p.cookie()}, "")
	if text := wantPage(t, r, http.StatusOK); strings.Contains(text, "Sign in with GitHub") ||
		strings.Contains(string(r.body), `action="/oauth/authorize/github"`) {
		t.Errorf("the choose page offers GitHub on another provider:\n%s", text)
	}

	r = tb.postForm(t, "/oauth/authorize/github", p, nil)
	wantPage(t, r, http.StatusBadRequest)
	if r.header.Get("Location") != "" {
		t.Errorf("redirected to %q", r.header.Get("Location"))
	}
	if n := flow.starts.Load(); n != 0 {
		t.Errorf("Start was called %d times", n)
	}
	if got := tb.entry(t, p); got.Status != statusChoose {
		t.Errorf("entry = %+v, want choose", got)
	}
}

// issuerBroker is an OIDC broker with the facade on: the issuer has the users
// alice and bob of eng, and carol of sales.
func issuerBroker(t *testing.T, opts ...oidcfake.Option) *testBroker {
	t.Helper()
	tb := browserBroker(t, opts...)
	tb.idp.AddUser("sub-carol", oidcfake.Claims{"preferred_username": "carol", "groups": []string{"sales"}})
	return tb
}

// issuerStep is a sign-in at the issuer taken to the point where the issuer
// has answered and the browser is about to deliver the answer to the broker.
type issuerStep struct {
	// auth is the authorization request the broker sent the browser to, cookie
	// the upstream cookie it set, callback where the issuer sent the browser
	// back to.
	auth     *url.URL
	cookie   *http.Cookie
	callback *url.URL
}

// beginIssuer presses the issuer form of the entry and follows the 303 and
// the 302 to the issuer, which answers as the account sub (as armed, when sub
// is empty).
func (tb *testBroker) beginIssuer(t *testing.T, p pendingAuth, sub string) issuerStep {
	t.Helper()
	form := tb.postForm(t, wire.PathOAuthAuthorizeOIDC, p, nil)
	mustStatus(t, form, http.StatusSeeOther)
	goPath := wire.PathOAuthAuthorizeOIDCGo + "?p=" + url.QueryEscape(p.ID)
	if got := form.header.Get("Location"); got != goPath {
		t.Fatalf("the form answered a 303 to %q, want %q", got, goPath)
	}
	redirect, cookies := tb.roundTrip(t, http.MethodGet, goPath, nil, []*http.Cookie{p.cookie()}, "")
	mustStatus(t, redirect, http.StatusFound)
	var step issuerStep
	for _, c := range cookies {
		if strings.HasPrefix(c.Name, upstreamCookiePrefix) {
			step.cookie = c
		}
	}
	if step.cookie == nil {
		t.Fatalf("no upstream cookie; cookies = %v", cookies)
	}
	var err error
	if step.auth, err = url.Parse(redirect.header.Get("Location")); err != nil {
		t.Fatalf("authorization address: %v", err)
	}
	if sub != "" {
		tb.idp.AuthorizeAs(sub)
	}
	back := get(t, newHopBrowser(t), step.auth.String())
	mustStatus(t, back, http.StatusFound)
	if step.callback, err = url.Parse(back.header.Get("Location")); err != nil {
		t.Fatalf("callback address: %v", err)
	}
	return step
}

// deliver sends the callback of a step with the cookies of the browser.
func (tb *testBroker) deliver(t *testing.T, p pendingAuth, step issuerStep) (reply, []*http.Cookie) {
	t.Helper()
	return tb.roundTrip(t, http.MethodGet, step.callback.RequestURI(), nil, []*http.Cookie{step.cookie, p.cookie()}, "")
}

var continueRe = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]*)">`)

// wantContinue checks that a callback answered the continue page, which goes
// on to the wait page of the entry, and that the answer is no redirect.
func wantContinue(t *testing.T, r reply, p pendingAuth) {
	t.Helper()
	mustStatus(t, r, http.StatusOK)
	if r.header.Get("Location") != "" {
		t.Errorf("the callback redirected to %q: the cookie of the entry would not follow", r.header.Get("Location"))
	}
	m := continueRe.FindSubmatch(r.body)
	if m == nil {
		t.Fatalf("no meta refresh in the continue page:\n%s", r.body)
	}
	if want := "/oauth/authorize/wait?p=" + url.QueryEscape(p.ID); html.UnescapeString(string(m[1])) != want {
		t.Errorf("the continue page goes to %q, want %q", m[1], want)
	}
}

func TestIssuerSignIn_WholeFlow(t *testing.T) {
	tb := issuerBroker(t)
	c := tb.oauthClient(t)
	a, err := c.Authorize(testCtx(t), oauthtest.Issuer(func() { tb.idp.AuthorizeAs("sub-alice") }))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if a.Code == "" {
		t.Fatalf("no code, error %q", a.ErrorCode)
	}
	row := codeRow(t, tb, a.Code)
	if row.Login != "alice" || row.Provider != "oidc" || row.Subject != tb.idp.URL()+"#sub-alice" || row.Method != "oidc" || row.Parent != "" {
		t.Fatalf("code row = %+v", row)
	}
	// The sign-in kept the issuer's refresh token, sealed, for the account.
	rows := tb.refreshRows(t)
	if len(rows) != 1 || rows[0].Login != "alice" || rows[0].Subject != tb.idp.URL()+"#sub-alice" {
		t.Fatalf("refresh rows = %+v", rows)
	}
	in := tb.exchanged(t, c, a)
	if g := tb.grantOf(t, in.tokens.AccessToken); g.Method != "oidc" || g.Login != "alice" || g.Subject != row.Subject {
		t.Errorf("grant = %+v", g)
	}
	mustStatus(t, tb.mcpAs(t, in.tokens.AccessToken), http.StatusOK)
	events := strings.Join(tb.auditEvents(t), "\n")
	for _, want := range []string{`"event":"login"`, `"provider":"oidc"`, `"event":"oauth_grant"`, `"method":"oidc"`} {
		if !strings.Contains(events, want) {
			t.Errorf("audit lacks %s:\n%s", want, events)
		}
	}
}

func TestIssuerSignIn_ChoosePage(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	r := tb.waitPage(t, p)
	text := wantPage(t, r, http.StatusOK)
	// The sign-in form is answered by a redirect to the issuer, which a
	// browser checks against form-action: the policy names the issuer's origin.
	if csp, want := r.header.Get("Content-Security-Policy"), "form-action 'self' "+tb.idp.URL()+";"; !strings.Contains(csp, want) {
		t.Errorf("Content-Security-Policy = %q, want it to hold %q", csp, want)
	}
	host := strings.TrimPrefix(tb.idp.URL(), "http://")
	for _, want := range []string{
		"Sign in at " + host, host + " will ask you to let this broker read your profile (openid ",
		"re-check your account every 1 hour",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("choose page lacks %q:\n%s", want, text)
		}
	}
	if !strings.Contains(string(r.body), `action="/oauth/authorize/oidc"`) || strings.Contains(text, "GitHub") {
		t.Errorf("the forms of the choose page are wrong:\n%s", r.body)
	}

	off := newTestBroker(t, withOIDC(engPolicy), withOAuth(""), withConfig(func(c *Config) { c.DisableOIDCRecheck = true }))
	if text := wantPage(t, off.waitPage(t, off.startAuth(t)), http.StatusOK); !strings.Contains(text, "keeps no token") {
		t.Errorf("the re-check off is not told:\n%s", text)
	}
}

func TestIssuerSignIn_AbsentWithoutTheCodeFlow(t *testing.T) {
	for name, tb := range map[string]*testBroker{
		"static broker":       newTestBroker(t, withOAuth("")),
		"github broker":       githubBroker(t),
		"issuer without S256": issuerBroker(t, oidcfake.WithS256Missing()),
	} {
		t.Run(name, func(t *testing.T) {
			p := tb.startAuth(t)
			r := tb.waitPage(t, p)
			if strings.Contains(string(r.body), "/oauth/authorize/oidc") {
				t.Errorf("the choose page offers the issuer sign-in:\n%s", r.body)
			}
			mustStatus(t, tb.postForm(t, wire.PathOAuthAuthorizeOIDC, p, nil), http.StatusNotFound)
			g, _ := tb.roundTrip(t, http.MethodGet, wire.PathOAuthAuthorizeOIDCGo+"?p="+url.QueryEscape(p.ID), nil, []*http.Cookie{p.cookie()}, "")
			mustStatus(t, g, http.StatusNotFound)
			if got := tb.entry(t, p); got.Status != statusChoose {
				t.Errorf("entry = %+v", got)
			}
		})
	}
}

func TestIssuerSignIn_Approval(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-alice")

	// The entry waits for this sign-in, and the redirect to the issuer holds
	// the state of the record.
	rec := tb.onlyUpstream(t)
	if rec.Kind != upstreamFacade || rec.Target != p.ID {
		t.Fatalf("upstream record = %+v", rec)
	}
	if got := tb.entry(t, p); got.Status != statusUpstream || got.Upstream != rec.ID {
		t.Fatalf("entry = %+v, want upstream bound to the record", got)
	}
	if got := step.auth.Query().Get("state"); got != rec.ID+"."+rec.Secret {
		t.Errorf("state = %q, want the record's", got)
	}
	// The cookie of the sign-in is Lax and keeps to /oidc/, whatever the
	// cookie of the entry is.
	if step.cookie.Path != "/oidc/" || step.cookie.SameSite != http.SameSiteLaxMode || !step.cookie.HttpOnly {
		t.Errorf("upstream cookie = %+v", step.cookie)
	}

	r, cleared := tb.deliver(t, p, step)
	wantContinue(t, r, p)
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Errorf("the callback did not clear the upstream cookie: %v", cleared)
	}
	got := tb.entry(t, p)
	if got.Status != statusApproved || got.Login != "alice" || got.Code == "" || got.Upstream != "" {
		t.Fatalf("entry after the callback = %+v", got)
	}
	// The continue page's refresh target shows the done page with the code.
	done := tb.waitPage(t, p)
	if text := wantPage(t, done, http.StatusOK); !strings.Contains(text, "alice") || !strings.Contains(html2(done.body), got.Code) {
		t.Errorf("done page:\n%s", text)
	}
	// A replay of the callback finds nothing.
	again, _ := tb.deliver(t, p, step)
	wantPage(t, again, http.StatusForbidden)
}

func TestIssuerSignIn_SecondStartReplacesTheRecord(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	first := tb.beginIssuer(t, p, "sub-alice")
	firstRec := tb.entry(t, p).Upstream
	second := tb.beginIssuer(t, p, "sub-alice")
	if got := tb.entry(t, p).Upstream; got == firstRec || got == "" {
		t.Fatalf("the second start kept the record %q", got)
	}

	// The first callback finds the entry moved on: nothing is recorded.
	r, _ := tb.deliver(t, p, first)
	if text := wantPage(t, r, http.StatusBadRequest); !strings.Contains(text, msgExpired) {
		t.Errorf("first callback page:\n%s", text)
	}
	if _, err := tb.store.GetIdentity("alice"); err == nil {
		t.Error("the replaced sign-in recorded a login")
	}
	if got := tb.entry(t, p); got.Status != statusUpstream {
		t.Fatalf("entry = %+v, want it still waiting for the second", got)
	}
	// The second one finishes.
	r, _ = tb.deliver(t, p, second)
	wantContinue(t, r, p)
	if got := tb.entry(t, p); got.Status != statusApproved {
		t.Fatalf("entry = %+v, want approved", got)
	}
	if n, err := tb.store.CountCodes("alice"); err != nil || n != 1 {
		t.Errorf("%d codes for alice, %v, want one", n, err)
	}
}

func TestIssuerSignIn_CancelledWhileAdmitRuns(t *testing.T) {
	tb := issuerBroker(t)
	bobToken := tb.oidcToken(t, "bob")
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-alice")

	// A hold of another caller keeps admit waiting.
	release, err := tb.svc.hold(Caller{Login: "bob", TokenHash: identity.HashToken(bobToken)})
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	var once sync.Once
	releaseOnce := func() { once.Do(release) }
	defer releaseOnce()
	done := tb.goRoundTrip(http.MethodGet, step.callback.RequestURI(), nil, []*http.Cookie{step.cookie, p.cookie()}, "")
	// A writer waiting on the lock is what makes a read lock unavailable.
	waitUntil(t, "admit to wait for the hold", func() bool {
		if tb.svc.holders.TryRLock() {
			tb.svc.holders.RUnlock()
			return false
		}
		return true
	})
	notYet(t, done, "the callback")

	// The facade answers meanwhile: no map is locked across admit.
	other := tb.startAuth(t)
	wantPage(t, tb.waitPage(t, other), http.StatusOK)
	mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", p, nil), http.StatusSeeOther)

	releaseOnce()
	r := await(t, done, "the callback")
	if text := wantPage(t, r, http.StatusBadRequest); !strings.Contains(text, msgExpired) {
		t.Errorf("callback page:\n%s", text)
	}
	// The login was recorded, and the cancelled entry has no code.
	if _, err := tb.store.GetIdentity("alice"); err != nil {
		t.Errorf("the login was not recorded: %v", err)
	}
	if n, err := tb.store.CountCodes("alice"); err != nil || n != 0 {
		t.Errorf("%d codes for alice, %v, want none", n, err)
	}
	if got := tb.entry(t, p); got.Status != statusCancelled || got.Code != "" {
		t.Errorf("entry = %+v", got)
	}
}

func TestIssuerSignIn_NameHeldByAnotherAccountIsDenied(t *testing.T) {
	tb := issuerBroker(t)
	tb.oidcToken(t, "alice")
	tb.idp.AddUser("sub-mallory", oidcfake.Claims{"preferred_username": "alice", "groups": []string{"eng"}})
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-mallory")
	wantContinue(t, firstOf(tb.deliver(t, p, step)), p)
	if got := tb.entry(t, p); got.Status != statusDenied || got.Code != "" {
		t.Fatalf("entry = %+v, want denied", got)
	}
	if n, err := tb.store.CountCodes("alice"); err != nil || n != 0 {
		t.Errorf("%d codes for alice, %v", n, err)
	}
	id, err := tb.store.GetIdentity("alice")
	if err != nil || id.Subject != tb.idp.URL()+"#sub-alice" {
		t.Errorf("the holder of the name lost it: %+v, %v", id, err)
	}
}

func firstOf(r reply, _ []*http.Cookie) reply { return r }

func TestIssuerSignIn_PolicyRefusalLeadsToAccessDenied(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-carol")
	wantContinue(t, firstOf(tb.deliver(t, p, step)), p)
	if got := tb.entry(t, p); got.Status != statusDenied {
		t.Fatalf("entry = %+v, want denied", got)
	}
	tb.noIdentity(t, "carol")
	denied := tb.waitPage(t, p)
	text := wantPage(t, denied, http.StatusOK)
	if !strings.Contains(text, "This account is not allowed on this broker.") || strings.Contains(text, "GitHub") {
		t.Errorf("denied page:\n%s", text)
	}
	// Its return button ends the sign-in with access_denied to the client.
	mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", p, nil), http.StatusSeeOther)
	back, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/return?p="+url.QueryEscape(p.ID), nil, []*http.Cookie{p.cookie()}, "")
	if !strings.Contains(html2(back.body), "error=access_denied") {
		t.Errorf("return page:\n%s", back.body)
	}
}

func TestIssuerSignIn_CancelAndFailureGoBackToChoose(t *testing.T) {
	host := func(tb *testBroker) string { return strings.TrimPrefix(tb.idp.URL(), "http://") }
	t.Run("cancelled at the issuer", func(t *testing.T) {
		tb := issuerBroker(t)
		p := tb.startAuth(t)
		tb.idp.DenyAuthorize()
		step := tb.beginIssuer(t, p, "")
		wantContinue(t, firstOf(tb.deliver(t, p, step)), p)
		want := "The sign-in at " + host(tb) + " was cancelled."
		if got := tb.entry(t, p); got.Status != statusChoose || got.Notice != want || got.Upstream != "" {
			t.Fatalf("entry = %+v", got)
		}
		if text := wantPage(t, tb.waitPage(t, p), http.StatusOK); !strings.Contains(text, want) || !strings.Contains(text, "Sign in at") {
			t.Errorf("choose page:\n%s", text)
		}
		// Another try works.
		wantContinue(t, firstOf(tb.deliver(t, p, tb.beginIssuer(t, p, "sub-alice"))), p)
		if got := tb.entry(t, p); got.Status != statusApproved {
			t.Errorf("entry = %+v", got)
		}
	})
	t.Run("failed", func(t *testing.T) {
		tb := issuerBroker(t)
		p := tb.startAuth(t)
		tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["nonce"] = "not-the-nonce" })
		step := tb.beginIssuer(t, p, "sub-alice")
		wantContinue(t, firstOf(tb.deliver(t, p, step)), p)
		want := "The sign-in at " + host(tb) + " could not be completed: try again."
		if got := tb.entry(t, p); got.Status != statusChoose || got.Notice != want {
			t.Fatalf("entry = %+v", got)
		}
		tb.noIdentity(t, "alice")
	})
}

func TestIssuerSignIn_WaitPageOfAnEntryLeftAtTheIssuer(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-alice")
	want := "The sign-in at " + strings.TrimPrefix(tb.idp.URL(), "http://") + " did not finish: try again."
	if text := wantPage(t, tb.waitPage(t, p), http.StatusOK); !strings.Contains(text, want) || !strings.Contains(text, "Sign in at") {
		t.Errorf("wait page of an upstream entry:\n%s", text)
	}
	if got := tb.entry(t, p); got.Status != statusUpstream {
		t.Errorf("the page changed the entry: %+v", got)
	}
	// The sign-in still under way can end, and the form can be pressed again.
	mustStatus(t, tb.postForm(t, wire.PathOAuthAuthorizeOIDC, p, nil), http.StatusSeeOther)
	wantContinue(t, firstOf(tb.deliver(t, p, step)), p)
	// An approved entry sends the form back to the wait page.
	r := tb.postForm(t, wire.PathOAuthAuthorizeOIDC, p, nil)
	mustSeeWait(t, r, p)
}

func TestIssuerSignIn_PasteWorksOnAnEntryLeftAtTheIssuer(t *testing.T) {
	tb := issuerBroker(t)
	token := tb.oidcToken(t, "alice")
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-alice")
	mustSeeWait(t, tb.postForm(t, "/oauth/authorize/token", p, url.Values{"token": {token}}), p)
	if got := tb.entry(t, p); got.Status != statusApproved {
		t.Fatalf("entry = %+v, want approved by the paste", got)
	}
	// The sign-in at the issuer comes back to an entry that moved on.
	r, _ := tb.deliver(t, p, step)
	wantPage(t, r, http.StatusBadRequest)
	if n, err := tb.store.CountCodes("alice"); err != nil || n != 1 {
		t.Errorf("%d codes for alice, %v, want the paste's alone", n, err)
	}
}

func TestIssuerSignIn_FormPostsAndPagesNeedTheBrowser(t *testing.T) {
	tb := issuerBroker(t)
	f := startAuth(t, tb, authRedirect)
	second := startAuth(t, tb, "https://client.example/cb").p
	secondCookie := &http.Cookie{Name: "peerbus_oauth_" + second.ID, Value: second.Binding}
	tests := []struct {
		name    string
		cookies []*http.Cookie
		body    string
		extra   map[string]string
		status  int
	}{
		{"no cookie", nil, f.form(f.p.ID, f.p.CSRF), nil, http.StatusForbidden},
		{"another entry's cookie", []*http.Cookie{secondCookie}, f.form(f.p.ID, f.p.CSRF), nil, http.StatusForbidden},
		{"no csrf field", f.cookies, url.Values{"p": {f.p.ID}}.Encode(), nil, http.StatusForbidden},
		{"wrong csrf field", f.cookies, f.form(f.p.ID, second.CSRF), nil, http.StatusForbidden},
		{"cross-site", f.cookies, f.form(f.p.ID, f.p.CSRF), map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"wrong content type", f.cookies, f.form(f.p.ID, f.p.CSRF), map[string]string{"Content-Type": "application/json"}, http.StatusBadRequest},
		{"unknown entry", f.cookies, f.form("nope", f.p.CSRF), nil, http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := f.post(t, wire.PathOAuthAuthorizeOIDC, tc.cookies, tc.body, tc.extra)
			wantPage(t, r, tc.status)
			if r.header.Get("Location") != "" {
				t.Errorf("redirected to %q", r.header.Get("Location"))
			}
		})
	}
	if n := len(tb.svc.upstream.entries); n != 0 {
		t.Errorf("%d sign-ins at the issuer were started by refused requests", n)
	}
	t.Run("the go page needs the cookie", func(t *testing.T) {
		wantPage(t, f.get(t, wire.PathOAuthAuthorizeOIDCGo, nil), http.StatusForbidden)
		wantPage(t, f.get(t, wire.PathOAuthAuthorizeOIDCGo, []*http.Cookie{secondCookie}), http.StatusForbidden)
		if n := len(tb.svc.upstream.entries); n != 0 {
			t.Errorf("%d sign-ins at the issuer were started without the cookie", n)
		}
	})
	t.Run("methods", func(t *testing.T) {
		r, _ := tb.roundTrip(t, http.MethodGet, wire.PathOAuthAuthorizeOIDC, nil, f.cookies, "")
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "POST" {
			t.Errorf("GET form: %d %q", r.status, r.header.Get("Allow"))
		}
		r, _ = tb.roundTrip(t, http.MethodPost, wire.PathOAuthAuthorizeOIDCGo, nil, f.cookies, "")
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "GET" {
			t.Errorf("POST go: %d %q", r.status, r.header.Get("Allow"))
		}
	})
	t.Run("a cancelled entry goes back to the wait page", func(t *testing.T) {
		mustStatus(t, tb.postForm(t, "/oauth/authorize/cancel", f.p, nil), http.StatusSeeOther)
		mustSeeWait(t, tb.postForm(t, wire.PathOAuthAuthorizeOIDC, f.p, nil), f.p)
		g, _ := tb.roundTrip(t, http.MethodGet, wire.PathOAuthAuthorizeOIDCGo+"?p="+url.QueryEscape(f.p.ID), nil, f.cookies, "")
		mustStatus(t, g, http.StatusSeeOther)
		if n := len(tb.svc.upstream.entries); n != 0 {
			t.Errorf("%d sign-ins at the issuer were started for a cancelled entry", n)
		}
	})
}

func TestIssuerSignIn_NothingSecretIsLoggedOrShown(t *testing.T) {
	tb := issuerBroker(t)
	p := tb.startAuth(t)
	step := tb.beginIssuer(t, p, "sub-alice")
	rec := tb.onlyUpstream(t)
	issuerCode := step.callback.Query().Get("code")
	if issuerCode == "" {
		t.Fatal("the issuer sent no code")
	}
	page, _ := tb.deliver(t, p, step)
	wantContinue(t, page, p)
	got := tb.entry(t, p)
	done := tb.waitPage(t, p)
	rows := tb.refreshRows(t)
	if len(rows) != 1 {
		t.Fatalf("refresh rows = %d", len(rows))
	}
	refresh, err := tb.svc.openRefresh(rows[0])
	if err != nil {
		t.Fatalf("openRefresh: %v", err)
	}
	var audit strings.Builder
	events, err := tb.store.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	for _, e := range events {
		audit.Write(e.Event)
	}
	secrets := []string{rec.Secret, rec.Binding, rec.Nonce, rec.Verifier, rec.ID + "." + rec.Secret, issuerCode, refresh, tb.oidcKey, p.Binding, p.CSRF}
	assertNoSecret(t, "log", tb.log.String(), append(secrets, got.Code)...)
	assertNoSecret(t, "audit", audit.String(), append(secrets, got.Code)...)
	assertNoSecret(t, "continue page", string(page.body)+headerText(page.header), append(secrets, got.Code)...)
	// The done page holds the facade code and no other secret.
	assertNoSecret(t, "done page", string(done.body), secrets...)
	if !strings.Contains(html2(done.body), got.Code) {
		t.Error("the done page lacks the code")
	}
}

func TestPendingMap_UpstreamTransitions(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	var m pendingMap
	p, err := m.create(now, pendingRequest{ClientID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if !m.startUpstream(p.ID, "r1", now) || !m.startUpstream(p.ID, "r2", now) {
		t.Fatal("a waiting entry refused a start")
	}
	if _, ok := m.upstreamEntry(p.ID, "r1", now); ok {
		t.Error("the first record still owns the entry")
	}
	if got, ok := m.upstreamEntry(p.ID, "r2", now); !ok || got.Status != statusUpstream {
		t.Errorf("upstreamEntry = %+v, %v", got, ok)
	}
	if m.endUpstream(p.ID, "r1", now, func(*pendingAuth) { t.Error("apply ran for a replaced record") }) {
		t.Error("a replaced record ended the entry")
	}
	if !m.cancel(p.ID, now) || m.startUpstream(p.ID, "r3", now) {
		t.Error("a cancelled entry took a start")
	}
	if m.endUpstream(p.ID, "r2", now, func(*pendingAuth) { t.Error("apply ran for a cancelled entry") }) {
		t.Error("a cancelled entry took an outcome")
	}

	// A start extends the life of an entry to the sign-in's, within its longest.
	q, _ := m.create(now, pendingRequest{})
	late := now.Add(pendingLife - time.Minute)
	if !m.startUpstream(q.ID, "r", late) {
		t.Fatal("start refused")
	}
	if got, _ := m.snapshot(q.ID, late); !got.Expires.Equal(late.Add(upstreamLife)) {
		t.Errorf("expires = %v, want %v", got.Expires, late.Add(upstreamLife))
	}
	if m.startUpstream(q.ID, "r", now.Add(pendingMaxLife+time.Second)) {
		t.Error("an expired entry took a start")
	}
}

func TestDurationText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		time.Hour: "1 hour", 6 * time.Hour: "6 hours", 30 * time.Minute: "30 minutes", time.Minute: "1 minute",
		90 * time.Second: "90 seconds", 45 * time.Second: "45 seconds",
	} {
		if got := durationText(d); got != want {
			t.Errorf("durationText(%v) = %q, want %q", d, got, want)
		}
	}
}
