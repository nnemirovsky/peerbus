package broker

import (
	"crypto/rand"
	"encoding/base64"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// newBrowser returns a browser: it keeps cookies and follows the redirects of
// the broker and of the issuer, as a user's browser does. It never leaves the
// broker's own pages for the loopback address of a client: that address is
// only named in a page, which a browser would reach by its meta refresh.
func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: requestTimeout}
}

// newHopBrowser is a browser that stops at every redirect, so a test can look
// at each step and change the next one.
func newHopBrowser(t *testing.T) *http.Client {
	t.Helper()
	c := newBrowser(t)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// get sends a GET with the client and reads the whole answer.
func get(t *testing.T, c *http.Client, rawURL string) reply {
	t.Helper()
	resp, err := c.Get(rawURL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: body}
}

// cliLogin is a browser login the way the CLI starts it: the loopback address
// it listens on, its state and its verifier, and what the broker answered.
type cliLogin struct {
	handle   string
	url      string
	redirect string
	state    string
	verifier string
}

// randomText returns n random bytes in base64url.
func randomText(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// startRequest returns a valid start request and the verifier behind it.
func startRequest(t *testing.T) (wire.BrowserStartRequest, cliLogin) {
	t.Helper()
	l := cliLogin{
		redirect: "http://127.0.0.1:51234/callback",
		state:    randomText(t, 24),
		verifier: randomText(t, 32),
	}
	return wire.BrowserStartRequest{
		RedirectURI: l.redirect, State: l.state,
		CodeChallenge: oauth.S256(l.verifier), CodeChallengeMethod: oauth.MethodS256,
	}, l
}

// startBrowserLogin starts a browser login as the CLI does.
func (tb *testBroker) startBrowserLogin(t *testing.T) cliLogin {
	t.Helper()
	req, l := startRequest(t)
	got := decodeReply[wire.BrowserStartReply](t, tb.post(t, wire.PathBrowserStart, "", req))
	if got.Handle == "" || got.ExpiresIn != 600 {
		t.Fatalf("start reply = %+v", got)
	}
	want := tb.svc.cfg.PublicURL + wire.PathOIDCLogin + "?b=" + url.QueryEscape(got.Handle)
	if got.URL != want {
		t.Fatalf("start url = %q, want %q", got.URL, want)
	}
	l.handle, l.url = got.Handle, got.URL
	return l
}

// finishBrowserLogin calls auth/browser/finish.
func (tb *testBroker) finishBrowserLogin(t *testing.T, handle, code, verifier string) reply {
	t.Helper()
	return tb.post(t, wire.PathBrowserFinish, "", wire.BrowserFinishRequest{
		Handle: handle, Code: code, CodeVerifier: verifier,
	})
}

// hop is a sign-in taken to the point where the issuer has answered and the
// browser is about to deliver the answer to the broker.
type hop struct {
	// auth is the authorization request the broker sent the browser to.
	auth *url.URL
	// callback is where the issuer sent the browser back to.
	callback *url.URL
}

// signInUntilCallback runs the sign-in of the account sub up to, and not
// including, the request of the callback. sub "" leaves the issuer as the
// test armed it.
func (tb *testBroker) signInUntilCallback(t *testing.T, c *http.Client, l cliLogin, sub string) hop {
	t.Helper()
	if sub != "" {
		tb.idp.AuthorizeAs(sub)
	}
	first := get(t, c, l.url)
	if first.status != http.StatusFound {
		t.Fatalf("GET login = %d, want 302; body: %s", first.status, first.body)
	}
	auth, err := url.Parse(first.header.Get("Location"))
	if err != nil {
		t.Fatalf("authorization address: %v", err)
	}
	second := get(t, c, auth.String())
	if second.status != http.StatusFound {
		t.Fatalf("the issuer answered %d, want 302; body: %s", second.status, second.body)
	}
	back, err := url.Parse(second.header.Get("Location"))
	if err != nil {
		t.Fatalf("callback address: %v", err)
	}
	return hop{auth: auth, callback: back}
}

var refreshMetaRe = regexp.MustCompile(`<meta http-equiv="refresh" content="3;url=([^"]*)">`)

// pageTarget returns the loopback address a result page sends the browser to.
func pageTarget(t *testing.T, page []byte) *url.URL {
	t.Helper()
	m := refreshMetaRe.FindSubmatch(page)
	if m == nil {
		t.Fatalf("no meta refresh in the page:\n%s", page)
	}
	u, err := url.Parse(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatalf("target address: %v", err)
	}
	return u
}

// callback delivers the callback of h with the browser c.
func (tb *testBroker) callback(t *testing.T, c *http.Client, u *url.URL) reply {
	t.Helper()
	return get(t, c, u.String())
}

// signIn runs a whole sign-in as the account sub and returns the answer of the
// callback.
func (tb *testBroker) signIn(t *testing.T, l cliLogin, sub string) reply {
	t.Helper()
	c := newBrowser(t)
	if sub != "" {
		tb.idp.AuthorizeAs(sub)
	}
	return get(t, c, l.url)
}

// loopbackCode returns the one-time code a result page hands the client, after
// checking it goes to the address the client named with its state.
func loopbackCode(t *testing.T, page reply, l cliLogin) string {
	t.Helper()
	if page.status != http.StatusOK {
		t.Fatalf("result page status = %d; body: %s", page.status, page.body)
	}
	target := pageTarget(t, page.body)
	if got := target.Scheme + "://" + target.Host + target.Path; got != l.redirect {
		t.Fatalf("target = %q, want %q", got, l.redirect)
	}
	q := target.Query()
	if q.Get("state") != l.state {
		t.Fatalf("target state = %q, want the client's", q.Get("state"))
	}
	code := q.Get("code")
	if !strings.HasPrefix(code, browserCodePrefix) {
		t.Fatalf("target has no browser code: %s", target.Redacted())
	}
	return code
}

// wantLoopbackError checks that a result page sends the client an error.
func wantLoopbackError(t *testing.T, page reply, l cliLogin, code string) {
	t.Helper()
	if page.status != http.StatusOK {
		t.Fatalf("result page status = %d; body: %s", page.status, page.body)
	}
	q := pageTarget(t, page.body).Query()
	if q.Get("error") != code || q.Get("state") != l.state || q.Get("code") != "" {
		t.Fatalf("target query = %v, want error=%s and the client's state", q, code)
	}
}

// onlyUpstream returns the one sign-in at the issuer the broker holds.
func (tb *testBroker) onlyUpstream(t *testing.T) upstreamRecord {
	t.Helper()
	tb.svc.upstream.mu.Lock()
	defer tb.svc.upstream.mu.Unlock()
	if len(tb.svc.upstream.entries) != 1 {
		t.Fatalf("the broker holds %d sign-ins at the issuer, want 1", len(tb.svc.upstream.entries))
	}
	for _, rec := range tb.svc.upstream.entries {
		return *rec
	}
	return upstreamRecord{}
}

// browserEntries returns how many browser logins the broker holds.
func (tb *testBroker) browserEntries() int {
	tb.svc.browsers.mu.Lock()
	defer tb.svc.browsers.mu.Unlock()
	return len(tb.svc.browsers.entries)
}

// noIdentity checks that the login has no identity: nothing was recorded.
func (tb *testBroker) noIdentity(t *testing.T, login string) {
	t.Helper()
	if _, err := tb.store.GetIdentity(login); err == nil {
		t.Errorf("%s has an identity: a login was recorded", login)
	}
}

func browserBroker(t *testing.T, opts ...oidcfake.Option) *testBroker {
	t.Helper()
	return newTestBroker(t, withOIDC(engPolicy, opts...), withOAuth(""))
}

func TestBrowserLogin_HappyPath(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)

	// Before the user signs in, the client is told to wait.
	pending := decodeReply[wire.DevicePollReply](t, tb.finishBrowserLogin(t, l.handle, "", ""))
	if pending.Status != wire.DeviceStatusPending {
		t.Fatalf("finish before the callback = %+v, want pending", pending)
	}

	page := tb.signIn(t, l, "sub-alice")
	code := loopbackCode(t, page, l)
	text := string(page.body)
	for _, want := range []string{"Signed in at", "alice", "peerbus login --paste"} {
		if !strings.Contains(text, want) {
			t.Errorf("result page lacks %q:\n%s", want, text)
		}
	}
	// The callback records nothing: the login is recorded by finish.
	tb.noIdentity(t, "alice")
	if rows := tb.refreshRows(t); len(rows) != 0 {
		t.Fatalf("refresh rows before finish = %d", len(rows))
	}

	done := decodeReply[wire.DevicePollReply](t, tb.finishBrowserLogin(t, l.handle, code, l.verifier))
	if done.Status != wire.DeviceStatusOK || done.Login != "alice" || !strings.HasPrefix(done.Token, TokenPrefix) {
		t.Fatalf("finish = %+v", done)
	}
	who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, done.Token))
	if who.Login != "alice" || who.Provider != "oidc" || who.Via != "group:eng" {
		t.Errorf("whoami = %+v", who)
	}
	rows := tb.refreshRows(t)
	if len(rows) != 1 || rows[0].Login != "alice" || rows[0].Subject != tb.idp.URL()+"#sub-alice" {
		t.Fatalf("refresh rows = %+v", rows)
	}
	if got := tb.auditEvents(t); len(got) != 1 || !strings.Contains(got[0], `"event":"login"`) || !strings.Contains(got[0], `"provider":"oidc"`) {
		t.Errorf("audit events = %v, want one login event of the oidc provider", got)
	}
	if tb.browserEntries() != 0 {
		t.Errorf("the finished login is still pending")
	}
}

func TestBrowserLogin_FinishChecksTheCodeAndTheVerifier(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	code := loopbackCode(t, tb.signIn(t, l, "sub-alice"), l)

	// A wrong code changes nothing.
	wantError(t, tb.finishBrowserLogin(t, l.handle, browserCodePrefix+"wrong", l.verifier), wire.CodeUnknownHandle)
	if tb.browserEntries() != 1 {
		t.Fatalf("a wrong code removed the entry")
	}
	// The right code with another verifier removes the entry and the identity in it.
	wantError(t, tb.finishBrowserLogin(t, l.handle, code, randomText(t, 32)), wire.CodeUnknownHandle)
	if tb.browserEntries() != 0 {
		t.Fatalf("a wrong verifier left the entry")
	}
	wantError(t, tb.finishBrowserLogin(t, l.handle, code, l.verifier), wire.CodeUnknownHandle)
	tb.noIdentity(t, "alice")

	// A verifier that is no PKCE verifier is a wrong one.
	l2 := tb.startBrowserLogin(t)
	code2 := loopbackCode(t, tb.signIn(t, l2, "sub-alice"), l2)
	wantError(t, tb.finishBrowserLogin(t, l2.handle, code2, "short"), wire.CodeUnknownHandle)
	if tb.browserEntries() != 0 {
		t.Fatalf("a malformed verifier left the entry")
	}
}

func TestBrowserLogin_FinishTwice(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	code := loopbackCode(t, tb.signIn(t, l, "sub-alice"), l)
	if got := decodeReply[wire.DevicePollReply](t, tb.finishBrowserLogin(t, l.handle, code, l.verifier)); got.Status != wire.DeviceStatusOK {
		t.Fatalf("first finish = %+v", got)
	}
	wantError(t, tb.finishBrowserLogin(t, l.handle, code, l.verifier), wire.CodeUnknownHandle)
	wantError(t, tb.finishBrowserLogin(t, "no-such-handle", code, l.verifier), wire.CodeUnknownHandle)
}

func TestBrowserLogin_PolicyRefusalRecordsNothing(t *testing.T) {
	tb := browserBroker(t)
	tb.idp.AddUser("sub-carol", oidcfake.Claims{"preferred_username": "carol", "groups": []string{"sales"}})
	l := tb.startBrowserLogin(t)
	page := tb.signIn(t, l, "sub-carol")
	wantLoopbackError(t, page, l, "access_denied")
	if !strings.Contains(string(page.body), "not allowed on this broker") {
		t.Errorf("denied page says:\n%s", page.body)
	}
	tb.noIdentity(t, "carol")
	if rows := tb.refreshRows(t); len(rows) != 0 {
		t.Errorf("refresh rows = %d", len(rows))
	}
	wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeNotAllowed)
	// The answer ends the entry.
	wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeUnknownHandle)
}

func TestBrowserLogin_CancelledAtTheIssuer(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	tb.idp.DenyAuthorize()
	page := tb.signIn(t, l, "")
	wantLoopbackError(t, page, l, "access_denied")
	if !strings.Contains(string(page.body), "cancelled") {
		t.Errorf("cancelled page says:\n%s", page.body)
	}
	wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeNotAllowed)
}

func TestBrowserLogin_NonceMismatchFailsTheLogin(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	tb.idp.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["nonce"] = "another-nonce" })
	page := tb.signIn(t, l, "sub-alice")
	wantLoopbackError(t, page, l, "temporarily_unavailable")
	tb.noIdentity(t, "alice")
	wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeUnknownHandle)
}

func TestBrowserLogin_IssuerErrorsAreNotShown(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	c := newHopBrowser(t)
	h := tb.signInUntilCallback(t, c, l, "sub-alice")

	q := url.Values{
		"state":             {h.callback.Query().Get("state")},
		"error":             {"server_error"},
		"error_description": {"<script>alert(1)</script>"},
		"error_uri":         {"https://evil.example/read-this"},
	}
	page := get(t, c, tb.srv.URL+wire.PathOIDCCallback+"?"+q.Encode())
	wantLoopbackError(t, page, l, "temporarily_unavailable")
	for _, secret := range []string{"<script>", "alert(1)", "evil.example", "server_error"} {
		assertNoSecret(t, "page", string(page.body), secret)
	}
	assertNoSecret(t, "log", tb.log.String(), "alert(1)", "evil.example", "<script>")
	if !strings.Contains(tb.log.String(), "server_error") {
		t.Errorf("the log does not name the known error code")
	}
}

func TestBrowserLogin_IssParameter(t *testing.T) {
	t.Run("missing while the document requires it", func(t *testing.T) {
		tb := browserBroker(t, oidcfake.WithIssParameter())
		l := tb.startBrowserLogin(t)
		c := newHopBrowser(t)
		h := tb.signInUntilCallback(t, c, l, "sub-alice")
		if h.callback.Query().Get("iss") != tb.idp.URL() {
			t.Fatalf("the fake sent iss = %q", h.callback.Query().Get("iss"))
		}
		q := h.callback.Query()
		q.Del("iss")
		h.callback.RawQuery = q.Encode()
		wantLoopbackError(t, tb.callback(t, c, h.callback), l, "temporarily_unavailable")
		tb.noIdentity(t, "alice")
	})
	t.Run("of another issuer", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		tb.idp.NextIss("https://other.example")
		wantLoopbackError(t, tb.signIn(t, l, "sub-alice"), l, "temporarily_unavailable")
	})
	t.Run("the issuer's own is accepted", func(t *testing.T) {
		tb := browserBroker(t, oidcfake.WithIssParameter())
		l := tb.startBrowserLogin(t)
		loopbackCode(t, tb.signIn(t, l, "sub-alice"), l)
	})
	t.Run("two of them are refused", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		c := newHopBrowser(t)
		h := tb.signInUntilCallback(t, c, l, "sub-alice")
		q := h.callback.Query()
		q.Add("iss", tb.idp.URL())
		q.Add("iss", tb.idp.URL())
		h.callback.RawQuery = q.Encode()
		wantLoopbackError(t, tb.callback(t, c, h.callback), l, "temporarily_unavailable")
	})
}

func TestBrowserLogin_CallbackNeedsTheBrowserThatStarted(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	c := newHopBrowser(t)
	h := tb.signInUntilCallback(t, c, l, "sub-alice")
	rec := tb.onlyUpstream(t)

	foreign := func(page reply) {
		t.Helper()
		if page.status != http.StatusForbidden || !strings.Contains(string(page.body), "another browser") {
			t.Fatalf("callback = %d:\n%s", page.status, page.body)
		}
		if tb.browserEntries() != 1 {
			t.Fatalf("the refused callback changed the browser login")
		}
		if got := tb.onlyUpstream(t); got.ID != rec.ID {
			t.Fatalf("the refused callback spent the sign-in")
		}
	}
	// No cookie at all.
	foreign(tb.callback(t, newHopBrowser(t), h.callback))
	// The cookie of the name with another record's value.
	req, err := http.NewRequest(http.MethodGet, h.callback.String(), nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.AddCookie(&http.Cookie{Name: upstreamCookiePrefix + rec.ID, Value: randomText(t, 32)})
	resp, err := (&http.Client{Timeout: requestTimeout}).Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	foreign(reply{status: resp.StatusCode, body: body})
	// A wrong secret in the state.
	badState := *h.callback
	q := badState.Query()
	state := q.Get("state")
	q.Set("state", state[:len(state)-1]+flipLast(state))
	badState.RawQuery = q.Encode()
	foreign(tb.callback(t, c, &badState))
	// A state of another form.
	q.Set("state", "x")
	badState.RawQuery = q.Encode()
	foreign(tb.callback(t, c, &badState))

	// The right browser still completes it, once.
	code := loopbackCode(t, tb.callback(t, c, h.callback), l)
	if code == "" {
		t.Fatal("no code")
	}
	replay := tb.callback(t, c, h.callback)
	if replay.status != http.StatusForbidden {
		t.Fatalf("a replayed callback got %d", replay.status)
	}
}

func TestBrowserLogin_CallbackWithoutAUsableCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		code string
	}{
		{"neither a code nor an error", ""},
		{"a code over the bound", strings.Repeat("c", maxCallbackCode+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tb := browserBroker(t)
			l := tb.startBrowserLogin(t)
			c := newHopBrowser(t)
			h := tb.signInUntilCallback(t, c, l, "sub-alice")
			q := url.Values{"state": {h.callback.Query().Get("state")}}
			if tc.code != "" {
				q.Set("code", tc.code)
			}
			page := get(t, c, tb.srv.URL+wire.PathOIDCCallback+"?"+q.Encode())
			wantLoopbackError(t, page, l, "temporarily_unavailable")
			if !strings.Contains(tb.log.String(), "no usable code") {
				t.Errorf("the log does not say why")
			}
			tb.noIdentity(t, "alice")
			wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeUnknownHandle)
		})
	}
}

func TestBrowserLogin_CallbackAfterTheLoginExpired(t *testing.T) {
	tb := browserBroker(t)
	l := tb.startBrowserLogin(t)
	// The sign-in at the issuer starts late, so it outlives the login.
	tb.clock.Advance(browserPendingLife - time.Minute)
	c := newHopBrowser(t)
	h := tb.signInUntilCallback(t, c, l, "sub-alice")
	tb.clock.Advance(2 * time.Minute)
	page := tb.callback(t, c, h.callback)
	if page.status != http.StatusBadRequest || !strings.Contains(string(page.body), "expired or was used already") {
		t.Fatalf("callback = %d:\n%s", page.status, page.body)
	}
	if refreshMetaRe.Match(page.body) {
		t.Errorf("the page sends the browser on:\n%s", page.body)
	}
	tb.noIdentity(t, "alice")
}

// flipLast returns a character that differs from the last one of s.
func flipLast(s string) string {
	if strings.HasSuffix(s, "A") {
		return "B"
	}
	return "A"
}

func TestBrowserLogin_TheNameIsTakenBetweenCallbackAndFinish(t *testing.T) {
	tb := browserBroker(t)
	tb.idp.AddUser("sub-alice2", oidcfake.Claims{
		"preferred_username": "alice", "groups": []string{"eng"},
	})
	l := tb.startBrowserLogin(t)
	code := loopbackCode(t, tb.signIn(t, l, "sub-alice2"), l)
	// Another account takes the name before the client finishes.
	holder := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-alice"))
	if holder.Login != "alice" {
		t.Fatalf("holder login = %q", holder.Login)
	}
	wantError(t, tb.finishBrowserLogin(t, l.handle, code, l.verifier), wire.CodeNotAllowed)
	id, err := tb.store.GetIdentity("alice")
	if err != nil || id.Subject != tb.idp.URL()+"#sub-alice" {
		t.Fatalf("identity = %+v, %v: the newcomer took the name", id, err)
	}
	if rows := tb.refreshRows(t); len(rows) != 1 || rows[0].Subject != id.Subject {
		t.Errorf("refresh rows = %+v", rows)
	}
}

func TestBrowserLogin_FinishAdmitsWithNoMapLockHeld(t *testing.T) {
	tb := browserBroker(t)
	bobToken := tb.oidcToken(t, "bob")
	l := tb.startBrowserLogin(t)
	code := loopbackCode(t, tb.signIn(t, l, "sub-alice"), l)

	// A hold of a caller keeps admit waiting.
	release, err := tb.svc.hold(Caller{Login: "bob", TokenHash: identity.HashToken(bobToken)})
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	var once sync.Once
	releaseOnce := func() { once.Do(release) }
	defer releaseOnce()

	type finished struct {
		reply wire.DevicePollReply
		err   error
	}
	done := make(chan finished, 1)
	go func() {
		r, err := tb.svc.BrowserFinish(wire.BrowserFinishRequest{Handle: l.handle, Code: code, CodeVerifier: l.verifier})
		done <- finished{r, err}
	}()
	// The entry is gone once finish has taken it, and finish then waits in
	// admit for the hold to end.
	entries := func() int {
		got := make(chan int, 1)
		go func() { got <- tb.browserEntries() }()
		select {
		case n := <-got:
			return n
		case <-time.After(requestTimeout):
			t.Fatal("the browser logins are locked while finish waits in admit")
			return 0
		}
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	deadline := time.After(requestTimeout)
	for entries() != 0 {
		select {
		case <-deadline:
			t.Fatal("finish never took the entry")
		case <-tick.C:
		}
	}
	select {
	case r := <-done:
		t.Fatalf("finish returned while a hold was open: %+v, %v", r.reply, r.err)
	default:
	}
	// The maps are free: another login starts and a callback is answered.
	other := tb.startBrowserLogin(t)
	if r := get(t, newHopBrowser(t), tb.srv.URL+wire.PathOIDCCallback+"?state=x"); r.status != http.StatusForbidden {
		t.Fatalf("callback during admit = %d", r.status)
	}
	if !tb.svc.browsers.waiting(other.handle, tb.svc.now()) {
		t.Fatalf("the new login does not wait")
	}
	releaseOnce()
	select {
	case r := <-done:
		if r.err != nil || r.reply.Status != wire.DeviceStatusOK || r.reply.Login != "alice" {
			t.Fatalf("finish = %+v, %v", r.reply, r.err)
		}
	case <-time.After(requestTimeout):
		t.Fatal("finish did not return after the hold ended")
	}
}

func TestBrowserLogin_StartRejectsBadRequests(t *testing.T) {
	tb := browserBroker(t)
	good, _ := startRequest(t)
	tests := []struct {
		name string
		edit func(*wire.BrowserStartRequest)
		ok   bool
	}{
		{"ipv4 loopback", func(*wire.BrowserStartRequest) {}, true},
		{"ipv6 loopback", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://[::1]:5000/cb" }, true},
		{"localhost", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://localhost:5000/cb" }, true},
		{"https", func(r *wire.BrowserStartRequest) { r.RedirectURI = "https://127.0.0.1:5000/cb" }, false},
		{"another host", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://client.example:5000/cb" }, false},
		{"another address", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.2:5000/cb" }, false},
		{"no port", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1/cb" }, false},
		{"port zero", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:0/cb" }, false},
		{"query", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:5000/cb?a=b" }, false},
		{"empty query", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:5000/cb?" }, false},
		{"fragment", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:5000/cb#x" }, false},
		{"user info", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://u@127.0.0.1:5000/cb" }, false},
		{"a space", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:5000/c b" }, false},
		{"too long", func(r *wire.BrowserStartRequest) { r.RedirectURI = "http://127.0.0.1:5000/" + strings.Repeat("a", 300) }, false},
		{"empty", func(r *wire.BrowserStartRequest) { r.RedirectURI = "" }, false},
		{"plain challenge", func(r *wire.BrowserStartRequest) { r.CodeChallengeMethod = "plain" }, false},
		{"no method", func(r *wire.BrowserStartRequest) { r.CodeChallengeMethod = "" }, false},
		{"short challenge", func(r *wire.BrowserStartRequest) { r.CodeChallenge = "abc" }, false},
		{"short state", func(r *wire.BrowserStartRequest) { r.State = "short" }, false},
		{"state with a space", func(r *wire.BrowserStartRequest) { r.State = strings.Repeat("a", 15) + " " }, false},
		{"long state", func(r *wire.BrowserStartRequest) { r.State = strings.Repeat("a", 257) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := good
			tc.edit(&req)
			r := tb.post(t, wire.PathBrowserStart, "", req)
			if tc.ok {
				decodeReply[wire.BrowserStartReply](t, r)
				return
			}
			wantError(t, r, wire.CodeBadRequest)
		})
	}
}

func TestBrowserLogin_UnsupportedWithoutTheCodeFlow(t *testing.T) {
	for name, tb := range map[string]*testBroker{
		"oidc without a public url": newTestBroker(t, withOIDC(engPolicy)),
		"static":                    newTestBroker(t),
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := startRequest(t)
			wantError(t, tb.post(t, wire.PathBrowserStart, "", req), wire.CodeUnsupported)
			wantError(t, tb.finishBrowserLogin(t, "h", "c", "v"), wire.CodeUnsupported)
			for _, path := range []string{wire.PathOIDCLogin + "?b=x", wire.PathOIDCCallback + "?state=x"} {
				if r := get(t, newBrowser(t), tb.srv.URL+path); r.status != http.StatusNotFound {
					t.Errorf("GET %s = %d, want 404", path, r.status)
				}
			}
		})
	}
}

func TestBrowserLogin_RoutesTakeTheirMethods(t *testing.T) {
	tb := browserBroker(t)
	for _, path := range []string{wire.PathOIDCLogin, wire.PathOIDCCallback} {
		r := tb.send(t, http.MethodPost, path, nil, nil)
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != http.MethodGet {
			t.Errorf("POST %s = %d, Allow %q", path, r.status, r.header.Get("Allow"))
		}
	}
	for _, path := range []string{wire.PathBrowserStart, wire.PathBrowserFinish} {
		wantError(t, tb.send(t, http.MethodGet, path, nil, nil), wire.CodeMethodNotAllowed)
	}
}

func TestBrowserLogin_LoginPageNeedsAWaitingLogin(t *testing.T) {
	tb := browserBroker(t)
	for _, target := range []string{"", "?b=", "?b=unknown"} {
		r := get(t, newHopBrowser(t), tb.srv.URL+wire.PathOIDCLogin+target)
		if r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "expired or was used already") {
			t.Errorf("GET login%s = %d:\n%s", target, r.status, r.body)
		}
	}
	if len(tb.svc.upstream.entries) != 0 {
		t.Errorf("a refused page made a sign-in")
	}
}

func TestBrowserLogin_IssuerRedirectAndCookie(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy), withOAuth(""), withConfig(func(c *Config) {
		c.OIDCAuthParams = "hd=example.org&login_hint=alice"
	}))
	l := tb.startBrowserLogin(t)
	r := get(t, newHopBrowser(t), l.url)
	if r.status != http.StatusFound {
		t.Fatalf("status = %d", r.status)
	}
	rec := tb.onlyUpstream(t)
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatalf("Location: %v", err)
	}
	if !strings.HasPrefix(loc.String(), tb.idp.URL()+"/authorize?") {
		t.Fatalf("Location = %s", loc.Redacted())
	}
	q := loc.Query()
	want := map[string]string{
		"response_type": "code", "client_id": oidcfake.ClientID, "redirect_uri": tb.svc.cfg.PublicURL + wire.PathOIDCCallback,
		"state": rec.ID + "." + rec.Secret, "nonce": rec.Nonce, "code_challenge": oauth.S256(rec.Verifier),
		"code_challenge_method": "S256", "hd": "example.org", "login_hint": "alice",
	}
	for name, v := range want {
		if q.Get(name) != v {
			t.Errorf("parameter %s differs from the sign-in's", name)
		}
	}
	if !strings.HasPrefix(q.Get("scope"), "openid ") {
		t.Errorf("scope = %q", q.Get("scope"))
	}
	if q.Has("response_mode") {
		t.Errorf("the request names a response_mode")
	}
	if rec.Kind != upstreamCLI || rec.Target != l.handle {
		t.Errorf("record = %+v, want the CLI target %s", rec, l.handle)
	}

	cookies := r.header.Values("Set-Cookie")
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie = %v", cookies)
	}
	cookie := cookies[0]
	for _, part := range []string{
		upstreamCookiePrefix + rec.ID + "=" + rec.Binding, "Path=/oidc/", "HttpOnly", "SameSite=Lax", "Max-Age=600",
	} {
		if !strings.Contains(cookie, part) {
			t.Errorf("cookie %q lacks %q", cookie, part)
		}
	}
	if strings.Contains(cookie, "Secure") {
		t.Errorf("cookie of an http broker is Secure")
	}
}

func TestBrowserLogin_CookieUnderAPrefixedHTTPSURL(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy), withOAuth("https://broker.example/pb"))
	l := tb.startBrowserLogin(t)
	if l.url != "https://broker.example/pb/oidc/login?b="+url.QueryEscape(l.handle) {
		t.Fatalf("login url = %s", l.url)
	}
	r := get(t, newHopBrowser(t), tb.srv.URL+wire.PathOIDCLogin+"?b="+url.QueryEscape(l.handle))
	if r.status != http.StatusFound {
		t.Fatalf("status = %d: %s", r.status, r.body)
	}
	cookie := r.header.Get("Set-Cookie")
	for _, part := range []string{"Path=/pb/oidc/", "Secure", "SameSite=Lax", "HttpOnly"} {
		if !strings.Contains(cookie, part) {
			t.Errorf("cookie %q lacks %q", cookie, part)
		}
	}
	loc := r.header.Get("Location")
	if !strings.Contains(loc, url.QueryEscape("https://broker.example/pb/oidc/callback")) {
		t.Errorf("redirect_uri of the request is not the public callback")
	}
}

func TestBrowserLogin_Limits(t *testing.T) {
	t.Run("starts share the device start limit", func(t *testing.T) {
		tb := browserBroker(t)
		for range deviceStartLimit - 1 {
			tb.startBrowserLogin(t)
		}
		tb.startLogin(t)
		req, _ := startRequest(t)
		r := tb.post(t, wire.PathBrowserStart, "", req)
		wantError(t, r, wire.CodeRateLimited)
		if r.header.Get("Retry-After") == "" {
			t.Errorf("no Retry-After")
		}
	})
	t.Run("a bad request costs no budget", func(t *testing.T) {
		tb := browserBroker(t)
		req, _ := startRequest(t)
		bad := req
		bad.CodeChallengeMethod = "plain"
		for range 2 * deviceStartLimit {
			wantError(t, tb.post(t, wire.PathBrowserStart, "", bad), wire.CodeBadRequest)
		}
		decodeReply[wire.BrowserStartReply](t, tb.post(t, wire.PathBrowserStart, "", req))
	})
	t.Run("the pending logins are capped", func(t *testing.T) {
		tb := browserBroker(t)
		req, _ := startRequest(t)
		for range maxBrowserLogins {
			if _, err := tb.svc.browsers.create(tb.clock.Now(), req); err != nil {
				t.Fatalf("create: %v", err)
			}
		}
		wantError(t, tb.post(t, wire.PathBrowserStart, "", req), wire.CodeRateLimited)
		// Expired ones make room.
		tb.clock.Advance(browserPendingLife)
		decodeReply[wire.BrowserStartReply](t, tb.post(t, wire.PathBrowserStart, "", req))
	})
	t.Run("sign-ins at the issuer are limited", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		c := newHopBrowser(t)
		for range upstreamStartLimit {
			if r := get(t, c, l.url); r.status != http.StatusFound {
				t.Fatalf("GET login = %d", r.status)
			}
		}
		r := get(t, c, l.url)
		if r.status != http.StatusTooManyRequests || !strings.Contains(string(r.body), "busy") {
			t.Fatalf("past the limit: %d\n%s", r.status, r.body)
		}
		tb.clock.Advance(upstreamStartWindow)
		if r := get(t, c, l.url); r.status != http.StatusFound {
			t.Fatalf("after the window: %d", r.status)
		}
	})
	t.Run("the sign-ins at the issuer are capped", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		for range maxUpstreams {
			if _, err := tb.svc.upstream.create(tb.clock.Now(), upstreamCLI, "x"); err != nil {
				t.Fatalf("create: %v", err)
			}
		}
		r := get(t, newHopBrowser(t), l.url)
		if r.status != http.StatusTooManyRequests {
			t.Fatalf("GET login = %d", r.status)
		}
	})
}

func TestBrowserLogin_ExpiryFollowsTheClock(t *testing.T) {
	t.Run("a login nobody signed in", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		tb.clock.Advance(browserPendingLife)
		if r := get(t, newHopBrowser(t), l.url); r.status != http.StatusBadRequest {
			t.Fatalf("GET login = %d", r.status)
		}
		wantError(t, tb.finishBrowserLogin(t, l.handle, "", ""), wire.CodeUnknownHandle)
	})
	t.Run("an approved login the client never finished", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		tb.clock.Advance(9 * time.Minute)
		code := loopbackCode(t, tb.signIn(t, l, "sub-alice"), l)
		tb.svc.browsers.mu.Lock()
		e := tb.svc.browsers.entries[l.handle]
		lives := e.Expires.Sub(tb.clock.Now())
		tb.svc.browsers.mu.Unlock()
		if lives != browserApprovedLife {
			t.Fatalf("an approved login lives %v, want %v", lives, browserApprovedLife)
		}
		tb.clock.Advance(browserApprovedLife)
		wantError(t, tb.finishBrowserLogin(t, l.handle, code, l.verifier), wire.CodeUnknownHandle)
		tb.noIdentity(t, "alice")
		if rows := tb.refreshRows(t); len(rows) != 0 {
			t.Errorf("an unfinished login left a refresh row")
		}
		if tokens, err := tb.store.ListTokens("alice"); err != nil || len(tokens) != 0 {
			t.Errorf("an unfinished login left tokens: %v, %v", tokens, err)
		}
	})
	t.Run("a sign-in at the issuer", func(t *testing.T) {
		tb := browserBroker(t)
		l := tb.startBrowserLogin(t)
		c := newHopBrowser(t)
		h := tb.signInUntilCallback(t, c, l, "sub-alice")
		tb.clock.Advance(upstreamLife)
		if r := tb.callback(t, c, h.callback); r.status != http.StatusForbidden {
			t.Fatalf("a callback after %v = %d", upstreamLife, r.status)
		}
	})
	t.Run("the sweep drops what expired", func(t *testing.T) {
		tb := browserBroker(t)
		tb.startBrowserLogin(t)
		l := tb.startBrowserLogin(t)
		get(t, newHopBrowser(t), l.url)
		tb.clock.Advance(browserPendingLife)
		if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
			t.Fatalf("Sweep: %v", err)
		}
		if n := tb.browserEntries(); n != 0 {
			t.Errorf("%d browser logins left", n)
		}
		tb.svc.upstream.mu.Lock()
		defer tb.svc.upstream.mu.Unlock()
		if n := len(tb.svc.upstream.entries); n != 0 {
			t.Errorf("%d sign-ins left", n)
		}
	})
}

func TestBrowserLogin_PagesHaveTheHeaders(t *testing.T) {
	tb := browserBroker(t)
	tb.idp.AddUser("sub-carol", oidcfake.Claims{"preferred_username": "carol", "groups": []string{"sales"}})
	l := tb.startBrowserLogin(t)
	c := newHopBrowser(t)
	h := tb.signInUntilCallback(t, c, l, "sub-alice")

	check := func(what string, r reply, wantStatus int) {
		t.Helper()
		if r.status != wantStatus {
			t.Errorf("%s: status %d, want %d", what, r.status, wantStatus)
		}
		want := map[string]string{
			"Cache-Control":           "no-store",
			"Content-Security-Policy": oauth.ContentSecurityPolicy,
			"X-Frame-Options":         "DENY",
			"Referrer-Policy":         "no-referrer",
			"X-Content-Type-Options":  "nosniff",
		}
		for name, v := range want {
			if got := r.header.Get(name); got != v {
				t.Errorf("%s: %s = %q, want %q", what, name, got, v)
			}
		}
	}
	login := get(t, newHopBrowser(t), l.url)
	check("redirect to the issuer", login, http.StatusFound)
	check("a foreign callback", tb.callback(t, newHopBrowser(t), h.callback), http.StatusForbidden)
	check("the approved page", tb.callback(t, c, h.callback), http.StatusOK)
	check("a login that is gone", get(t, c, tb.srv.URL+wire.PathOIDCLogin+"?b=gone"), http.StatusBadRequest)
	denied := tb.startBrowserLogin(t)
	check("the denied page", tb.signIn(t, denied, "sub-carol"), http.StatusOK)
}

func TestBrowserLogin_NothingSecretIsLoggedOrShown(t *testing.T) {
	clientSecret := strings.Repeat("s", 40)
	tb := browserBroker(t, oidcfake.WithClientSecret(clientSecret))
	l := tb.startBrowserLogin(t)
	c := newHopBrowser(t)

	first := get(t, c, l.url)
	rec := tb.onlyUpstream(t)
	tb.idp.AuthorizeAs("sub-alice")
	auth := get(t, c, first.header.Get("Location"))
	callback, err := url.Parse(auth.header.Get("Location"))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	issuerCode := callback.Query().Get("code")
	if issuerCode == "" {
		t.Fatal("the issuer sent no code")
	}
	page := tb.callback(t, c, callback)
	code := loopbackCode(t, page, l)
	done := tb.finishBrowserLogin(t, l.handle, code, l.verifier)
	reply := decodeReply[wire.DevicePollReply](t, done)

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

	everywhere := []string{
		rec.Secret, rec.Binding, rec.Nonce, rec.Verifier, rec.ID + "." + rec.Secret,
		issuerCode, refresh, l.verifier, tb.oidcKey, clientSecret,
		// "eyJ" starts every JWT: no ID token, whole or in part.
		"eyJ",
	}
	issued := tb.idp.Issued()
	if len(issued) < 3 {
		t.Fatalf("the issuer handed out %d tokens, want an access, an ID and a refresh token", len(issued))
	}
	if !slices.Contains(issued, refresh) {
		t.Fatal("the issuer's record misses the refresh token the broker keeps")
	}
	everywhere = append(everywhere, issued...)
	assertNoSecret(t, "log", tb.log.String(), append(everywhere, code, reply.Token)...)
	assertNoSecret(t, "audit", audit.String(), append(everywhere, code, reply.Token)...)
	// The result page holds the one-time code and the client's state, and no
	// other secret.
	assertNoSecret(t, "result page", string(page.body), append(everywhere, reply.Token)...)
	if !strings.Contains(string(page.body), code) {
		t.Errorf("the result page lacks the one-time code")
	}
	// The finish reply holds the token and nothing else of the above.
	assertNoSecret(t, "finish reply", string(done.body), append(everywhere, code)...)
	// The start reply and the pages before the callback hold none either.
	assertNoSecret(t, "login redirect body", string(first.body), rec.Secret, rec.Nonce, rec.Verifier, l.verifier)
}

func TestUpstreamMap(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	var m upstreamMap
	rec, err := m.create(now, upstreamCLI, "h")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if id, secret, ok := splitState(rec.ID + "." + rec.Secret); !ok || id != rec.ID || secret != rec.Secret {
		t.Fatalf("splitState does not read the state the broker makes")
	}
	if _, ok := m.take(rec.ID, "wrong", rec.Binding, now); ok {
		t.Error("a wrong secret took the record")
	}
	if _, ok := m.take(rec.ID, rec.Secret, "wrong", now); ok {
		t.Error("a wrong binding took the record")
	}
	got, ok := m.take(rec.ID, rec.Secret, rec.Binding, now.Add(time.Minute))
	if !ok || got.Target != "h" {
		t.Fatalf("take = %+v, %v", got, ok)
	}
	if _, ok := m.take(rec.ID, rec.Secret, rec.Binding, now); ok {
		t.Error("a record served two callbacks")
	}
	rec2, err := m.create(now, upstreamCLI, "h")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, ok := m.take(rec2.ID, rec2.Secret, rec2.Binding, now.Add(upstreamLife)); ok {
		t.Error("an expired record was taken")
	}
	if len(m.entries) != 0 {
		t.Errorf("an expired record stayed after it was presented")
	}
	for _, bad := range []string{"", "x", "a.b", strings.Repeat("a", 22) + "." + strings.Repeat("!", 43)} {
		if _, _, ok := splitState(bad); ok {
			t.Errorf("splitState(%q) accepted it", bad)
		}
	}
}

func TestValidLoopbackRedirect(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://127.0.0.1:1/":           true,
		"http://127.0.0.1:65535/a/b":    true,
		"http://[::1]:8080/callback":    true,
		"http://localhost:8080":         true,
		"http://127.0.0.1:65536/":       false,
		"http://127.0.0.1:/":            false,
		"http://127.0.0.1:08080/":       false,
		"HTTP://127.0.0.1:80/x":         true,
		"http://LOCALHOST:80/":          false,
		"ftp://127.0.0.1:80/":           false,
		"//127.0.0.1:80/":               false,
		"http:127.0.0.1:80":             false,
		"http://127.0.0.1:80/\x00":      false,
		"http://127.0.0.1:80/\u00e9":    false,
		"http://127.0.0.1:80@evil.test": false,
	} {
		if got := validLoopbackRedirect(raw); got != want {
			t.Errorf("validLoopbackRedirect(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestBrowserMap_FinishOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	var m browserMap
	verifier := strings.Repeat("v", 43)
	handle, err := m.create(now, wire.BrowserStartRequest{
		RedirectURI: "http://127.0.0.1:1/", State: strings.Repeat("s", 16), CodeChallenge: oauth.S256(verifier),
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	req := wire.BrowserFinishRequest{Handle: handle, Code: "c", CodeVerifier: verifier}
	if out, _ := m.finish(req, now); out != finishPending {
		t.Fatalf("finish while waiting = %v", out)
	}
	user := identity.Identity{Login: "alice", Provider: "oidc", Subject: "s"}
	if _, ok := m.approve(handle, now, user, identity.HashToken("c")); !ok {
		t.Fatal("approve refused a waiting entry")
	}
	if _, ok := m.approve(handle, now, user, identity.HashToken("d")); ok {
		t.Error("a second approval took an approved entry")
	}
	if _, ok := m.deny(handle, now); ok {
		t.Error("deny took an approved entry")
	}
	if _, ok := m.fail(handle, now); ok {
		t.Error("fail took an approved entry")
	}
	if out, _ := m.finish(wire.BrowserFinishRequest{Handle: handle, Code: "x", CodeVerifier: verifier}, now); out != finishUnknown {
		t.Fatalf("finish with a wrong code = %v", out)
	}
	out, got := m.finish(req, now)
	if out != finishDone || got.Login != "alice" {
		t.Fatalf("finish = %v, %+v", out, got)
	}
	if out, _ := m.finish(req, now); out != finishUnknown {
		t.Fatalf("second finish = %v", out)
	}
}

// A sign-in whose target moved on between the page and its bind is dropped
// again: no record is left behind and no cookie is set.
func TestBeginUpstream_ARefusedBindLeavesNothing(t *testing.T) {
	tb := browserBroker(t)
	w := httptest.NewRecorder()
	var bound string
	newAPI(tb.svc).beginUpstream(w, upstreamFacade, "target", func(rec upstreamRecord) bool {
		bound = rec.ID
		return false
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "expired") {
		t.Fatalf("answer = %d:\n%s", w.Code, w.Body)
	}
	if bound == "" {
		t.Fatal("the bind was not asked")
	}
	tb.svc.upstream.mu.Lock()
	n := len(tb.svc.upstream.entries)
	tb.svc.upstream.mu.Unlock()
	if n != 0 {
		t.Errorf("the broker holds %d sign-ins, want none", n)
	}
	if c := w.Result().Cookies(); len(c) != 0 {
		t.Errorf("cookies set: %v", c)
	}
}
