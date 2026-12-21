package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
)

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

// TestAuthorize_SetsLastUsed: an authorization request that creates a pending
// authorization records the use of its DCR client (the order of the
// eviction); one refused at step 3 does not.
func TestAuthorize_SetsLastUsed(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	id := tb.registerClient(t, "Raw Client", authRedirect)
	lastUsed := func() time.Time {
		c, err := tb.store.GetClient(id)
		if err != nil {
			t.Fatalf("GetClient: %v", err)
		}
		return c.LastUsed
	}
	if got := lastUsed(); !got.IsZero() {
		t.Fatalf("last used %v before any request", got)
	}
	tb.clock.Advance(time.Hour)
	r, _ := tb.authorize(t, tb.authParams(id, authRedirect))
	mustStatus(t, r, http.StatusOK)
	used := tb.clock.Now()
	if got := lastUsed(); !got.Equal(used) {
		t.Fatalf("last used %v, want %v", got, used)
	}
	tb.clock.Advance(time.Hour)
	bad := tb.authParams(id, authRedirect)
	bad.Set("response_type", "token")
	r, _ = tb.authorize(t, bad)
	wantErrorRedirect(t, tb, r, authRedirect+"?", oauth.CodeUnsupportedResponseType)
	if got := lastUsed(); !got.Equal(used) {
		t.Errorf("a refused request moved last used to %v", got)
	}
}

// refreshForm is the form of a refresh_token request.
func refreshForm(clientID, refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {clientID}}
}

// holdHandOver takes the write side of the hand-over lock, as a hand-over
// does, until release is called or the test ends.
func (tb *testBroker) holdHandOver(t *testing.T) (release func()) {
	t.Helper()
	tb.svc.holders.Lock()
	var once sync.Once
	release = func() { once.Do(tb.svc.holders.Unlock) }
	t.Cleanup(release)
	return release
}

// TestToken_WaitsForAHandOver: the exchange and the refresh take the read
// side of the hand-over lock, so neither runs while a login changes hands.
func TestToken_WaitsForAHandOver(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	c := tb.oauthClient(t)
	a := tb.pasteAs(t, c, "alice")

	release := tb.holdHandOver(t)
	exchange := tb.goTokenPost(codeForm(c.ClientID, a))
	notYet(t, exchange, "the exchange")
	release()
	mustStatus(t, await(t, exchange, "the exchange"), http.StatusOK)

	in := tb.facadeSignIn(t)
	release = tb.holdHandOver(t)
	refresh := tb.goTokenPost(refreshForm(in.c.ClientID, in.tokens.RefreshToken))
	notYet(t, refresh, "the refresh")
	release()
	mustStatus(t, await(t, refresh, "the refresh"), http.StatusOK)
}

// TestToken_RacingExchangesAndRefreshes: two exchanges of one code give one
// grant (the other is refused, and as a reuse it revokes the grant), and two
// refreshes of one refresh token give one rotation, the other refused within
// the grace and nothing revoked.
func TestToken_RacingExchangesAndRefreshes(t *testing.T) {
	split := func(t *testing.T, chs ...<-chan answered) (ok []reply, refused int) {
		t.Helper()
		for i, ch := range chs {
			r := await(t, ch, "request "+string(rune('a'+i)))
			switch r.status {
			case http.StatusOK:
				ok = append(ok, r)
			case http.StatusBadRequest:
				wantTokenError(t, r, http.StatusBadRequest, oauth.CodeInvalidGrant)
				refused++
			default:
				t.Fatalf("status %d: %s", r.status, r.body)
			}
		}
		return ok, refused
	}

	t.Run("exchanges", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		c := tb.oauthClient(t)
		a := tb.pasteAs(t, c, "alice")
		form := codeForm(c.ClientID, a)
		ok, refused := split(t, tb.goTokenPost(form), tb.goTokenPost(form))
		if len(ok) != 1 || refused != 1 {
			t.Fatalf("%d exchanges answered tokens, %d refused, want one of each", len(ok), refused)
		}
		var n int
		if err := rawDB(t, tb).QueryRow(`SELECT count(*) FROM oauth_grants WHERE login = 'alice'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%d grants (%v), want one", n, err)
		}
	})
	t.Run("refreshes", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		in := tb.facadeSignIn(t)
		form := refreshForm(in.c.ClientID, in.tokens.RefreshToken)
		ok, refused := split(t, tb.goTokenPost(form), tb.goTokenPost(form))
		if len(ok) != 1 || refused != 1 {
			t.Fatalf("%d refreshes answered tokens, %d refused, want one of each", len(ok), refused)
		}
		var tokens tokenAnswer
		if err := json.Unmarshal(ok[0].body, &tokens); err != nil {
			t.Fatalf("the answer %s: %v", ok[0].body, err)
		}
		if g := tb.grantOf(t, tokens.AccessToken); !g.Revoked.IsZero() {
			t.Fatalf("the grant was revoked: %+v", g)
		}
		mustStatus(t, tb.mcpAs(t, tokens.AccessToken), http.StatusOK)
		if strings.Contains(tb.auditText(t), `"event":"oauth_revoke"`) {
			t.Errorf("a revocation was audited:\n%s", tb.auditText(t))
		}
	})
}
