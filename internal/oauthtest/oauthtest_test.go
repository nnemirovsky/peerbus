package oauthtest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// fakeAS is a small authorization server whose behaviour each test bends one
// way. It renders the real pages of internal/oauth.
type fakeAS struct {
	srv *httptest.Server

	mu sync.Mutex
	// knobs
	noResourceMetadata bool
	prmResource        string
	issuer             string
	noPKCE             bool
	wrongState         bool
	wrongIss           bool
	noIss              bool
	// withIssuer offers the issuer form, and issuerVisits counts the browser's
	// visits to the fake issuer.
	withIssuer   bool
	issuerVisits int
	issuer2      *httptest.Server
	// observations
	csrfSeen   string
	pasted     string
	approvedAt string
	polls      int
	tokenForms []url.Values
	revoked    []string
	registered map[string]any
	accessGood string
}

const fakeCSRF = "csrf-value-1"

func newFakeAS(t *testing.T) *fakeAS {
	t.Helper()
	f := &fakeAS{accessGood: "access-1"}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc(wire.PathMCP, f.mcp)
	mux.HandleFunc(wire.PathPRM, f.prm)
	mux.HandleFunc(wire.PathASMetadataPrefix, f.metadata)
	mux.HandleFunc(wire.PathOAuthRegister, f.register)
	mux.HandleFunc(wire.PathOAuthAuthorize, f.authorize)
	mux.HandleFunc(wire.PathOAuthAuthorizeToken, f.pasteToken)
	mux.HandleFunc(wire.PathOAuthAuthorizeGitHub, f.github)
	mux.HandleFunc(wire.PathOAuthAuthorizeCancel, f.cancel)
	mux.HandleFunc(wire.PathOAuthAuthorizeOIDCGo, f.oidcGo)
	mux.HandleFunc(wire.PathOIDCCallback, f.oidcCallback)
	mux.HandleFunc(wire.PathOAuthAuthorizeWait, f.wait)
	mux.HandleFunc(wire.PathOAuthAuthorizeReturn, f.returnPage)
	mux.HandleFunc(wire.PathOAuthToken, f.token)
	mux.HandleFunc(wire.PathOAuthRevoke, f.revoke)
	return f
}

func (f *fakeAS) url() string { return f.srv.URL }

// startIssuer runs a second server that stands for the identity provider: it
// sends the browser straight back to the callback of the fake broker.
func (f *fakeAS) startIssuer(t *testing.T) {
	t.Helper()
	f.issuer2 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.issuerVisits++
		f.mu.Unlock()
		http.Redirect(w, r, f.srv.URL+wire.PathOIDCCallback+"?code=up-1&state=up-state", http.StatusFound)
	}))
	t.Cleanup(f.issuer2.Close)
	f.withIssuer = true
}

func (f *fakeAS) oidcGo(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, f.issuer2.URL+"/authorize", http.StatusFound)
}

// oidcCallback ends the sign-in with the continue page, as the broker does.
func (f *fakeAS) oidcCallback(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	f.approvedAt = "issuer"
	f.mu.Unlock()
	f.write(w, http.StatusOK, oauth.PageContinue, oauth.PageData{
		IssuerHost: "idp.example", Target: wire.PathOAuthAuthorizeWait + "?p=entry1",
	})
}

func (f *fakeAS) mcp(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+f.accessGood {
		if f.noResourceMetadata {
			w.Header().Set("WWW-Authenticate", "Bearer")
		} else {
			h := `Bearer resource_metadata="` + f.srv.URL + wire.PathPRM + `", scope="bus"`
			if r.Header.Get("Authorization") != "" {
				h += `, error="invalid_token"`
			}
			w.Header().Set("WWW-Authenticate", h)
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
}

func (f *fakeAS) prm(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc := oauth.NewProtectedResource(f.srv.URL)
	if f.prmResource != "" {
		doc.Resource = f.prmResource
	}
	b, _ := json.Marshal(doc)
	_, _ = w.Write(b)
}

func (f *fakeAS) metadata(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc := oauth.NewAuthorizationServer(f.srv.URL, true)
	if f.noPKCE {
		doc.CodeChallengeMethodsSupported = nil
	}
	if f.issuer != "" {
		doc.Issuer = f.issuer
	}
	b, _ := json.Marshal(doc)
	_, _ = w.Write(b)
}

func (f *fakeAS) register(w http.ResponseWriter, r *http.Request) {
	var doc map[string]any
	if err := json.NewDecoder(r.Body).Decode(&doc); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.registered = doc
	f.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"client_id":"pbcl_fake"}`))
}

// page renders a page of the pending authorization the cookie names.
func (f *fakeAS) pageData(r *http.Request) oauth.PageData {
	d := oauth.PageData{
		Issuer: f.srv.URL, PendingID: "entry1", CSRF: fakeCSRF, ClientName: "Test Client",
		RedirectURI: r.URL.Query().Get("redirect_uri"), RedirectHost: "127.0.0.1", GitHub: !f.withIssuer,
		OIDC: f.withIssuer, IssuerHost: "idp.example", Scopes: "openid profile",
	}
	return d
}

func (f *fakeAS) write(w http.ResponseWriter, status int, p oauth.Page, d oauth.PageData) {
	b, err := oauth.Render(p, d)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	oauth.SetPageHeaders(w.Header())
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

var lastAuthorize struct {
	sync.Mutex
	q url.Values
}

func (f *fakeAS) authorize(w http.ResponseWriter, r *http.Request) {
	lastAuthorize.Lock()
	lastAuthorize.q = r.URL.Query()
	lastAuthorize.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "peerbus_oauth_entry1", Value: "bound", Path: "/oauth/"})
	d := f.pageData(r)
	f.write(w, http.StatusOK, oauth.PageChoose, d)
}

func (f *fakeAS) authorizeQuery() url.Values {
	lastAuthorize.Lock()
	defer lastAuthorize.Unlock()
	return lastAuthorize.q
}

func (f *fakeAS) checkForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return nil, false
	}
	if c, err := r.Cookie("peerbus_oauth_entry1"); err != nil || c.Value != "bound" {
		http.Error(w, "no cookie", http.StatusForbidden)
		return nil, false
	}
	f.mu.Lock()
	f.csrfSeen = r.PostForm.Get("csrf")
	f.mu.Unlock()
	if r.PostForm.Get("csrf") != fakeCSRF || r.PostForm.Get("p") != "entry1" {
		http.Error(w, "bad csrf", http.StatusForbidden)
		return nil, false
	}
	return r.PostForm, true
}

func (f *fakeAS) pasteToken(w http.ResponseWriter, r *http.Request) {
	form, ok := f.checkForm(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	f.pasted = form.Get("token")
	f.mu.Unlock()
	http.Redirect(w, r, wire.PathOAuthAuthorizeWait+"?p=entry1", http.StatusSeeOther)
}

func (f *fakeAS) github(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.checkForm(w, r); !ok {
		return
	}
	http.Redirect(w, r, wire.PathOAuthAuthorizeWait+"?p=entry1", http.StatusSeeOther)
}

func (f *fakeAS) cancel(w http.ResponseWriter, r *http.Request) {
	if _, ok := f.checkForm(w, r); !ok {
		return
	}
	http.Redirect(w, r, wire.PathOAuthAuthorizeReturn+"?p=entry1", http.StatusSeeOther)
}

// target builds the redirect the done page names, with the knobs applied.
func (f *fakeAS) target(extra url.Values) string {
	q := f.authorizeQuery()
	redirect := q.Get("redirect_uri")
	state := q.Get("state")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.wrongState {
		state = "tampered"
	}
	params := url.Values{"state": {state}}
	if !f.noIss {
		iss := f.srv.URL
		if f.wrongIss {
			iss = "https://evil.example"
		}
		params.Set("iss", iss)
	}
	for k, v := range extra {
		params[k] = v
	}
	u, _ := oauth.AppendQuery(redirect, params)
	return u
}

func (f *fakeAS) wait(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.polls++
	paste, approved := f.pasted, f.approvedAt
	f.mu.Unlock()
	d := f.pageData(r)
	d.ClientName = "Test Client"
	switch {
	case paste == "deny":
		f.write(w, http.StatusOK, oauth.PageDenied, d)
	case paste == "wrong":
		d.Notice = "That token does not work on this broker."
		f.write(w, http.StatusOK, oauth.PageChoose, d)
	case paste != "" || approved != "":
		d.Login, d.Target = "alice", f.target(url.Values{"code": {"code-1"}})
		f.write(w, http.StatusOK, oauth.PageDone, d)
	default:
		d.UserCode, d.VerificationURI, d.Interval = "ABCD-1234", "https://github.example/login/device", 1
		f.write(w, http.StatusOK, oauth.PageWait, d)
	}
}

func (f *fakeAS) returnPage(w http.ResponseWriter, r *http.Request) {
	d := f.pageData(r)
	d.Target = f.target(url.Values{"error": {"access_denied"}})
	f.write(w, http.StatusOK, oauth.PageReturn, d)
}

func (f *fakeAS) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.tokenForms = append(f.tokenForms, r.PostForm)
	f.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	switch r.PostForm.Get("grant_type") {
	case oauth.GrantAuthorizationCode:
		if r.PostForm.Get("code") != "code-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"fixed text"}`))
			return
		}
	case oauth.GrantRefreshToken:
		if r.PostForm.Get("refresh_token") != "refresh-1" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
	}
	_, _ = w.Write([]byte(`{"access_token":"access-1","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-1","scope":"bus"}`))
}

func (f *fakeAS) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.revoked = append(f.revoked, r.PostForm.Get("token"))
	f.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func newClient(t *testing.T, f *fakeAS) *Client {
	t.Helper()
	c := New(nil)
	if _, err := c.Discover(ctx(t), f.url()+wire.PathMCP); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if _, err := c.Register(ctx(t), RegisterOptions{Name: "Test Client"}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return c
}

func TestDiscoverFollowsTheChain(t *testing.T) {
	f := newFakeAS(t)
	c := New(nil)
	d, err := c.Discover(ctx(t), f.url()+wire.PathMCP)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if d.Resource != f.url()+wire.PathMCP || d.Issuer != f.url() || d.Token != f.url()+wire.PathOAuthToken ||
		d.Scope != "bus" || !d.CIMD || !d.IssParameter {
		t.Fatalf("Discovery = %+v", d)
	}
}

func TestDiscoverRefusals(t *testing.T) {
	tests := []struct {
		name string
		bend func(*fakeAS)
	}{
		{"challenge without resource_metadata", func(f *fakeAS) { f.noResourceMetadata = true }},
		{"resource of the metadata differs from the URL requested", func(f *fakeAS) { f.prmResource = "https://other.example/mcp" }},
		{"issuer mismatch", func(f *fakeAS) { f.issuer = "https://auth.example" }},
		{"no code_challenge_methods_supported", func(f *fakeAS) { f.noPKCE = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAS(t)
			tt.bend(f)
			_, err := New(nil).Discover(ctx(t), f.url()+wire.PathMCP)
			if !errors.Is(err, ErrDiscovery) {
				t.Fatalf("Discover error = %v, want ErrDiscovery", err)
			}
		})
	}
}

func TestDiscoverRefusesAQueryURL(t *testing.T) {
	// A host configured with /mcp?session=laptop gets a resource without the
	// query, which differs from the URL it requested (RFC 9728 section 3.3).
	f := newFakeAS(t)
	_, err := New(nil).Discover(ctx(t), f.url()+wire.PathMCP+"?session=laptop")
	if !errors.Is(err, ErrDiscovery) {
		t.Fatalf("Discover error = %v, want ErrDiscovery", err)
	}
}

func TestDiscoverNeedsA401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(srv.Close)
	if _, err := New(nil).Discover(ctx(t), srv.URL+wire.PathMCP); !errors.Is(err, ErrDiscovery) {
		t.Fatalf("Discover error = %v, want ErrDiscovery", err)
	}
}

func TestRegisterSendsTheClientMetadata(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	if c.ClientID != "pbcl_fake" || c.RedirectURI != "http://127.0.0.1/callback" {
		t.Fatalf("client = %q %q", c.ClientID, c.RedirectURI)
	}
	if f.registered["client_name"] != "Test Client" || f.registered["token_endpoint_auth_method"] != "none" {
		t.Fatalf("registration = %v", f.registered)
	}
}

func TestAuthorizePasteRoundTrip(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Paste("my-token"))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if a.Code != "code-1" || a.ErrorCode != "" || a.Iss != f.url() {
		t.Fatalf("Authorization = %+v", a)
	}
	// the form was found and posted with its CSRF field and the token.
	if f.csrfSeen != fakeCSRF || f.pasted != "my-token" {
		t.Fatalf("form saw csrf %q token %q", f.csrfSeen, f.pasted)
	}
	// the authorization request carried PKCE S256, the resource and the port
	// of the listener on the registered loopback URI.
	q := f.authorizeQuery()
	if q.Get("code_challenge") != oauth.S256(a.Verifier) || q.Get("code_challenge_method") != "S256" ||
		q.Get("resource") != f.url()+wire.PathMCP || q.Get("state") != a.State {
		t.Fatalf("authorize query = %v", q)
	}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || ru.Hostname() != "127.0.0.1" || ru.Port() == "" || ru.Path != "/callback" {
		t.Fatalf("redirect_uri = %q", q.Get("redirect_uri"))
	}
}

func TestAuthorizeFollowsTheMetaRefreshTarget(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Paste("t"))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	// the target is what the done page's meta refresh named.
	if !strings.HasPrefix(a.Target, a.RedirectURI+"?") || !strings.Contains(a.Target, "code=code-1") {
		t.Fatalf("Target = %q, RedirectURI = %q", a.Target, a.RedirectURI)
	}
}

func TestAuthorizeGitHubApprovesAndPolls(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	var code string
	a, err := c.Authorize(ctx(t), GitHub(func(userCode string) {
		code = userCode
		f.mu.Lock()
		f.approvedAt = "now"
		f.mu.Unlock()
	}))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if code != "ABCD-1234" || a.Code != "code-1" {
		t.Fatalf("user code %q, code %q", code, a.Code)
	}
}

func TestAuthorizeIssuerFollowsTheIssuerAndTheContinuePage(t *testing.T) {
	f := newFakeAS(t)
	f.startIssuer(t)
	c := newClient(t, f)
	approvals := 0
	a, err := c.Authorize(ctx(t), Issuer(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.issuerVisits != 0 {
			t.Errorf("the browser was at the issuer before the test approved")
		}
		approvals++
	}))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.Code != "code-1" || approvals != 1 || f.issuerVisits != 1 {
		t.Fatalf("code %q, approvals %d, issuer visits %d", a.Code, approvals, f.issuerVisits)
	}
}

// TestWalkRefusesAFormPostThatLeavesTheOrigin pins the form-action check: a
// browser blocks a form post whose redirects leave the origin of the pages,
// while a link that does so is an ordinary navigation.
func TestWalkRefusesAFormPostThatLeavesTheOrigin(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/authorize", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	c := New(srv.Client())
	base, _ := url.Parse(srv.URL)
	page := &reply{URL: base, Status: http.StatusOK}
	if _, err := c.submit(ctx(t), page, form{Action: "/form"}, nil, base); !errors.Is(err, ErrFormAction) {
		t.Fatalf("form post: %v, want ErrFormAction", err)
	}
	r, err := c.loadPage(ctx(t), srv.URL+"/link", base)
	if err != nil || r.Leave != other.URL+"/authorize" {
		t.Fatalf("link: %+v, %v", r, err)
	}
}

func TestAuthorizeIssuerNeedsTheIssuerLink(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	_, err := c.Authorize(ctx(t), Issuer(func() { t.Error("approved without an issuer link") }))
	if err == nil || !strings.Contains(err.Error(), "no issuer sign-in") {
		t.Fatalf("Authorize error = %v, want the page offers no issuer sign-in", err)
	}
}

func TestAuthorizeCancelReturnsAccessDenied(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Cancel())
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if a.ErrorCode != "access_denied" || a.Code != "" {
		t.Fatalf("Authorization = %+v", a)
	}
}

func TestAuthorizeDeniedPagePressesTheReturnButton(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Paste("deny"))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if a.ErrorCode != "access_denied" {
		t.Fatalf("Authorization = %+v", a)
	}
}

func TestAuthorizeWrongTokenIsAPageError(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	_, err := c.Authorize(ctx(t), Paste("wrong"))
	var pe *PageError
	if !errors.As(err, &pe) || !strings.Contains(pe.Text, "does not work") {
		t.Fatalf("Authorize error = %v, want a PageError with the notice", err)
	}
}

func TestAuthorizeChecksStateAndIss(t *testing.T) {
	tests := []struct {
		name string
		bend func(*fakeAS)
		want error
	}{
		{"wrong state", func(f *fakeAS) { f.wrongState = true }, ErrState},
		{"wrong iss", func(f *fakeAS) { f.wrongIss = true }, ErrIssuer},
		{"missing iss when advertised", func(f *fakeAS) { f.noIss = true }, ErrIssuer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeAS(t)
			c := newClient(t, f)
			tt.bend(f)
			if _, err := c.Authorize(ctx(t), Paste("t")); !errors.Is(err, tt.want) {
				t.Fatalf("Authorize error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestAuthorizeOptionsReachTheRequest(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	_, err := c.AuthorizeWith(ctx(t), Paste("t"), AuthorizeOptions{
		OmitRedirectURI: true, Resource: "https://other.example/mcp", Scope: "bus offline_access",
		Query: url.Values{"extra": {"1", "2"}},
	})
	if err != nil && !errors.Is(err, ErrState) {
		// the fake redirects to an empty URI without redirect_uri: not under test.
		t.Logf("Authorize: %v", err)
	}
	q := f.authorizeQuery()
	if _, ok := q["redirect_uri"]; ok || q.Get("resource") != "https://other.example/mcp" ||
		q.Get("scope") != "bus offline_access" || len(q["extra"]) != 2 {
		t.Fatalf("authorize query = %v", q)
	}
	_, err = c.AuthorizeWith(ctx(t), Paste("t"), AuthorizeOptions{OmitResource: true})
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if _, ok := f.authorizeQuery()["resource"]; ok {
		t.Fatal("OmitResource still sent a resource")
	}
}

func TestExchangeRefreshRevokeAndCall(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Paste("t"))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	tok, err := c.Exchange(ctx(t), a, ExchangeOptions{})
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if tok.AccessToken != "access-1" || tok.RefreshToken != "refresh-1" || tok.ExpiresIn != 3600 ||
		tok.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Tokens = %+v", tok)
	}
	form := f.tokenForms[0]
	if form.Get("code_verifier") != a.Verifier || form.Get("redirect_uri") != a.RedirectURI ||
		form.Get("client_id") != "pbcl_fake" || form.Get("resource") != f.url()+wire.PathMCP {
		t.Fatalf("exchange form = %v", form)
	}

	r, err := c.CallMCP(ctx(t), "tools/list", map[string]any{}, false)
	if err != nil || r.Status != http.StatusOK {
		t.Fatalf("CallMCP = %+v, %v", r, err)
	}
	if _, err := c.Refresh(ctx(t), tok.RefreshToken, RefreshOptions{}); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if err := c.Revoke(ctx(t), "refresh-1", RevokeOptions{Hint: "refresh_token"}); err != nil || len(f.revoked) != 1 {
		t.Fatalf("Revoke: %v, revoked %v", err, f.revoked)
	}
}

func TestMisuseOptionsReachTheTokenRequest(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a, err := c.Authorize(ctx(t), Paste("t"))
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if _, err := c.Exchange(ctx(t), a, ExchangeOptions{
		Verifier: NewVerifier(), Resource: "https://other.example/mcp", ClientID: "pbcl_other", OmitRedirectURI: true,
	}); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	form := f.tokenForms[0]
	if form.Get("code_verifier") == a.Verifier || form.Get("resource") != "https://other.example/mcp" ||
		form.Get("client_id") != "pbcl_other" || form.Has("redirect_uri") {
		t.Fatalf("form = %v", form)
	}
	if _, err := c.Exchange(ctx(t), a, ExchangeOptions{OmitResource: true, RedirectURI: "http://127.0.0.1:1/callback"}); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if form := f.tokenForms[1]; form.Has("resource") || form.Get("redirect_uri") != "http://127.0.0.1:1/callback" {
		t.Fatalf("form = %v", form)
	}
}

func TestRefusedExchangeIsAnOAuthError(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	a := &Authorization{Code: "not-the-code", Verifier: NewVerifier()}
	_, err := c.Exchange(ctx(t), a, ExchangeOptions{})
	var oe *OAuthError
	if !errors.As(err, &oe) || oe.Code != "invalid_grant" || oe.Status != http.StatusBadRequest {
		t.Fatalf("Exchange error = %v, want an invalid_grant OAuthError", err)
	}
	if strings.Contains(err.Error(), "not-the-code") {
		t.Fatalf("the error quotes the code: %v", err)
	}
	if _, err := c.Refresh(ctx(t), "old", RefreshOptions{}); !errors.As(err, &oe) {
		t.Fatalf("Refresh error = %v", err)
	}
}

func TestCallMCPRefreshesOnInvalidToken(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	c.SetTokens(Tokens{AccessToken: "stale", RefreshToken: "refresh-1"})
	r, err := c.CallMCP(ctx(t), "tools/list", nil, false)
	if err != nil || r.Status != http.StatusUnauthorized {
		t.Fatalf("without refresh: %+v, %v", r, err)
	}
	if !strings.Contains(r.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("challenge = %q", r.Header.Get("WWW-Authenticate"))
	}
	r, err = c.CallMCP(ctx(t), "tools/list", nil, true)
	if err != nil || r.Status != http.StatusOK {
		t.Fatalf("with refresh: %+v, %v", r, err)
	}
	if c.Tokens().AccessToken != "access-1" {
		t.Fatal("the refreshed tokens were not kept")
	}
}

func TestCallMCPSendsTheHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	c := New(nil)
	c.Discovery.Resource = srv.URL + wire.PathMCP
	c.MCPHeader.Set(wire.HeaderSession, "laptop")
	c.SetTokens(Tokens{AccessToken: "tok"})
	if _, err := c.CallMCP(ctx(t), "ping", nil, false); err != nil {
		t.Fatalf("CallMCP: %v", err)
	}
	if got.Get("Authorization") != "Bearer tok" || got.Get(wire.HeaderSession) != "laptop" {
		t.Fatalf("headers = %v", got)
	}
}

func TestAuthorizeNeedsAClient(t *testing.T) {
	if _, err := New(nil).Authorize(ctx(t), Cancel()); err == nil {
		t.Fatal("Authorize without a client succeeded")
	}
}

func TestAuthorizeIsBounded(t *testing.T) {
	f := newFakeAS(t)
	c := newClient(t, f)
	c.Timeout = 300 * time.Millisecond
	// GitHub never approves: the wait page repeats until the bound.
	_, err := c.Authorize(ctx(t), GitHub(func(string) {}))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Authorize error = %v, want the deadline", err)
	}
}

func TestUseCIMDNeedsServerSupport(t *testing.T) {
	c := New(nil)
	if err := c.UseCIMD("https://client.example/app.json", "http://127.0.0.1/cb"); !errors.Is(err, ErrDiscovery) {
		t.Fatalf("UseCIMD error = %v", err)
	}
	c.Discovery.CIMD = true
	if err := c.UseCIMD("https://client.example/app.json", "http://127.0.0.1/cb"); err != nil || c.ClientID != "https://client.example/app.json" {
		t.Fatalf("UseCIMD = %v, client %q", err, c.ClientID)
	}
}

func TestDocumentServer(t *testing.T) {
	d := NewDocumentServer()
	t.Cleanup(d.Close)
	c := d.HTTPClient()
	resp, err := c.Get(d.URL())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no document: status %d", resp.StatusCode)
	}
	d.Publish(d.URL(), "App", []string{"http://127.0.0.1/cb"}, map[string]any{"token_endpoint_auth_method": "none"})
	d.SetHeader("Cache-Control", "max-age=60")
	resp, err = c.Get(d.URL())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if doc["client_id"] != d.URL() || doc["client_name"] != "App" || doc["token_endpoint_auth_method"] != "none" ||
		resp.Header.Get("Cache-Control") != "max-age=60" || d.Hits() != 2 {
		t.Fatalf("doc = %v, header %v, hits %d", doc, resp.Header, d.Hits())
	}
}

func TestHTMLHelpers(t *testing.T) {
	body := `<meta http-equiv="refresh" content="3;url=http://127.0.0.1:1/cb?a=1&amp;b=2"><form method="post" action="/x/oauth/authorize/token"><input type="hidden" name="p" value="a&amp;b"><input type="password" name="token"></form>`
	secs, target, ok := metaRefresh(body)
	if !ok || secs != 3 || target != "http://127.0.0.1:1/cb?a=1&b=2" {
		t.Fatalf("metaRefresh = %d %q %v", secs, target, ok)
	}
	f, ok := findForm(parseForms(body), "/oauth/authorize/token")
	if !ok || f.Fields["p"] != "a&b" {
		t.Fatalf("form = %+v %v", f, ok)
	}
	if _, ok := findForm(parseForms(body), "/oauth/authorize/github"); ok {
		t.Fatal("found a form that is not there")
	}
	if secs, target, ok := metaRefresh(`<meta http-equiv="refresh" content="2">`); !ok || secs != 2 || target != "" {
		t.Fatalf("self refresh = %d %q %v", secs, target, ok)
	}
}
