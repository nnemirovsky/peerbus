package broker

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
)

const authRedirect = "http://localhost:8123/callback"

// authVerifier is a PKCE verifier of 43 characters, built and not written.
var authVerifier = strings.Repeat("v", 43)

var (
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// pageText returns what a browser shows of a page: no tags, entities decoded.
func pageText(body []byte) string {
	return spaceRe.ReplaceAllString(html.UnescapeString(tagRe.ReplaceAllString(string(body), "")), " ")
}

// roundTrip sends one request without following a redirect, with the cookies
// given, and returns the answer and the cookies it set.
func (tb *testBroker) roundTrip(t *testing.T, method, path string, header map[string]string, cookies []*http.Cookie, body string) (reply, []*http.Cookie) {
	t.Helper()
	req, err := http.NewRequest(method, tb.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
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
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: raw}, resp.Cookies()
}

// publicURL is the issuer of the broker.
func (tb *testBroker) publicURL() string { return tb.svc.cfg.PublicURL }

// registerClient registers a DCR client and returns its id.
func (tb *testBroker) registerClient(t *testing.T, name string, redirects ...string) string {
	t.Helper()
	list, _ := jsonList(redirects)
	body := `{"redirect_uris": ` + list
	if name != "" {
		body += `, "client_name": ` + jsonString(name)
	}
	r := tb.register(t, body+`}`)
	if r.status != http.StatusCreated {
		t.Fatalf("register: %d %s", r.status, r.body)
	}
	return decodeID(t, r)
}

func jsonString(s string) string {
	l, _ := jsonList([]string{s})
	return l[1 : len(l)-1]
}

func jsonList(items []string) (string, error) {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, s := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		enc, err := json.Marshal(s)
		if err != nil {
			return "", err
		}
		b.Write(enc)
	}
	b.WriteByte(']')
	return b.String(), nil
}

// authParams is a valid authorization request of the client.
func (tb *testBroker) authParams(clientID, redirect string) url.Values {
	v := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"state":                 {"st-1"},
		"code_challenge":        {oauth.S256(authVerifier)},
		"code_challenge_method": {"S256"},
		"resource":              {tb.publicURL() + "/mcp"},
	}
	if redirect != "" {
		v.Set("redirect_uri", redirect)
	}
	return v
}

func (tb *testBroker) authorize(t *testing.T, q url.Values) (reply, []*http.Cookie) {
	t.Helper()
	return tb.roundTrip(t, http.MethodGet, "/oauth/authorize?"+q.Encode(), nil, nil, "")
}

// onlyPending returns the one pending authorization of the broker.
func (tb *testBroker) onlyPending(t *testing.T) pendingAuth {
	t.Helper()
	tb.svc.pending.mu.Lock()
	defer tb.svc.pending.mu.Unlock()
	if len(tb.svc.pending.entries) != 1 {
		t.Fatalf("%d pending authorizations, want 1", len(tb.svc.pending.entries))
	}
	for _, p := range tb.svc.pending.entries {
		return *p
	}
	return pendingAuth{}
}

func (tb *testBroker) pendingCount() int { return tb.svc.pending.count() }

// formTargetInCSP matches the origin the choose page of an OIDC broker adds to
// form-action.
var formTargetInCSP = regexp.MustCompile(`form-action 'self' [^;]+;`)

// wantPage checks the status and the headers every page has.
func wantPage(t *testing.T, r reply, status int) string {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d: %s", r.status, status, r.body)
	}
	want := map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": oauth.ContentSecurityPolicy,
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"X-Content-Type-Options":  "nosniff",
	}
	for k, v := range want {
		got := r.header.Get(k)
		if k == "Content-Security-Policy" {
			// The choose page of an OIDC broker also names the issuer's origin.
			got = formTargetInCSP.ReplaceAllString(got, "form-action 'self';")
		}
		if got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if bytes.Contains(r.body, []byte("<script")) {
		t.Errorf("the page has a script")
	}
	return pageText(r.body)
}

// wantErrorRedirect checks a 302 to a loopback client with an OAuth error
// and returns its query.
func wantErrorRedirect(t *testing.T, tb *testBroker, r reply, base, code string) url.Values {
	t.Helper()
	if r.status != http.StatusFound {
		t.Fatalf("status = %d, want 302: %s", r.status, r.body)
	}
	loc := r.header.Get("Location")
	if !strings.HasPrefix(loc, base) {
		t.Fatalf("Location = %q, want a prefix %q", loc, base)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("error") != code {
		t.Errorf("error = %q, want %q (%s)", q.Get("error"), code, loc)
	}
	if q.Get("iss") != tb.publicURL() {
		t.Errorf("iss = %q, want %q", q.Get("iss"), tb.publicURL())
	}
	if d := q.Get("error_description"); d == "" || !oauth.ValidDescription(d) {
		t.Errorf("error_description = %q", d)
	}
	return q
}

func TestAuthorize_ChoosePage(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	id := tb.registerClient(t, "Example Editor", authRedirect)
	r, cookies := tb.authorize(t, tb.authParams(id, authRedirect))
	text := wantPage(t, r, http.StatusOK)
	for _, want := range []string{
		"Example Editor", "name chosen by the client, not verified", "asks to use peerbus at " + tb.publicURL(),
		authRedirect, "program on the computer where you started the sign-in", "Use a peerbus token", "Cancel and go back",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Sign in with GitHub") {
		t.Errorf("a static broker offers GitHub")
	}
	if !strings.Contains(string(r.body), "<bdi>Example Editor</bdi>") {
		t.Errorf("the client name is not in <bdi>")
	}

	p := tb.onlyPending(t)
	if p.Status != statusChoose || p.ClientID != id || p.RedirectURI != authRedirect || p.State != "st-1" ||
		p.Challenge != oauth.S256(authVerifier) || p.Resource != tb.publicURL()+"/mcp" || p.Scope != "bus" {
		t.Errorf("pending = %+v", p)
	}
	if len(cookies) != 1 || cookies[0].Name != "peerbus_oauth_"+p.ID || cookies[0].Value != p.Binding {
		t.Fatalf("cookies = %v", cookies)
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/oauth/" || c.MaxAge != 1800 || c.Secure {
		t.Errorf("cookie = %+v", c)
	}
	body := string(r.body)
	for _, want := range []string{`name="p" value="` + p.ID + `"`, `name="csrf" value="` + p.CSRF + `"`, `action="/oauth/authorize/token"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(body, p.Binding) {
		t.Errorf("the page shows the cookie binding")
	}
}

func TestAuthorize_CookieOfAnHTTPSPrefixedBroker(t *testing.T) {
	tb := newTestBroker(t, withOAuth("https://broker.example/peerbus"))
	id := tb.registerClient(t, "Example", authRedirect)
	q := tb.authParams(id, authRedirect)
	r, cookies := tb.authorize(t, q)
	wantPage(t, r, http.StatusOK)
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	if c := cookies[0]; !c.Secure || c.Path != "/peerbus/oauth/" || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie = %+v", c)
	}
	if body := string(r.body); !strings.Contains(body, `action="/peerbus/oauth/authorize/token"`) || !strings.Contains(body, `action="/peerbus/oauth/authorize/cancel"`) {
		t.Errorf("the forms do not post under the prefix: %s", body)
	}
}

func TestAuthorize_PagesNameTheClientHonestly(t *testing.T) {
	t.Run("hostile name and redirect", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		name := `<script>alert("x")</script> & 'q'`
		redirect := `https://client.example/cb%3Cscript%3E%22?a=1&b=2`
		id := tb.registerClient(t, name, redirect)
		r, _ := tb.authorize(t, tb.authParams(id, redirect))
		text := wantPage(t, r, http.StatusOK)
		if !strings.Contains(text, name) || !strings.Contains(text, redirect) {
			t.Errorf("the text nodes lack the name or the redirect URI:\n%s", text)
		}
		body := string(r.body)
		if !strings.Contains(body, "<bdi>"+html.EscapeString(name)) && !strings.Contains(body, "<bdi>&lt;script&gt;") {
			t.Errorf("the name is not escaped inside <bdi>: %s", body)
		}
		if !strings.Contains(body, "<strong>client.example</strong>") || !strings.Contains(body, "<code>https://client.example/cb%3Cscript%3E%22?a=1&amp;b=2</code>") {
			t.Errorf("the redirect URI is not shown in full, escaped: %s", body)
		}
		if strings.Contains(text, "program on the computer") {
			t.Errorf("an https redirect gets the loopback note")
		}
	})
	t.Run("cimd client", func(t *testing.T) {
		d := newDocumentServer(t)
		d.serveDocument(docFor, "max-age=600")
		tb := cimdBroker(t, d)
		id := idFor("/client.json")
		r, _ := tb.authorize(t, tb.authParams(id, "https://client.example/cb"))
		text := wantPage(t, r, http.StatusOK)
		if !strings.Contains(text, "Doc Client") || !strings.Contains(text, "metadata published at client.example") || strings.Contains(text, "not verified") {
			t.Errorf("cimd page:\n%s", text)
		}
	})
}

func TestAuthorize_GitHubPage(t *testing.T) {
	tests := []struct {
		name    string
		policy  identity.Policy
		orgs    []string
		wantOrg bool
	}{
		{"users only", identity.Policy{AllowedUsers: []string{"alice"}}, nil, false},
		{"an allowed org", identity.Policy{AllowedOrgs: []string{"example-org"}}, []string{"example-org"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestBroker(t, withOAuth(""), withGitHub(tc.policy), withConfig(func(c *Config) { c.GitHubAllowedOrgs = tc.orgs }))
			id := tb.registerClient(t, "Example", authRedirect)
			r, _ := tb.authorize(t, tb.authParams(id, authRedirect))
			text := wantPage(t, r, http.StatusOK)
			if !strings.Contains(text, "Sign in with GitHub") || !strings.Contains(text, "keeps no GitHub token") ||
				!strings.Contains(string(r.body), `action="/oauth/authorize/github"`) {
				t.Errorf("no GitHub form:\n%s", text)
			}
			if got := strings.Contains(text, "read:org"); got != tc.wantOrg {
				t.Errorf("read:org line = %v, want %v", got, tc.wantOrg)
			}
		})
	}
}

func TestAuthorize_ErrorPagesBeforeTheClientIsTrusted(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	one := tb.registerClient(t, "One", authRedirect)
	two := tb.registerClient(t, "Two", authRedirect, "https://client.example/cb")
	tests := []struct {
		name string
		edit func(url.Values)
		raw  string
		want string
	}{
		{name: "no client id", edit: func(v url.Values) { v.Del("client_id") }, want: "no client"},
		{name: "client id twice", edit: func(v url.Values) { v.Add("client_id", one) }, want: "more than one"},
		{name: "unknown client", edit: func(v url.Values) { v.Set("client_id", "someone") }, want: "not known to this broker"},
		{
			name: "unknown registered client", edit: func(v url.Values) { v.Set("client_id", "pbcl_gone") },
			want: "registration is no longer known to this broker: clear the sign-in in your MCP client",
		},
		{name: "redirect uri twice", edit: func(v url.Values) { v.Add("redirect_uri", authRedirect) }, want: "more than one redirect"},
		{name: "redirect uri not registered", edit: func(v url.Values) { v.Set("redirect_uri", "http://localhost:8123/other") }, want: "not one the client registered"},
		{name: "redirect uri empty", edit: func(v url.Values) { v.Set("redirect_uri", "") }, want: "not one the client registered"},
		{name: "redirect uri other host", edit: func(v url.Values) { v.Set("redirect_uri", "http://127.0.0.1:8123/callback") }, want: "not one the client registered"},
		{name: "unparseable query", raw: "client_id=%zz", want: "could not be used"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := tb.authParams(one, authRedirect)
			path := "/oauth/authorize?"
			if tc.raw != "" {
				path += tc.raw
			} else {
				tc.edit(v)
				path += v.Encode()
			}
			r, cookies := tb.roundTrip(t, http.MethodGet, path, nil, nil, "")
			text := wantPage(t, r, http.StatusBadRequest)
			if !strings.Contains(text, tc.want) {
				t.Errorf("page = %q, want %q", text, tc.want)
			}
			if r.header.Get("Location") != "" || len(cookies) != 0 || tb.pendingCount() != 0 {
				t.Errorf("redirected, set a cookie or kept an entry: %v %v %d", r.header, cookies, tb.pendingCount())
			}
		})
	}
	t.Run("omitted redirect uri needs exactly one registered", func(t *testing.T) {
		r, _ := tb.authorize(t, tb.authParams(two, ""))
		if text := wantPage(t, r, http.StatusBadRequest); !strings.Contains(text, "not one the client registered") {
			t.Errorf("page = %q", text)
		}
		if r.header.Get("Location") != "" {
			t.Errorf("redirected")
		}
	})
}

func TestAuthorize_OmittedRedirectURIWithOneRegistered(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	id := tb.registerClient(t, "One", authRedirect)
	r, _ := tb.authorize(t, tb.authParams(id, ""))
	text := wantPage(t, r, http.StatusOK)
	if !strings.Contains(text, authRedirect) {
		t.Errorf("the page lacks the registered redirect URI:\n%s", text)
	}
	if p := tb.onlyPending(t); p.RedirectURI != authRedirect {
		t.Errorf("redirect URI = %q", p.RedirectURI)
	}
}

func TestAuthorize_ErrorResponsesToALoopbackRedirect(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	id := tb.registerClient(t, "One", authRedirect)
	tests := []struct {
		name string
		edit func(url.Values)
		code string
		// state is what the response must carry, "-" for none.
		state string
	}{
		{"response type", func(v url.Values) { v.Set("response_type", "token") }, "unsupported_response_type", "st-1"},
		{"response mode fragment", func(v url.Values) { v.Set("response_mode", "fragment") }, "invalid_request", "st-1"},
		{"no pkce method", func(v url.Values) { v.Del("code_challenge_method") }, "invalid_request", "st-1"},
		{"plain pkce", func(v url.Values) { v.Set("code_challenge_method", "plain") }, "invalid_request", "st-1"},
		{"short challenge", func(v url.Values) { v.Set("code_challenge", "abc") }, "invalid_request", "st-1"},
		{"another resource", func(v url.Values) { v.Set("resource", "https://other.example/mcp") }, "invalid_target", "st-1"},
		{"resource twice", func(v url.Values) { v.Add("resource", tb.publicURL()+"/mcp") }, "invalid_request", "st-1"},
		{"bad scope", func(v url.Values) { v.Set("scope", "a\"b") }, "invalid_scope", "st-1"},
		{"state twice", func(v url.Values) { v.Add("state", "again") }, "invalid_request", "st-1"},
		{"state too long", func(v url.Values) { v.Set("state", strings.Repeat("s", 1025)) }, "invalid_request", "-"},
		{"state that needs escaping", func(v url.Values) { v.Set("state", "a b&c=d/é?#%"); v.Set("response_type", "x") }, "unsupported_response_type", "a b&c=d/é?#%"},
		{"no state", func(v url.Values) { v.Del("state"); v.Set("response_type", "x") }, "unsupported_response_type", "-"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := tb.authParams(id, authRedirect)
			tc.edit(v)
			r, cookies := tb.authorize(t, v)
			q := wantErrorRedirect(t, tb, r, authRedirect+"?", tc.code)
			switch tc.state {
			case "-":
				if q.Has("state") {
					t.Errorf("state = %q, want none", q.Get("state"))
				}
			default:
				if q.Get("state") != tc.state {
					t.Errorf("state = %q, want %q", q.Get("state"), tc.state)
				}
			}
			if len(cookies) != 0 || tb.pendingCount() != 0 {
				t.Errorf("an error response created a pending authorization")
			}
		})
	}

	t.Run("a requested port is kept", func(t *testing.T) {
		v := tb.authParams(id, "http://localhost:9999/callback")
		v.Set("response_type", "x")
		r, _ := tb.authorize(t, v)
		wantErrorRedirect(t, tb, r, "http://localhost:9999/callback?", "unsupported_response_type")
	})
	t.Run("a registered query stays", func(t *testing.T) {
		withQuery := tb.registerClient(t, "Query", "http://127.0.0.1/cb?x=1&y=2")
		v := tb.authParams(withQuery, "http://127.0.0.1:4000/cb?x=1&y=2")
		v.Set("response_type", "x")
		r, _ := tb.authorize(t, v)
		wantErrorRedirect(t, tb, r, "http://127.0.0.1:4000/cb?x=1&y=2&", "unsupported_response_type")
	})
}

func TestAuthorize_ErrorToAnHTTPSRedirectIsAPage(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	redirect := "https://client.example/cb?x=1"
	id := tb.registerClient(t, "Remote App", redirect)
	v := tb.authParams(id, redirect)
	v.Set("response_type", "token")
	r, cookies := tb.authorize(t, v)
	text := wantPage(t, r, http.StatusBadRequest)
	if r.header.Get("Location") != "" || len(cookies) != 0 || tb.pendingCount() != 0 {
		t.Fatalf("redirected or kept state: %v", r.header)
	}
	for _, want := range []string{"Remote App", redirect, "Return to client.example", "refused"} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q:\n%s", want, text)
		}
	}
	m := regexp.MustCompile(`href="([^"]*)"`).FindSubmatch(r.body)
	if m == nil {
		t.Fatalf("no link: %s", r.body)
	}
	link, err := url.Parse(html.UnescapeString(string(m[1])))
	if err != nil {
		t.Fatal(err)
	}
	q := link.Query()
	if !strings.HasPrefix(link.String(), "https://client.example/cb?x=1&") || q.Get("x") != "1" || q.Get("error") != "unsupported_response_type" ||
		q.Get("state") != "st-1" || q.Get("iss") != tb.publicURL() {
		t.Errorf("link = %s", link)
	}
}

func TestAuthorize_Limits(t *testing.T) {
	t.Run("the authorize limit", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		id := tb.registerClient(t, "One", authRedirect)
		for i := range authorizeLimit {
			if r, _ := tb.authorize(t, tb.authParams(id, authRedirect)); r.status != http.StatusOK {
				t.Fatalf("request %d: %d", i, r.status)
			}
		}
		// A refused request costs nothing: an invalid one still gets its error.
		bad := tb.authParams(id, authRedirect)
		bad.Set("response_type", "x")
		r, _ := tb.authorize(t, tb.authParams(id, authRedirect))
		wantErrorRedirect(t, tb, r, authRedirect+"?", "temporarily_unavailable")
		if r, _ := tb.authorize(t, bad); r.status != http.StatusFound || !strings.Contains(r.header.Get("Location"), "unsupported_response_type") {
			t.Errorf("invalid request: %d %s", r.status, r.header.Get("Location"))
		}
		tb.clock.Advance(time.Minute)
		if r, _ := tb.authorize(t, tb.authParams(id, authRedirect)); r.status != http.StatusOK {
			t.Errorf("after a minute: %d", r.status)
		}
	})
	t.Run("the pending cap", func(t *testing.T) {
		tb := newTestBroker(t, withOAuth(""))
		id := tb.registerClient(t, "One", authRedirect)
		for range maxPending {
			newPending(t, &tb.svc.pending, tb.clock.Now())
		}
		r, _ := tb.authorize(t, tb.authParams(id, authRedirect))
		wantErrorRedirect(t, tb, r, authRedirect+"?", "temporarily_unavailable")
		tb.clock.Advance(pendingLife)
		if r, _ := tb.authorize(t, tb.authParams(id, authRedirect)); r.status != http.StatusOK {
			t.Errorf("after the entries expired: %d", r.status)
		}
	})
}

// authFlow is a started authorization: the entry and the browser's cookie.
type authFlow struct {
	tb      *testBroker
	p       pendingAuth
	cookies []*http.Cookie
}

func startAuth(t *testing.T, tb *testBroker, redirect string) authFlow {
	t.Helper()
	id := tb.registerClient(t, "Example", authRedirect, redirect)
	r, cookies := tb.authorize(t, tb.authParams(id, redirect))
	wantPage(t, r, http.StatusOK)
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v", cookies)
	}
	tb.svc.pending.mu.Lock()
	defer tb.svc.pending.mu.Unlock()
	p := tb.svc.pending.entries[strings.TrimPrefix(cookies[0].Name, cookiePrefix)]
	if p == nil {
		t.Fatalf("no pending authorization for %s", cookies[0].Name)
	}
	return authFlow{tb: tb, p: *p, cookies: cookies}
}

func (f authFlow) form(p, csrf string) string {
	return url.Values{"p": {p}, "csrf": {csrf}}.Encode()
}

func (f authFlow) post(t *testing.T, path string, cookies []*http.Cookie, body string, extra map[string]string) reply {
	t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range extra {
		h[k] = v
	}
	r, _ := f.tb.roundTrip(t, http.MethodPost, path, h, cookies, body)
	return r
}

func (f authFlow) get(t *testing.T, path string, cookies []*http.Cookie) reply {
	t.Helper()
	r, _ := f.tb.roundTrip(t, http.MethodGet, path+"?p="+url.QueryEscape(f.p.ID), nil, cookies, "")
	return r
}

func TestAuthorize_Cancel(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	f := startAuth(t, tb, authRedirect)

	r := f.post(t, "/oauth/authorize/cancel", f.cookies, f.form(f.p.ID, f.p.CSRF), nil)
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/oauth/authorize/return?p="+f.p.ID {
		t.Fatalf("cancel: %d %q", r.status, r.header.Get("Location"))
	}
	if got := tb.onlyPending(t).Status; got != statusCancelled {
		t.Fatalf("status = %s", got)
	}

	// The wait page of a cancelled entry sends the browser to the return page.
	if w := f.get(t, "/oauth/authorize/wait", f.cookies); w.status != http.StatusSeeOther || !strings.HasPrefix(w.header.Get("Location"), "/oauth/authorize/return?p=") {
		t.Errorf("wait: %d %q", w.status, w.header.Get("Location"))
	}

	ret := f.get(t, "/oauth/authorize/return", f.cookies)
	text := wantPage(t, ret, http.StatusOK)
	if !strings.Contains(text, "Returning to") {
		t.Errorf("return page: %s", text)
	}
	body := string(ret.body)
	m := regexp.MustCompile(`http-equiv="refresh" content="0;url=([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no meta refresh: %s", body)
	}
	target, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	q := target.Query()
	if !strings.HasPrefix(target.String(), authRedirect+"?") || q.Get("error") != "access_denied" || q.Get("state") != "st-1" || q.Get("iss") != tb.publicURL() {
		t.Errorf("target = %s", target)
	}
	if !strings.Contains(body, `<a href="`+m[1]+`"`) {
		t.Errorf("the link is not the meta refresh target")
	}
	if strings.Contains(body, f.p.Binding) {
		t.Errorf("the return page shows the binding")
	}

	// Cancel again: nothing to do, the browser goes on to the wait page.
	r = f.post(t, "/oauth/authorize/cancel", f.cookies, f.form(f.p.ID, f.p.CSRF), nil)
	if r.status != http.StatusSeeOther {
		t.Errorf("second cancel: %d", r.status)
	}
}

func TestAuthorize_ReturnPageOnlyForACancelledEntry(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	f := startAuth(t, tb, authRedirect)
	r := f.get(t, "/oauth/authorize/return", f.cookies)
	if r.status != http.StatusSeeOther || !strings.HasPrefix(r.header.Get("Location"), "/oauth/authorize/wait?p=") {
		t.Errorf("return of a live entry: %d %q", r.status, r.header.Get("Location"))
	}
}

func TestAuthorize_FormPostsNeedTheBrowserAndTheField(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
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
		{"cookie of this entry, other binding", []*http.Cookie{{Name: f.cookies[0].Name, Value: second.Binding}}, f.form(f.p.ID, f.p.CSRF), nil, http.StatusForbidden},
		{"no csrf field", f.cookies, url.Values{"p": {f.p.ID}}.Encode(), nil, http.StatusForbidden},
		{"wrong csrf field", f.cookies, f.form(f.p.ID, second.CSRF), nil, http.StatusForbidden},
		{"another entry's csrf", f.cookies, f.form(f.p.ID, second.CSRF), nil, http.StatusForbidden},
		{"cross-site", nil, f.form(f.p.ID, f.p.CSRF), map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"cross-site with the cookie", f.cookies, f.form(f.p.ID, f.p.CSRF), map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"wrong content type", f.cookies, f.form(f.p.ID, f.p.CSRF), map[string]string{"Content-Type": "application/json"}, http.StatusBadRequest},
		{"unknown entry", f.cookies, f.form("nope", f.p.CSRF), nil, http.StatusForbidden},
	}
	// Every form of the pages takes the same checks: the cancel, the GitHub
	// start and the token paste (whose refused attempts would count).
	for _, path := range []string{"/oauth/authorize/cancel", "/oauth/authorize/github", "/oauth/authorize/token"} {
		for _, tc := range tests {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				body := tc.body
				if path == "/oauth/authorize/token" {
					body += "&token=" + url.QueryEscape(tb.token(t, "alice"))
				}
				r := f.post(t, path, tc.cookies, body, tc.extra)
				wantPage(t, r, tc.status)
				if r.header.Get("Location") != "" {
					t.Errorf("redirected to %q", r.header.Get("Location"))
				}
				tb.svc.pending.mu.Lock()
				defer tb.svc.pending.mu.Unlock()
				for _, p := range tb.svc.pending.entries {
					if p.Status != statusChoose || p.PasteFailures != 0 {
						t.Errorf("entry %s moved to %s with %d failures", p.ID, p.Status, p.PasteFailures)
					}
				}
			})
		}
	}
	t.Run("a get needs the cookie too", func(t *testing.T) {
		wantPage(t, f.get(t, "/oauth/authorize/wait", nil), http.StatusForbidden)
		wantPage(t, f.get(t, "/oauth/authorize/wait", []*http.Cookie{secondCookie}), http.StatusForbidden)
		wantPage(t, f.get(t, "/oauth/authorize/return", nil), http.StatusForbidden)
	})
	t.Run("methods", func(t *testing.T) {
		r, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/cancel", nil, f.cookies, "")
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "POST" {
			t.Errorf("GET cancel: %d %q", r.status, r.header.Get("Allow"))
		}
		r, _ = tb.roundTrip(t, http.MethodPost, "/oauth/authorize", nil, nil, "")
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "GET" {
			t.Errorf("POST authorize: %d %q", r.status, r.header.Get("Allow"))
		}
	})
}

func TestAuthorize_Expiry(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	f := startAuth(t, tb, authRedirect)
	tb.clock.Advance(pendingLife - time.Second)
	wantPage(t, f.get(t, "/oauth/authorize/wait", f.cookies), http.StatusOK)
	tb.clock.Advance(time.Second)

	text := wantPage(t, f.get(t, "/oauth/authorize/wait", f.cookies), http.StatusBadRequest)
	if !strings.Contains(text, "has expired") {
		t.Errorf("page = %q", text)
	}
	r := f.post(t, "/oauth/authorize/cancel", f.cookies, f.form(f.p.ID, f.p.CSRF), nil)
	if wantPage(t, r, http.StatusBadRequest); r.header.Get("Location") != "" {
		t.Errorf("an expired entry redirected")
	}
	if err := tb.svc.Sweep(tb.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if n := tb.pendingCount(); n != 0 {
		t.Errorf("%d entries after the sweep", n)
	}
	text = wantPage(t, f.get(t, "/oauth/authorize/wait", f.cookies), http.StatusForbidden)
	if !strings.Contains(text, "another browser or has expired") {
		t.Errorf("page = %q", text)
	}
}

func TestAuthorize_WaitPagesOfEveryState(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	f := startAuth(t, tb, authRedirect)
	set := func(edit func(*pendingAuth)) {
		tb.svc.pending.update(f.p.ID, tb.clock.Now(), func(p *pendingAuth) bool { edit(p); return true })
	}

	set(func(p *pendingAuth) {
		p.Status, p.Device = statusDevice, pendingDevice{Handle: "h", UserCode: "ABCD-1234", VerificationURI: "https://github.example/login/device", Interval: 7 * time.Second}
	})
	r := f.get(t, "/oauth/authorize/wait", f.cookies)
	text := wantPage(t, r, http.StatusOK)
	for _, want := range []string{"ABCD-1234", "every 7 seconds"} {
		if !strings.Contains(text, want) {
			t.Errorf("wait page lacks %q", want)
		}
	}
	if !strings.Contains(string(r.body), `http-equiv="refresh" content="7"`) || !strings.Contains(string(r.body), `href="https://github.example/login/device"`) {
		t.Errorf("wait page: %s", r.body)
	}

	set(func(p *pendingAuth) { p.Status, p.Code, p.Login = statusApproved, "pbac_secretcode", "alice" })
	r = f.get(t, "/oauth/authorize/wait", f.cookies)
	text = wantPage(t, r, http.StatusOK)
	if !strings.Contains(text, "Signed in as alice") {
		t.Errorf("done page: %s", text)
	}
	m := regexp.MustCompile(`http-equiv="refresh" content="3;url=([^"]*)"`).FindStringSubmatch(string(r.body))
	if m == nil {
		t.Fatalf("no meta refresh: %s", r.body)
	}
	target, _ := url.Parse(html.UnescapeString(m[1]))
	q := target.Query()
	if !strings.HasPrefix(target.String(), authRedirect+"?") || q.Get("code") != "pbac_secretcode" || q.Get("state") != "st-1" || q.Get("iss") != tb.publicURL() {
		t.Errorf("done target = %s", target)
	}
	if !strings.Contains(string(r.body), `readonly value="`+m[1]+`"`) || !strings.Contains(string(r.body), `<a href="`+m[1]+`"`) {
		t.Errorf("the done page lacks the link or the field")
	}

	set(func(p *pendingAuth) { p.Status = statusUsed })
	if text := wantPage(t, f.get(t, "/oauth/authorize/wait", f.cookies), http.StatusOK); !strings.Contains(text, "can close this tab") {
		t.Errorf("used page: %s", text)
	}
	for _, status := range []pendingStatus{statusDenied, statusFailed} {
		set(func(p *pendingAuth) { p.Status = status })
		r = f.get(t, "/oauth/authorize/wait", f.cookies)
		wantPage(t, r, http.StatusOK)
		if !strings.Contains(string(r.body), `action="/oauth/authorize/cancel"`) {
			t.Errorf("%s page has no return button", status)
		}
	}
}

func TestAuthorize_OffWithoutFacade(t *testing.T) {
	tb := newTestBroker(t)
	for _, path := range []string{"/oauth/authorize", "/oauth/authorize/wait", "/oauth/authorize/return", "/oauth/authorize/cancel"} {
		wantError(t, tb.send(t, http.MethodGet, path, nil, nil), "not_found")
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
