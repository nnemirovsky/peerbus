package oauth

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var (
	tagRe   = regexp.MustCompile(`<[^>]*>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// textOf returns the text nodes of a page: the tags dropped and the entities
// decoded, so what a browser would show is what a test compares.
func textOf(page string) string {
	return spaceRe.ReplaceAllString(html.UnescapeString(tagRe.ReplaceAllString(page, "")), " ")
}

func renderOK(t *testing.T, p Page, d PageData) string {
	t.Helper()
	b, err := Render(p, d)
	if err != nil {
		t.Fatalf("Render(%s): %v", p, err)
	}
	return string(b)
}

func baseData() PageData {
	return PageData{
		Issuer: "https://broker.example", BasePath: "", PendingID: "pid", CSRF: "csrf-value",
		ClientName: "Editor", RedirectURI: "https://client.example/cb", RedirectHost: "client.example",
	}
}

func TestRender_ChooseEscapesClientValues(t *testing.T) {
	d := baseData()
	d.ClientName = `<script>alert("x")</script> & 'q'`
	d.RedirectURI = `https://client.example/<script>"a"&b`
	d.RedirectHost = `client.example`
	body := renderOK(t, PageChoose, d)
	if strings.Contains(body, "<script>") {
		t.Fatalf("raw script tag in page:\n%s", body)
	}
	text := textOf(body)
	for _, want := range []string{`<script>alert("x")</script> & 'q'`, `https://client.example/<script>"a"&b`} {
		if !strings.Contains(text, want) {
			t.Errorf("text nodes lack %q:\n%s", want, text)
		}
	}
	if !strings.Contains(body, "<bdi>") || !strings.Contains(body, "</bdi>") {
		t.Errorf("client name is not inside <bdi>")
	}
	i, j := strings.Index(body, "<bdi>"), strings.Index(body, "</bdi>")
	if strings.Contains(body[i:j], "<script") {
		t.Errorf("bdi holds a raw tag")
	}
}

func TestRender_ChooseLabelsAndLines(t *testing.T) {
	tests := []struct {
		name   string
		edit   func(*PageData)
		want   []string
		absent []string
	}{
		{
			name: "dcr label, no github", edit: func(*PageData) {},
			want:   []string{"name chosen by the client, not verified", "client.example", "https://client.example/cb", "Use a peerbus token", "Cancel and go back"},
			absent: []string{"Sign in with GitHub", "read:org", "computer where you started"},
		},
		{
			name: "cimd label", edit: func(d *PageData) { d.DocumentHost = "docs.example" },
			want:   []string{"metadata published at docs.example"},
			absent: []string{"not verified"},
		},
		{
			name: "github without org", edit: func(d *PageData) { d.GitHub = true },
			want:   []string{"Sign in with GitHub", "read your public profile", "keeps no GitHub token"},
			absent: []string{"read:org"},
		},
		{
			name: "github with org", edit: func(d *PageData) { d.GitHub, d.ReadOrg = true, true },
			want: []string{"organization memberships (read:org)"},
		},
		{
			name: "loopback note", edit: func(d *PageData) { d.Loopback = true },
			want: []string{"program on the computer where you started the sign-in"},
		},
		{
			name: "notice", edit: func(d *PageData) { d.Notice = "that token does not work" },
			want: []string{"that token does not work"},
		},
		{
			name: "no name", edit: func(d *PageData) { d.ClientName = "" },
			want: []string{"an application that gave no name"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := baseData()
			tc.edit(&d)
			text := textOf(renderOK(t, PageChoose, d))
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("text lacks %q:\n%s", w, text)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(text, a) {
					t.Errorf("text has %q:\n%s", a, text)
				}
			}
		})
	}
}

func TestRender_FormsCarryFieldsAndBasePath(t *testing.T) {
	d := baseData()
	d.GitHub, d.BasePath = true, "/peerbus"
	body := renderOK(t, PageChoose, d)
	for _, want := range []string{
		`action="/peerbus/oauth/authorize/github"`, `action="/peerbus/oauth/authorize/token"`, `action="/peerbus/oauth/authorize/cancel"`,
		`name="p" value="pid"`, `name="csrf" value="csrf-value"`, `type="password" name="token"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(body, "<script") {
		t.Errorf("page has a script")
	}
}

func TestRender_WaitDoneReturn(t *testing.T) {
	d := baseData()
	d.UserCode, d.VerificationURI, d.Interval = "ABCD-1234", "https://github.example/login/device", 7
	wait := renderOK(t, PageWait, d)
	for _, want := range []string{`content="7"`, "ABCD-1234", `href="https://github.example/login/device"`, `target="_blank" rel="noopener noreferrer"`, "every 7 seconds"} {
		if !strings.Contains(wait, want) {
			t.Errorf("wait page lacks %q", want)
		}
	}

	d.Login, d.Target = "alice", "http://127.0.0.1:5000/cb?code=c1&state=a%26b&iss=https%3A%2F%2Fbroker.example"
	done := renderOK(t, PageDone, d)
	for _, want := range []string{
		`content="3;url=http://127.0.0.1:5000/cb?code=c1&amp;state=a%26b&amp;iss=https%3A%2F%2Fbroker.example"`,
		`<a href="http://127.0.0.1:5000/cb?code=c1&amp;state=a%26b`, `readonly value="http://127.0.0.1:5000/cb?code=c1&amp;state=a%26b`,
		"Signed in as", "peerbus login --paste",
	} {
		if !strings.Contains(done, want) {
			t.Errorf("done page lacks %q:\n%s", want, done)
		}
	}

	d.Target = "http://127.0.0.1:5000/cb?error=access_denied"
	ret := renderOK(t, PageReturn, d)
	if !strings.Contains(ret, `content="0;url=http://127.0.0.1:5000/cb?error=access_denied"`) || !strings.Contains(ret, `<a href="http://127.0.0.1:5000/cb?error=access_denied"`) {
		t.Errorf("return page lacks the meta refresh or the link:\n%s", ret)
	}
}

func TestRender_StatusAndErrorPages(t *testing.T) {
	d := baseData()
	if text := textOf(renderOK(t, PageDenied, d)); !strings.Contains(text, "not allowed on this broker") || !strings.Contains(renderOK(t, PageDenied, d), "/oauth/authorize/cancel") {
		t.Errorf("denied page: %s", text)
	}
	if body := renderOK(t, PageFailed, d); !strings.Contains(textOf(body), "Too many failed tries") || !strings.Contains(body, "/oauth/authorize/cancel") {
		t.Errorf("failed page: %s", body)
	}
	if body := renderOK(t, PageUsed, d); !strings.Contains(textOf(body), "can close this tab") || strings.Contains(body, "/oauth/authorize/cancel") {
		t.Errorf("used page: %s", body)
	}

	e := PageData{Message: "this sign-in has expired"}
	body := renderOK(t, PageError, e)
	if !strings.Contains(textOf(body), "this sign-in has expired") || strings.Contains(body, "<a ") || strings.Contains(body, "<form") {
		t.Errorf("plain error page: %s", body)
	}
	e = baseData()
	e.Message, e.Link = "bad request", "https://client.example/cb?error=invalid_request&state=x"
	body = renderOK(t, PageError, e)
	if !strings.Contains(body, `href="https://client.example/cb?error=invalid_request&amp;state=x"`) || !strings.Contains(textOf(body), "Return to client.example") || !strings.Contains(textOf(body), "https://client.example/cb") {
		t.Errorf("error page with a link: %s", body)
	}
}

func TestRender_UnknownPage(t *testing.T) {
	if _, err := Render("nope", PageData{}); err == nil {
		t.Fatal("Render of an unknown page succeeded")
	}
}

func TestSetPageHeaders(t *testing.T) {
	h := http.Header{}
	SetPageHeaders(h)
	want := map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"X-Content-Type-Options":  "nosniff",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestSetPageHeadersFor(t *testing.T) {
	for target, want := range map[string]string{
		"":                           ContentSecurityPolicy,
		"https://idp.example":        "form-action 'self' https://idp.example;",
		"http://127.0.0.1:47992":     "form-action 'self' http://127.0.0.1:47992;",
		"https://idp.example; x":     ContentSecurityPolicy,
		"https://idp.example/path":   ContentSecurityPolicy,
		"javascript:alert(1)":        ContentSecurityPolicy,
		"https://idp.example 'none'": ContentSecurityPolicy,
	} {
		h := http.Header{}
		SetPageHeadersFor(h, target)
		if got := h.Get("Content-Security-Policy"); !strings.Contains(got, want) {
			t.Errorf("target %q: policy %q lacks %q", target, got, want)
		}
	}
}

func TestRender_LoginResult(t *testing.T) {
	target := "http://127.0.0.1:51234/callback?code=pbbc_abc&state=s-1"
	tests := []struct {
		outcome string
		want    []string
		absent  []string
	}{
		{OutcomeOK, []string{"Signed in at idp.example as alice", "peerbus login --paste", "peerbus login --browser"}, []string{"not allowed", "cancelled"}},
		{OutcomeDenied, []string{"not allowed on this broker", "Return to the terminal"}, []string{"Signed in at", "--paste"}},
		{OutcomeCancelled, []string{"The sign-in was cancelled", "Return to the terminal"}, []string{"Signed in at"}},
		{OutcomeFailed, []string{"could not be completed", "Return to the terminal"}, []string{"Signed in at"}},
	}
	for _, tc := range tests {
		t.Run(tc.outcome, func(t *testing.T) {
			d := PageData{Outcome: tc.outcome, Login: "alice", IssuerHost: "idp.example", Target: target}
			body := renderOK(t, PageLoginResult, d)
			text := textOf(body)
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("text lacks %q:\n%s", w, text)
				}
			}
			for _, a := range tc.absent {
				if strings.Contains(text, a) {
					t.Errorf("text holds %q:\n%s", a, text)
				}
			}
			// The page sends the browser to the target, and to nothing else.
			if !strings.Contains(body, `content="3;url=`+html.EscapeString(target)+`"`) {
				t.Errorf("no meta refresh to the target:\n%s", body)
			}
			if !strings.Contains(body, `href="`+html.EscapeString(target)+`"`) {
				t.Errorf("no link to the target:\n%s", body)
			}
			if strings.Contains(body, "<form") {
				t.Errorf("the page has a form")
			}
		})
	}
}

func TestRender_LoginResultEscapes(t *testing.T) {
	d := PageData{Outcome: OutcomeOK, Login: `<b>alice</b>`, IssuerHost: `idp.example"><script>`, Target: "http://127.0.0.1:1/cb?code=x"}
	body := renderOK(t, PageLoginResult, d)
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>alice") {
		t.Fatalf("raw markup in the page:\n%s", body)
	}
}

func TestRender_ChooseIssuerForm(t *testing.T) {
	d := baseData()
	d.OIDC, d.BasePath, d.IssuerHost, d.Scopes, d.Recheck = true, "/peerbus", "idp.example", "openid profile email", "1 hour"
	body := renderOK(t, PageChoose, d)
	text := textOf(body)
	for _, want := range []string{
		`action="/peerbus/oauth/authorize/oidc"`, "Sign in at idp.example",
		"idp.example will ask you to let this broker read your profile (openid profile email)",
		"keeps a refresh token to re-check your account every 1 hour",
	} {
		if !strings.Contains(body, want) && !strings.Contains(text, want) {
			t.Errorf("page lacks %q:\n%s", want, text)
		}
	}
	d.Recheck = ""
	text = textOf(renderOK(t, PageChoose, d))
	if !strings.Contains(text, "keeps no token") || strings.Contains(text, "refresh token") {
		t.Errorf("the re-check off is not told:\n%s", text)
	}
	d.OIDC = false
	if body = renderOK(t, PageChoose, d); strings.Contains(body, "/oauth/authorize/oidc") {
		t.Errorf("the issuer form is shown without OIDC:\n%s", body)
	}
}

func TestRender_Continue(t *testing.T) {
	d := PageData{IssuerHost: `idp.example"><script>`, Target: "/peerbus/oauth/authorize/wait?p=a&b=c"}
	body := renderOK(t, PageContinue, d)
	if !strings.Contains(body, `content="0;url=/peerbus/oauth/authorize/wait?p=a&amp;b=c"`) ||
		!strings.Contains(body, `href="/peerbus/oauth/authorize/wait?p=a&amp;b=c"`) {
		t.Errorf("the page does not go to the wait page:\n%s", body)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<form") {
		t.Errorf("raw markup or a form in the page:\n%s", body)
	}
}
