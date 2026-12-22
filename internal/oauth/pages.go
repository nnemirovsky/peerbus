package oauth

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"
)

// Page names one of the pages the authorize flow shows.
type Page string

// The pages. Denied, Failed and Used share one template and differ in the
// text Render fills in.
const (
	PageChoose Page = "choose"
	PageWait   Page = "wait"
	PageDone   Page = "done"
	PageReturn Page = "return"
	PageError  Page = "error"
	PageDenied Page = "denied"
	PageFailed Page = "failed"
	PageUsed   Page = "used"
	// PageLoginResult is the page that ends a browser login of the CLI: it
	// sends the browser to the loopback address of the client.
	PageLoginResult Page = "login_result"
	// PageContinue is the page a sign-in at the issuer of the authorize flow
	// ends in: it sends the browser on to the wait page from the broker's own
	// origin.
	PageContinue Page = "continue"
)

// The outcomes of PageLoginResult.
const (
	OutcomeOK        = "ok"
	OutcomeDenied    = "denied"
	OutcomeCancelled = "cancelled"
	OutcomeFailed    = "failed"
)

//go:embed pages/*.tmpl
var pageFiles embed.FS

// PageData is what the templates read. Every string in it may come from a
// client and goes through html/template's contextual escaping.
type PageData struct {
	// Issuer is the public URL, shown to the user. BasePath is the path of
	// it, which prefixes the action of every form: a form posts to its own
	// origin whatever host the browser used.
	Issuer   string
	BasePath string
	// PendingID and CSRF are the hidden fields of every form.
	PendingID string
	CSRF      string

	// ClientName is the name the client gave. DocumentHost is the host that
	// publishes the metadata document of a CIMD client and is empty for a
	// registered one.
	ClientName   string
	DocumentHost string
	// RedirectURI is the full redirect URI, RedirectHost its host.
	RedirectURI  string
	RedirectHost string
	Loopback     bool

	Notice string

	// GitHub offers the GitHub sign-in, ReadOrg adds the read:org line.
	GitHub  bool
	ReadOrg bool
	// OIDC offers the sign-in at the issuer named by IssuerHost, Scopes are
	// the scopes the broker asks for (separated by spaces) and Recheck how
	// often it re-checks the account, empty when it keeps no token.
	OIDC    bool
	Scopes  string
	Recheck string

	// UserCode, VerificationURI and Interval (seconds) are the device flow.
	UserCode        string
	VerificationURI string
	Interval        int

	// Login is the signed-in login. Target is the URL the browser goes to
	// next (the client's redirect with a code or an error).
	Login  string
	Target string

	// IssuerHost is the host of the identity provider the user signs in at,
	// and Outcome (one of the Outcome constants) what came of the sign-in, for
	// PageLoginResult. Target is then the loopback address of the client.
	IssuerHost string
	Outcome    string

	// FormTarget is the origin of the identity provider's authorization
	// endpoint, for the page whose form starts the sign-in there. A browser
	// that follows the redirects of a form post checks each one against
	// form-action, so the policy of that page names the origin.
	FormTarget string

	// Title and Message are the text of the status and error pages. Link is
	// the one link of an error page. ShowReturn adds the cancel button.
	Title      string
	Message    string
	Link       string
	ShowReturn bool
}

// statusText is the default title and message of the pages that share the
// status template, and whether they offer the return button.
var statusText = map[Page]struct {
	title, message string
	returns        bool
}{
	PageDenied: {"Not allowed", "This GitHub account is not allowed on this broker.", true},
	PageFailed: {"Too many failed tries", "Too many tokens were refused for this sign-in.", true},
	PageUsed:   {"Signed in", "Signed in. You can close this tab.", false},
}

var pageTemplates = func() map[Page]*template.Template {
	templates := make(map[Page]*template.Template)
	for _, p := range []Page{PageChoose, PageWait, PageDone, PageReturn, PageError, PageDenied, PageFailed, PageUsed, PageLoginResult, PageContinue} {
		file := string(p)
		if _, ok := statusText[p]; ok {
			file = "status"
		}
		templates[p] = template.Must(template.ParseFS(pageFiles, "pages/layout.tmpl", "pages/"+file+".tmpl"))
	}
	return templates
}()

// Render returns the HTML of a page.
func Render(page Page, d PageData) ([]byte, error) {
	t, ok := pageTemplates[page]
	if !ok {
		return nil, fmt.Errorf("oauth: no page %q", page)
	}
	if st, ok := statusText[page]; ok {
		if d.Title == "" {
			d.Title = st.title
		}
		if d.Message == "" {
			d.Message = st.message
		}
		d.ShowReturn = st.returns
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", d); err != nil {
		return nil, fmt.Errorf("oauth: render page: %w", err)
	}
	return buf.Bytes(), nil
}

// ContentSecurityPolicy is the policy of every page: no script, no external
// resource, forms only to the broker itself, no framing.
const ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// formTargetPattern is the shape of an origin that may join form-action: a
// scheme and a host with an optional port, nothing that could end a directive.
var formTargetPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?$|^https?://\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$`)

// SetPageHeaders sets the headers every page has.
func SetPageHeaders(h http.Header) { SetPageHeadersFor(h, "") }

// SetPageHeadersFor sets the headers of a page whose form may be answered by a
// redirect to formTarget (an origin, see PageData.FormTarget). An empty or
// malformed origin leaves the policy as it is for every other page.
func SetPageHeadersFor(h http.Header, formTarget string) {
	csp := ContentSecurityPolicy
	if formTargetPattern.MatchString(formTarget) {
		csp = strings.Replace(csp, "form-action 'self'", "form-action 'self' "+formTarget, 1)
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}
