package broker

import (
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// publicPath returns the path of the public URL, which is empty for a root
// mount: the part a proxy strips before the broker sees a request.
func (s *Service) publicPath() string {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.EscapedPath(), "/")
}

// addOAuthRoutes adds the routes of the facade: the two metadata documents,
// the registration endpoint, the authorize pages and the token and revocation
// endpoints. The broker sees request paths without the proxy's prefix, so the
// routes are the public paths without it, except the two well-known ones that
// sit on the host root of the public URL (RFC 8414 for an issuer with a path,
// and the RFC 9728 path form). The facade being off, no route is added and
// each of these paths is "not_found" like any other.
func (a *api) addOAuthRoutes() {
	if !a.s.cfg.OAuthEnabled() {
		return
	}
	prm := metadataHandler(a, oauth.NewProtectedResource(a.s.cfg.PublicURL).JSON())
	as := metadataHandler(a, oauth.NewAuthorizationServer(a.s.cfg.PublicURL, !a.s.cfg.DisableOAuthCIMD).JSON())
	prefix := a.s.publicPath()
	a.routes[wire.PathPRM] = prm
	if prefix != "" {
		a.routes[wire.PathPRMPrefix+prefix+wire.PathMCP] = prm
	}
	a.routes[wire.PathASMetadataPrefix+prefix] = as
	a.routes[wire.PathOAuthRegister] = http.HandlerFunc(a.serveRegister)
	a.routes[wire.PathOAuthAuthorize] = http.HandlerFunc(a.serveAuthorize)
	a.routes[wire.PathOAuthAuthorizeGitHub] = http.HandlerFunc(a.serveAuthorizeGitHub)
	a.routes[wire.PathOAuthAuthorizeToken] = http.HandlerFunc(a.serveAuthorizeToken)
	a.routes[wire.PathOAuthAuthorizeCancel] = http.HandlerFunc(a.serveAuthorizeCancel)
	a.routes[wire.PathOAuthAuthorizeWait] = http.HandlerFunc(a.serveAuthorizeWait)
	a.routes[wire.PathOAuthAuthorizeReturn] = http.HandlerFunc(a.serveAuthorizeReturn)
	a.routes[wire.PathOAuthToken] = http.HandlerFunc(a.serveToken)
	a.routes[wire.PathOAuthRevoke] = http.HandlerFunc(a.serveRevoke)
}

// metadataHandler serves one metadata document, which is built once: GET
// only, never cached. Another method is refused in the OAuth shape, like
// every route of the facade.
func metadataHandler(a *api, doc []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.allowOAuthMethod(w, r, http.MethodGet) {
			return
		}
		a.writeBody(w, http.StatusOK, doc)
	})
}

// challenge returns the WWW-Authenticate value of a 401 for r. At /mcp with
// the facade on it points a host at the protected resource metadata and names
// the scope (RFC 9728 section 5.1), and it adds error="invalid_token" when
// the request presented a token that does not work (RFC 6750 section 3.1).
// Anywhere else, and with the facade off, it is the plain scheme.
func (a *api) challenge(r *http.Request) string {
	if r.URL.Path != wire.PathMCP || !a.s.cfg.OAuthEnabled() {
		return wire.AuthScheme
	}
	value := wire.AuthScheme + ` resource_metadata="` + oauth.PRMURL(a.s.cfg.PublicURL) + `", scope="` + oauth.ScopeBus + `"`
	if bearerToken(r) != "" {
		value += `, error="invalid_token"`
	}
	return value
}

// writeOAuthError writes an error of the OAuth shape (RFC 6749 section 5.2):
// the status of the error, a JSON body of its code and description, and, for
// a rate limit, how long to wait. Nothing in it is an input.
func (a *api) writeOAuthError(w http.ResponseWriter, e *oauth.Error, retryAfter time.Duration) {
	if retryAfter > 0 || e.Status == http.StatusTooManyRequests {
		secs := int((retryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
	}
	a.writeJSON(w, e.Status, e)
}

// allowOAuthMethod is allowMethod for an endpoint of the facade: the refusal
// is an OAuth error, not a wire one.
func (a *api) allowOAuthMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	e := oauth.NewError(oauth.CodeInvalidRequest, "this path takes "+method)
	e.Status = http.StatusMethodNotAllowed
	a.writeOAuthError(w, e, 0)
	return false
}

// errNotAForm is the refusal of readForm for a body that does not parse as a
// form.
var errNotAForm = errors.New("broker: the request body is not a form")

// isForm reports whether r says its body is a form (formContentType).
func isForm(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == formContentType
}

// readForm reads the form body of a POST to the facade, at most formBodyLimit
// bytes of it (see readBody). A body that does not parse is errNotAForm: the
// error of url.ParseQuery quotes its input, so it is never passed on.
func (a *api) readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	body, err := a.readBody(w, r, formBodyLimit)
	if err != nil {
		return nil, err
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, errNotAForm
	}
	return form, nil
}
