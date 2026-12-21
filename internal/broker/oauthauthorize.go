package broker

import (
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// authorizeLimit bounds the pending authorizations GET /oauth/authorize
	// creates, over all callers.
	authorizeLimit  = 60
	authorizeWindow = time.Minute
	// cookieMaxAge is the life of the cookie that binds a pending
	// authorization to a browser: the longest life of the entry.
	cookieMaxAge = int(pendingMaxLife / time.Second)
	// cookiePrefix starts the name of that cookie, which ends in the id.
	cookiePrefix = "peerbus_oauth_"
	// formContentType is the content type of every page form.
	formContentType = "application/x-www-form-urlencoded"
)

// Fixed texts of the error pages.
const (
	msgForeign  = "This sign-in was started in another browser or has expired: start again from your MCP client."
	msgExpired  = "This sign-in has expired: start again from your MCP client."
	msgRequest  = "This request could not be used."
	msgBusy     = "The broker is busy: try again in a minute."
	msgInternal = "The broker could not complete the request: try again."
)

// writePage writes an HTML page with the headers every page has.
func (a *api) writePage(w http.ResponseWriter, status int, page oauth.Page, d oauth.PageData) {
	body, err := oauth.Render(page, d)
	if err != nil {
		a.s.log.Error("oauth page failed", "page", string(page), "err", err)
		status, body = http.StatusInternalServerError, []byte("the page could not be rendered\n")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		oauth.SetPageHeaders(w.Header())
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTimeout(a.s.cfg.writeTimeout, len(body))))
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		a.s.log.Debug("page not written", "bytes", len(body), "err", err)
	}
}

// writeErrorPage writes the error page with a fixed message.
func (a *api) writeErrorPage(w http.ResponseWriter, status int, message string) {
	a.writePage(w, status, oauth.PageError, oauth.PageData{Message: message})
}

// pageData returns the data every page of an authorization shares.
func (s *Service) pageData(p pendingAuth) oauth.PageData {
	host, loopback := redirectHost(p.RedirectURI)
	return oauth.PageData{
		Issuer: s.cfg.PublicURL, BasePath: s.publicPath(), PendingID: p.ID, CSRF: p.CSRF,
		ClientName: p.ClientName, DocumentHost: p.DocumentHost,
		RedirectURI: p.RedirectURI, RedirectHost: host, Loopback: loopback,
		Notice: p.Notice,
	}
}

// redirectHost returns the host of a redirect URI, for the pages, and whether
// it is a loopback address a program on this computer listens on.
func redirectHost(uri string) (host string, loopback bool) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", false
	}
	return u.Host, u.Scheme == "http" && oauth.IsLoopbackHost(u.Hostname())
}

// pagePath returns the path, under the public path, of a page of the flow.
func (s *Service) pagePath(path string, id string) string {
	return s.publicPath() + path + "?p=" + url.QueryEscape(id)
}

// errorResponseURL returns where an authorization error goes: the matched
// redirect URI with the error, the state when it is short enough, and iss.
func (s *Service) errorResponseURL(redirect, state string, e *oauth.Error) (string, error) {
	if len(state) > oauth.MaxStateBytes {
		state = ""
	}
	return oauth.AppendQuery(redirect, e.Values(state, s.cfg.PublicURL))
}

// serveAuthorize answers GET /oauth/authorize: the checks of the
// authorization request in their order, then the choose page.
func (a *api) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	s := a.s
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return
	}
	req := oauth.ParseAuthorize(q)

	// 1. the client. Nothing is redirected before the client and its
	// redirect URI are known.
	if req.ClientID == "" || req.IsDuplicated(oauth.ParamClientID) {
		a.writeErrorPage(w, http.StatusBadRequest, "The request names no client, or more than one.")
		return
	}
	client, err := s.lookupClient(r.Context(), req.ClientID)
	if err != nil {
		a.writeClientError(w, req.ClientID, err)
		return
	}

	// 2. the redirect URI.
	if req.IsDuplicated(oauth.ParamRedirectURI) {
		a.writeErrorPage(w, http.StatusBadRequest, "The request names more than one redirect address.")
		return
	}
	redirect, ok := matchedRedirect(client.RedirectURIs, req)
	if !ok {
		a.writeErrorPage(w, http.StatusBadRequest, "The redirect address of the request is not one the client registered.")
		return
	}

	// 3. everything else is an error response to the redirect URI.
	e := req.Validate(oauth.Resource(s.cfg.PublicURL))
	if e == nil {
		if ok, _ := s.authorizes.take(s.now()); !ok {
			e = oauth.NewError(oauth.CodeTemporarilyUnavailable, "the broker is busy: try again in a minute")
		}
	}
	var p pendingAuth
	if e == nil {
		p, err = s.pending.create(s.now(), pendingRequest{
			ClientID: client.ID, ClientName: client.Name, DocumentHost: client.DocumentHost,
			RedirectURI: redirect, State: req.State, Challenge: req.CodeChallenge,
			Resource: oauth.Resource(s.cfg.PublicURL), Scope: oauth.ScopeBus,
		})
		if errors.Is(err, errPendingFull) {
			e = oauth.NewError(oauth.CodeTemporarilyUnavailable, "the broker is busy: try again in a minute")
		} else if err != nil {
			s.log.Error("oauth pending authorization failed", "err", err)
			e = oauth.NewError(oauth.CodeServerError, "the sign-in could not be started")
		}
	}
	if e != nil {
		a.writeAuthorizeError(w, client, redirect, req.State, e)
		return
	}

	// 4. the choose page, bound to this browser.
	if err := s.store.TouchClient(client.ID, false); err != nil {
		s.log.Warn("oauth client touch failed", "client_id", client.ID, "err", err)
	}
	http.SetCookie(w, s.pendingCookie(p))
	d := s.pageData(p)
	_, d.GitHub = s.provider.(identity.DeviceFlow)
	d.ReadOrg = d.GitHub && len(s.cfg.GitHubAllowedOrgs) > 0
	a.writePage(w, http.StatusOK, oauth.PageChoose, d)
}

// matchedRedirect returns the redirect URI of an authorization request: the
// registered or loopback-matched URI it names, or, when it names none, the
// only URI the client has registered.
func matchedRedirect(registered []string, req oauth.AuthorizeRequest) (string, bool) {
	if !req.RedirectURIGiven {
		if len(registered) == 1 {
			return registered[0], true
		}
		return "", false
	}
	return oauth.MatchRedirect(registered, req.RedirectURI)
}

// writeClientError answers a client that cannot be used with an error page.
func (a *api) writeClientError(w http.ResponseWriter, clientID string, err error) {
	var docErr *documentError
	switch {
	case errors.Is(err, errClientUnknown):
		msg := "This client is not known to this broker."
		if strings.HasPrefix(clientID, clientIDPrefix) {
			msg = "This client's registration is no longer known to this broker: clear the sign-in in your MCP client (in Claude Code: `claude mcp logout <name>`, or Clear authentication under /mcp) and sign in again."
		}
		a.writeErrorPage(w, http.StatusBadRequest, msg)
	case errors.Is(err, errClientBusy):
		a.writeErrorPage(w, http.StatusServiceUnavailable, msgBusy)
	case errors.As(err, &docErr):
		a.writeErrorPage(w, http.StatusBadRequest, docErr.Error())
	default:
		a.s.log.Error("oauth client lookup failed", "client_id", clientID, "err", err)
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
	}
}

// writeAuthorizeError answers an error of step 3: a 302 to a loopback
// redirect URI, and for any other the error page with a link to the same
// response, because nothing yet shows the address deserves an automatic
// redirect.
func (a *api) writeAuthorizeError(w http.ResponseWriter, client oauthClient, redirect, state string, e *oauth.Error) {
	target, err := a.s.errorResponseURL(redirect, state, e)
	if err != nil {
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
		return
	}
	host, loopback := redirectHost(redirect)
	if loopback {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return
	}
	a.writePage(w, http.StatusBadRequest, oauth.PageError, oauth.PageData{
		Message:    "The sign-in request was refused: " + e.Description + ".",
		ClientName: client.Name, DocumentHost: client.DocumentHost,
		RedirectURI: redirect, RedirectHost: host, Link: target,
	})
}

// pendingCookie returns the cookie that binds the pending authorization to
// the browser that started it.
func (s *Service) pendingCookie(p pendingAuth) *http.Cookie {
	return &http.Cookie{
		Name: cookiePrefix + p.ID, Value: p.Binding, Path: s.publicPath() + "/oauth/",
		MaxAge: cookieMaxAge, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"),
	}
}

// formRequest reads the form of a page POST. It refuses a request the page
// itself cannot have made: another content type, a cross-site one, a body
// that does not parse.
func (a *api) formRequest(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if !a.allowOAuthMethod(w, r, http.MethodPost) {
		return nil, false
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		a.writeErrorPage(w, http.StatusForbidden, msgForeign)
		return nil, false
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != formContentType {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return nil, false
	}
	body, err := a.readBody(w, r, openBodyLimit)
	if err != nil {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return nil, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return nil, false
	}
	return form, true
}

// formEntry finds the pending authorization a form post is for: the cookie
// of the browser and the CSRF field have to match the entry. It answers the
// error page itself when they do not.
func (a *api) formEntry(w http.ResponseWriter, r *http.Request, form url.Values) (pendingAuth, bool) {
	id := form.Get("p")
	cookie, err := r.Cookie(cookiePrefix + id)
	if err != nil {
		a.writeErrorPage(w, http.StatusForbidden, msgForeign)
		return pendingAuth{}, false
	}
	return a.entryOr(w, id, cookie.Value, form.Get("csrf"), true)
}

// pageEntry finds the pending authorization a page load is for: the cookie
// of the browser has to match, and the page names the entry in the query.
func (a *api) pageEntry(w http.ResponseWriter, r *http.Request) (pendingAuth, bool) {
	id := r.URL.Query().Get("p")
	cookie, err := r.Cookie(cookiePrefix + id)
	if err != nil {
		a.writeErrorPage(w, http.StatusForbidden, msgForeign)
		return pendingAuth{}, false
	}
	return a.entryOr(w, id, cookie.Value, "", false)
}

func (a *api) entryOr(w http.ResponseWriter, id, binding, csrf string, check bool) (pendingAuth, bool) {
	p, res := a.s.pending.lookup(id, binding, csrf, check, a.s.now())
	switch res {
	case pendingFound:
		return p, true
	case pendingExpired:
		a.writeErrorPage(w, http.StatusBadRequest, msgExpired)
	default:
		a.writeErrorPage(w, http.StatusForbidden, msgForeign)
	}
	return pendingAuth{}, false
}

// seeOther answers a form post with a 303 to a path of this broker.
func seeOther(w http.ResponseWriter, location string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

// serveAuthorizeCancel answers POST /oauth/authorize/cancel: the user gives
// up. The entry becomes cancelled and the browser goes to the return page.
func (a *api) serveAuthorizeCancel(w http.ResponseWriter, r *http.Request) {
	form, ok := a.formRequest(w, r)
	if !ok {
		return
	}
	p, ok := a.formEntry(w, r, form)
	if !ok {
		return
	}
	s := a.s
	if s.pending.cancel(p.ID, s.now()) {
		seeOther(w, s.pagePath(wire.PathOAuthAuthorizeReturn, p.ID))
		return
	}
	seeOther(w, s.pagePath(wire.PathOAuthAuthorizeWait, p.ID))
}

// serveAuthorizeWait answers GET /oauth/authorize/wait: the page of the
// state the entry is in.
func (a *api) serveAuthorizeWait(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	p, ok := a.pageEntry(w, r)
	if !ok {
		return
	}
	s := a.s
	d := s.pageData(p)
	switch p.Status {
	case statusChoose:
		_, d.GitHub = s.provider.(identity.DeviceFlow)
		d.ReadOrg = d.GitHub && len(s.cfg.GitHubAllowedOrgs) > 0
		a.writePage(w, http.StatusOK, oauth.PageChoose, d)
	case statusDevice:
		d.UserCode, d.VerificationURI = p.Device.UserCode, p.Device.VerificationURI
		d.Interval = max(int(p.Device.Interval/time.Second), 1)
		a.writePage(w, http.StatusOK, oauth.PageWait, d)
	case statusApproved:
		target, err := oauth.AppendQuery(p.RedirectURI, url.Values{
			"code": {p.Code}, "state": stateValues(p.State), "iss": {s.cfg.PublicURL},
		})
		if err != nil {
			a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
			return
		}
		d.Login, d.Target = p.Login, target
		a.writePage(w, http.StatusOK, oauth.PageDone, d)
	case statusUsed:
		a.writePage(w, http.StatusOK, oauth.PageUsed, d)
	case statusDenied:
		a.writePage(w, http.StatusOK, oauth.PageDenied, d)
	case statusFailed:
		a.writePage(w, http.StatusOK, oauth.PageFailed, d)
	case statusCancelled:
		seeOther(w, s.pagePath(wire.PathOAuthAuthorizeReturn, p.ID))
	default:
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
	}
}

// stateValues returns the values of the state parameter: none for an empty
// state, which the client did not send.
func stateValues(state string) []string {
	if state == "" {
		return nil
	}
	return []string{state}
}

// serveAuthorizeReturn answers GET /oauth/authorize/return: a cancelled
// sign-in sends the browser to the client's redirect URI with access_denied.
func (a *api) serveAuthorizeReturn(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	p, ok := a.pageEntry(w, r)
	if !ok {
		return
	}
	s := a.s
	if p.Status != statusCancelled {
		seeOther(w, s.pagePath(wire.PathOAuthAuthorizeWait, p.ID))
		return
	}
	target, err := s.errorResponseURL(p.RedirectURI, p.State, oauth.NewError(oauth.CodeAccessDenied, "the sign-in was cancelled"))
	if err != nil {
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
		return
	}
	d := s.pageData(p)
	d.Target = target
	a.writePage(w, http.StatusOK, oauth.PageReturn, d)
}
