package broker

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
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
	// formBodyLimit is the longest body of a page form: a token of up to 4096
	// bytes and the three fields around it.
	formBodyLimit = 8 << 10
	// devicePollTimeout bounds one poll of the device flow, which runs on a
	// context a closed tab does not cancel.
	devicePollTimeout = 30 * time.Second
	// pasteFailureLimit is how many failed token pastes end a pending
	// authorization. The broker as a whole takes pasteBrokerLimit a minute.
	pasteFailureLimit = 5
	pasteBrokerLimit  = 30
	pasteBrokerWindow = time.Minute
	// codePrefix starts every authorization code, codeBytes is the number of
	// random bytes after it and codeLife how long a code is good.
	codePrefix = "pbac_"
	codeBytes  = 32
	codeLife   = 5 * time.Minute
)

// The methods a code records: how its sign-in was proved.
const (
	methodGitHub = "github"
	methodOIDC   = "oidc"
	methodToken  = "token"
)

// Fixed notices of the choose and wait pages.
const (
	noticeStartsBusy   = "Too many sign-ins are starting: try again in a minute."
	noticeGitHubDown   = "GitHub could not be reached: try again."
	noticeGitHubRetry  = "GitHub could not be reached: trying again."
	noticeCodeGone     = "The GitHub code expired or was refused: start again."
	noticeNoGitHub     = "This broker has no GitHub sign-in."
	noticeBadToken     = "That token does not work on this broker."
	noticeNoToken      = "Paste a token first."
	noticePasteBusy    = "Too many failed tries on this broker: try again in a minute."
	noticeCouldNotSign = "The sign-in could not be completed: try again."
)

// Fixed texts of the error pages.
const (
	msgForeign  = "This sign-in was started in another browser or has expired: start again from your MCP client."
	msgExpired  = "This sign-in has expired: start again from your MCP client."
	msgRequest  = "This request could not be used."
	msgBusy     = "The broker is busy: try again in a minute."
	msgInternal = "The broker could not complete the request: try again."
)

// descStartsBusy is the description of the temporarily_unavailable error
// response of an authorization request the broker cannot take now.
const descStartsBusy = "the broker is busy: try again in a minute"

// writePage writes an HTML page with the headers every page has.
func (a *api) writePage(w http.ResponseWriter, status int, page oauth.Page, d oauth.PageData) {
	body, err := oauth.Render(page, d)
	if err != nil {
		a.s.log.Error("oauth page failed", "page", string(page), "err", err)
		status, body = http.StatusInternalServerError, []byte("the page could not be rendered\n")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		oauth.SetPageHeadersFor(w.Header(), d.FormTarget)
	}
	a.writeReply(w, status, body)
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

// isGitHub reports whether the broker runs the GitHub provider: the GitHub
// sign-in of the facade is for it alone, whatever other provider offers a
// device flow.
func (s *Service) isGitHub() bool { return s.provider.Name() == identity.ProviderGitHub }

// choosePageData returns the data of the choose page: the GitHub form only
// on a GitHub broker, and the read:org line only with an allowed org.
func (s *Service) choosePageData(p pendingAuth) oauth.PageData {
	d := s.pageData(p)
	_, device := identity.DeviceFlowOf(s.provider)
	d.GitHub = device && s.isGitHub()
	d.ReadOrg = d.GitHub && len(s.cfg.GitHubAllowedOrgs) > 0
	if _, ok := identity.CodeFlowOf(s.provider); ok {
		d.OIDC, d.IssuerHost, d.FormTarget = true, s.oidc.host, s.oidc.authOrigin
		d.Scopes, d.Recheck = s.oidcScopes(), s.oidcRecheckText()
	}
	return d
}

// oidcScopes returns the scopes the broker asks the issuer for, which the
// choose page names, separated by spaces.
func (s *Service) oidcScopes() string {
	if sp, ok := s.provider.(interface{ Scopes() []string }); ok {
		return strings.Join(sp.Scopes(), " ")
	}
	return strings.Join(append([]string{"openid"}, s.cfg.OIDCScopeList()...), " ")
}

// oidcRecheckText returns how often the broker re-checks an account of the
// issuer, for the choose page, and "" when it keeps no token to do so.
func (s *Service) oidcRecheckText() string {
	if !s.cfg.OIDCRecheckOn() {
		return ""
	}
	return durationText(cmp.Or(s.cfg.OIDCRecheck, DefaultOIDCRecheck))
}

// durationText writes d the way a person says it: "1 hour", "30 minutes".
func durationText(d time.Duration) string {
	unit := func(n int64, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return strconv.FormatInt(n, 10) + " " + name + "s"
	}
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return unit(int64(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return unit(int64(d/time.Minute), "minute")
	case d >= time.Second:
		return unit(int64(d.Round(time.Second)/time.Second), "second")
	}
	return d.String()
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
			e = oauth.NewError(oauth.CodeTemporarilyUnavailable, descStartsBusy)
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
			e = oauth.NewError(oauth.CodeTemporarilyUnavailable, descStartsBusy)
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
	a.writePage(w, http.StatusOK, oauth.PageChoose, s.choosePageData(p))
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
		noStore(w.Header())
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
	if !isForm(r) {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return nil, false
	}
	form, err := a.readForm(w, r)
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
	return a.lookupEntry(w, id, cookie.Value, form.Get("csrf"), true)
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
	return a.lookupEntry(w, id, cookie.Value, "", false)
}

// lookupEntry looks up the pending authorization id for the browser whose
// cookie holds binding, and, when check is set, for a form whose CSRF field
// is csrf. It answers the error page itself when the entry is not found for
// them: expired, or foreign (unknown, another browser's, a wrong CSRF field).
func (a *api) lookupEntry(w http.ResponseWriter, id, binding, csrf string, check bool) (pendingAuth, bool) {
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
	noStore(w.Header())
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
	if p.Status == statusDevice {
		// Polls once when none is in flight, then shows what that came to.
		s.pollDevice(r, p)
		if p, ok = s.pending.snapshot(p.ID, s.now()); !ok {
			a.writeErrorPage(w, http.StatusBadRequest, msgExpired)
			return
		}
	}
	d := s.pageData(p)
	switch p.Status {
	case statusChoose:
		a.writePage(w, http.StatusOK, oauth.PageChoose, s.choosePageData(p))
	case statusUpstream:
		// The user came back without finishing at the issuer. The entry stays
		// as it is, so a sign-in still under way can end.
		if p.Notice == "" {
			p.Notice = "The sign-in at " + s.oidc.host + " did not finish: try again."
		}
		a.writePage(w, http.StatusOK, oauth.PageChoose, s.choosePageData(p))
	case statusDevice:
		d.UserCode, d.VerificationURI = p.Device.UserCode, p.Device.VerificationURI
		d.Interval = max(int(p.Device.Interval/time.Second), 1)
		a.writePage(w, http.StatusOK, oauth.PageWait, d)
	case statusApproved:
		target, err := oauth.AppendQuery(p.RedirectURI, url.Values{
			oauth.ParamCode: {p.Code}, oauth.ParamState: stateValues(p.State), oauth.ParamIssuer: {s.cfg.PublicURL},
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
		if !s.isGitHub() {
			d.Message = "This account is not allowed on this broker."
		}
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

// newCode makes an authorization code for the pending authorization p and the
// row that stores it: "pbac_" and 32 random bytes in unpadded base64url, and
// the hash of it. The login, provider and subject are filled in by the store.
func (s *Service) newCode(p pendingAuth, method, parent string) (string, store.Code, error) {
	plain, err := randomID(codePrefix, codeBytes)
	if err != nil {
		return "", store.Code{}, err
	}
	return plain, store.Code{
		Hash: identity.HashToken(plain), ClientID: p.ClientID, ClientName: p.ClientName,
		RedirectURI: p.RedirectURI, Challenge: p.Challenge, Resource: p.Resource, Scope: p.Scope,
		Parent: parent, Method: method, Expires: s.now().Add(codeLife),
	}, nil
}

// dropCode deletes a code row whose sign-in has nowhere to go.
func (s *Service) dropCode(hash string) {
	if _, err := s.store.DeleteCode(hash); err != nil {
		s.log.Error("oauth code could not be deleted", "err", err)
	}
}

// serveAuthorizeGitHub answers POST /oauth/authorize/github: the user chose
// the GitHub sign-in. It starts the device flow and answers a 303 to the wait
// page, which shows the code. A start that fails leaves the entry in choose
// with a notice.
func (a *api) serveAuthorizeGitHub(w http.ResponseWriter, r *http.Request) {
	form, ok := a.formRequest(w, r)
	if !ok {
		return
	}
	p, ok := a.formEntry(w, r, form)
	if !ok {
		return
	}
	s := a.s
	// A device flow of another provider is no GitHub sign-in: a hand-made
	// POST must not start it under GitHub's wording.
	if _, device := identity.DeviceFlowOf(s.provider); device && !s.isGitHub() {
		a.writeErrorPage(w, http.StatusBadRequest, noticeNoGitHub)
		return
	}
	wait := s.pagePath(wire.PathOAuthAuthorizeWait, p.ID)
	if p.Status != statusChoose {
		seeOther(w, wait)
		return
	}
	// Nothing is held while GitHub is asked.
	start, err := s.DeviceStart(r.Context())
	switch {
	case wire.IsCode(err, wire.CodeUnsupported):
		s.pending.setNotice(p.ID, s.now(), noticeNoGitHub)
	case wire.IsCode(err, wire.CodeRateLimited):
		s.pending.setNotice(p.ID, s.now(), noticeStartsBusy)
	case err != nil:
		s.log.Warn("oauth device start failed", "err", err)
		s.pending.setNotice(p.ID, s.now(), noticeGitHubDown)
	default:
		now := s.now()
		s.pending.startDevice(p.ID, now, pendingDevice{
			Handle: start.Handle, UserCode: start.UserCode, VerificationURI: start.VerificationURI,
			Interval: time.Duration(start.Interval) * time.Second,
			Expires:  now.Add(time.Duration(start.ExpiresIn) * time.Second),
		})
	}
	seeOther(w, wait)
}

// serveAuthorizeOIDC answers POST /oauth/authorize/oidc: the user chose the
// sign-in at the issuer. Nothing starts here: the 303 goes to the page that
// does, which is a GET that sets a cookie and redirects, so the form post
// itself stays same-origin.
func (a *api) serveAuthorizeOIDC(w http.ResponseWriter, r *http.Request) {
	form, ok := a.formRequest(w, r)
	if !ok {
		return
	}
	p, ok := a.formEntry(w, r, form)
	if !ok {
		return
	}
	s := a.s
	if _, ok := identity.CodeFlowOf(s.provider); !ok {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return
	}
	if !choosing(p.Status) {
		seeOther(w, s.pagePath(wire.PathOAuthAuthorizeWait, p.ID))
		return
	}
	seeOther(w, s.pagePath(wire.PathOAuthAuthorizeOIDCGo, p.ID))
}

// serveAuthorizeOIDCGo answers GET /oauth/authorize/oidc/go: it creates the
// sign-in at the issuer for the entry, moves the entry to upstream bound to it
// (a second start replaces the sign-in, so an older callback finds the entry
// moved on) and sends the browser to the issuer.
func (a *api) serveAuthorizeOIDCGo(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	p, ok := a.pageEntry(w, r)
	if !ok {
		return
	}
	s := a.s
	if _, ok := identity.CodeFlowOf(s.provider); !ok {
		a.writeErrorPage(w, http.StatusBadRequest, msgRequest)
		return
	}
	if !choosing(p.Status) {
		seeOther(w, s.pagePath(wire.PathOAuthAuthorizeWait, p.ID))
		return
	}
	a.beginUpstream(w, upstreamFacade, p.ID, func(rec upstreamRecord) bool {
		return s.pending.startUpstream(p.ID, rec.ID, s.now())
	})
}

// pollDevice polls the device flow of p once, unless a poll of it is in
// flight, and applies what it found to the entry: approved (the login is
// recorded with the code of the sign-in), denied, back to choose when GitHub
// no longer knows the code, or a notice when GitHub could not be reached.
//
// The poll runs on a context a closed tab does not cancel, with no hold held,
// and the provider throttles it, so reloads of the page cannot make the
// broker ask GitHub more often than GitHub's interval.
func (s *Service) pollDevice(r *http.Request, p pendingAuth) {
	flow, ok := identity.DeviceFlowOf(s.provider)
	if !ok {
		return
	}
	handle, ok := s.pending.beginPoll(p.ID, s.now())
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), devicePollTimeout)
	defer cancel()
	id, pending, err := flow.Poll(ctx, handle)

	finish := func(apply func(e *pendingAuth)) bool { return s.pending.endPoll(p.ID, handle, s.now(), apply) }
	switch {
	case errors.Is(err, identity.ErrUnknownHandle):
		finish(func(e *pendingAuth) {
			e.Status, e.Device, e.Notice = statusChoose, pendingDevice{}, noticeCodeGone
		})
	case errors.Is(err, identity.ErrNotAllowed):
		s.logNotAllowed(err)
		finish(func(e *pendingAuth) { e.Status, e.Device, e.Notice = statusDenied, pendingDevice{}, "" })
	case err != nil:
		s.log.Warn("oauth device poll failed", "err", err)
		finish(func(e *pendingAuth) { e.Notice = noticeGitHubRetry })
	case pending:
		finish(func(e *pendingAuth) { e.Notice = "" })
	default:
		s.completeSignIn(p, id, methodGitHub, finish)
	}
}

// completeSignIn records the login the provider admitted together with the
// code of the sign-in (made with method), and moves the entry to approved.
// finish applies a transition to the entry while it is still the one the
// sign-in began on. The login was approved even if the entry is gone by now:
// it is recorded, and the code is deleted again. admit takes the write side of
// the hand-over lock and waits for every hold, so no map mutex is held across
// it: the entry is changed only afterwards, under its own mutex. It reports
// whether the entry took the outcome.
func (s *Service) completeSignIn(p pendingAuth, id identity.Identity, method string, finish func(func(*pendingAuth)) bool) bool {
	failed := func(err error) bool {
		s.log.Error("oauth sign-in could not be recorded", "err", err)
		return finish(func(e *pendingAuth) { e.Status, e.Device, e.Notice = statusChoose, pendingDevice{}, noticeCouldNotSign })
	}
	plain, row, err := s.newCode(p, method, "")
	if err != nil {
		return failed(err)
	}
	adm, err := s.admit(id, &row)
	if errors.Is(err, store.ErrNameHeld) {
		// Another account of the issuer holds the name: the same refusal as a
		// policy deny. The code was never recorded.
		return finish(func(e *pendingAuth) { e.Status, e.Device, e.Notice = statusDenied, pendingDevice{}, "" })
	}
	if err != nil {
		return failed(err)
	}
	s.recordLogin(adm.Identity)
	if !finish(func(e *pendingAuth) { markApproved(e, adm.Identity.Login, plain, adm.Code.Expires) }) {
		s.dropCode(row.Hash)
		return false
	}
	return true
}

// serveAuthorizeToken answers POST /oauth/authorize/token: the user pastes a
// peerbus login token instead of signing in with GitHub. The token is looked
// up among login tokens only, the caller is held, and the code is issued for
// the identity behind the token, which it keeps as the parent of the grant.
// The token is never echoed, logged or kept.
func (a *api) serveAuthorizeToken(w http.ResponseWriter, r *http.Request) {
	form, ok := a.formRequest(w, r)
	if !ok {
		return
	}
	p, ok := a.formEntry(w, r, form)
	if !ok {
		return
	}
	s := a.s
	wait := s.pagePath(wire.PathOAuthAuthorizeWait, p.ID)
	if !choosing(p.Status) {
		seeOther(w, wait)
		return
	}
	token := strings.TrimSpace(form.Get("token"))
	if token == "" {
		s.pending.setNotice(p.ID, s.now(), noticeNoToken)
		seeOther(w, wait)
		return
	}
	// The entry checks at most pasteFailureLimit tokens, those in flight
	// counted: pastes sent at once wait for none of the others and would all
	// pass the status check above.
	if !s.pending.startPaste(p.ID, s.now()) {
		seeOther(w, wait)
		return
	}
	// A refused paste costs the broker-wide budget, a good one gives it back,
	// so the budget bounds how fast tokens can be tried, not how many users
	// sign in. An empty budget answers without looking at the token.
	if ok, _ := s.pasteFailures.take(s.now()); !ok {
		s.pending.pasteDone(p.ID, s.now())
		s.pending.setNotice(p.ID, s.now(), noticePasteBusy)
		seeOther(w, wait)
		return
	}
	pasted := s.issuePastedCode(p, token)
	switch pasted.outcome {
	case pasteIssued:
		s.pasteFailures.refund()
		if !s.pending.approve(p.ID, s.now(), pasted.login, pasted.plain, pasted.row.Expires) {
			s.dropCode(pasted.row.Hash)
		}
		s.pending.pasteDone(p.ID, s.now())
	case pasteRefused:
		// The token was checked: the budget keeps the cost even when the
		// entry left choose meanwhile and does not count the failure.
		s.pending.pasteFailed(p.ID, s.now(), noticeBadToken)
	default:
		s.pasteFailures.refund()
		s.pending.pasteDone(p.ID, s.now())
		s.pending.setNotice(p.ID, s.now(), noticeCouldNotSign)
	}
	seeOther(w, wait)
}

// pasteOutcome is what came of a pasted token.
type pasteOutcome int

// The outcomes of issuePastedCode.
const (
	// pasteIssued: the token works and the code was stored.
	pasteIssued pasteOutcome = iota
	// pasteRefused: the token does not work on this broker.
	pasteRefused
	// pasteError: the broker failed; the token was not judged.
	pasteError
)

// pastedCode is the result of issuePastedCode: the outcome and, when the code
// was issued, the login it was issued to, the code and its stored row.
type pastedCode struct {
	outcome pasteOutcome
	login   string
	plain   string
	row     store.Code
}

// issuePastedCode turns a pasted token into a code for p: it finds the login
// token, holds its caller and stores the code, for the identity the token
// belongs to, in one store call under the hold.
func (s *Service) issuePastedCode(p pendingAuth, token string) pastedCode {
	caller, err := s.authenticate(identity.HashToken(token))
	if err != nil {
		if wire.IsCode(err, wire.CodeUnauthorized, wire.CodeForbidden) {
			return pastedCode{outcome: pasteRefused}
		}
		s.log.Error("oauth token paste could not be checked", "err", err)
		return pastedCode{outcome: pasteError}
	}
	plain, row, err := s.newCode(p, methodToken, caller.TokenHash)
	if err != nil {
		s.log.Error("oauth code could not be made", "err", err)
		return pastedCode{outcome: pasteError}
	}
	release, err := s.hold(caller)
	if err != nil {
		if wire.IsCode(err, wire.CodeUnauthorized, wire.CodeForbidden) {
			return pastedCode{outcome: pasteRefused}
		}
		s.log.Error("oauth token paste could not be checked", "err", err)
		return pastedCode{outcome: pasteError}
	}
	defer release()
	stored, err := s.store.IssueCode(caller.Login, row)
	switch {
	case errors.Is(err, store.ErrUnknownIdentity):
		return pastedCode{outcome: pasteRefused}
	case err != nil:
		s.log.Error("oauth code could not be stored", "err", err)
		return pastedCode{outcome: pasteError}
	}
	return pastedCode{outcome: pasteIssued, login: stored.Login, plain: plain, row: stored}
}
