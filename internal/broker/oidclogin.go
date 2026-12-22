package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oidc"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// browserPendingLife is how long a browser login waits for the user to
	// sign in at the issuer, browserApprovedLife how long an approved one waits
	// for the client to finish it, and browserMaxLife the longest an entry
	// lives from its start.
	browserPendingLife  = 10 * time.Minute
	browserApprovedLife = 5 * time.Minute
	browserMaxLife      = 15 * time.Minute
	// maxBrowserLogins and maxUpstreams cap the two maps.
	maxBrowserLogins = 1000
	maxUpstreams     = 1000
	// browserHandleBytes is the number of random bytes of a browser login's
	// handle, browserCodePrefix starts its one-time code and browserCodeBytes
	// is the number of random bytes after it.
	browserHandleBytes = 16
	browserCodePrefix  = "pbbc_"
	browserCodeBytes   = 32
	// upstreamLife is how long a sign-in at the issuer lives.
	upstreamLife = 10 * time.Minute
	// upstreamIDBytes, upstreamSecretBytes and upstreamValueBytes are the
	// random bytes of a sign-in's id, state secret and each of its other
	// secrets (the cookie binding, the nonce and the PKCE verifier).
	upstreamIDBytes     = 16
	upstreamSecretBytes = 32
	upstreamValueBytes  = 32
	// upstreamStartLimit and upstreamStartWindow bound the sign-ins at the
	// issuer the broker starts, over all callers.
	upstreamStartLimit  = 60
	upstreamStartWindow = time.Minute
	// upstreamCookiePrefix starts the name of the cookie that binds a sign-in
	// at the issuer to its browser, which ends in the id of the sign-in.
	upstreamCookiePrefix = "peerbus_oidc_"
	// exchangeBound bounds the code exchange of a callback, which runs on a
	// context a closed tab does not cancel.
	exchangeBound = 30 * time.Second
	// maxLoopbackRedirect is the longest loopback address a client may name,
	// and the bounds of its state.
	maxLoopbackRedirect = 256
	minBrowserState     = 16
	maxBrowserState     = 256
	// maxCallbackCode is the longest authorization code a callback takes.
	maxCallbackCode = 4096
)

// Fixed texts of the pages of the browser login.
const (
	msgUpstreamForeign = "This sign-in was started in another browser or has expired: start again."
	msgBrowserGone     = "This sign-in has expired or was used already: run peerbus login --browser again."
	msgBrowserNotUsed  = "This sign-in could not be used: run peerbus login --browser again."
)

var (
	errBrowserFull  = errors.New("broker: too many pending browser logins")
	errUpstreamFull = errors.New("broker: too many sign-ins at the issuer")
)

// browserStatus is where a browser login of the CLI stands.
type browserStatus int

const (
	// browserWaiting: the user has not finished the sign-in at the issuer.
	browserWaiting browserStatus = iota
	// browserApproved: the issuer admitted the user and the client may finish
	// the login with the one-time code.
	browserApproved
	// browserDenied: the policy refused the account, or the user cancelled.
	browserDenied
)

// browserLogin is one browser login of the CLI: the loopback address, state
// and PKCE challenge the client gave, and, once approved, the identity the
// issuer admitted and the hash of the one-time code that releases it. Nothing
// of it is recorded in the store until the client finishes the login.
type browserLogin struct {
	Handle      string
	RedirectURI string
	State       string
	Challenge   string
	Status      browserStatus
	Identity    identity.Identity
	CodeHash    string
	Created     time.Time
	Expires     time.Time
}

// browserMap holds the browser logins of the CLI, under one mutex: every
// transition is made while it is held. The mutex is never held across a call
// to the issuer or to Service.admit.
type browserMap struct {
	mu      sync.Mutex
	entries map[string]*browserLogin
}

// create adds a waiting browser login and returns its handle. Expired entries
// go first, and a map that is still full refuses with errBrowserFull.
func (m *browserMap) create(now time.Time, req wire.BrowserStartRequest) (string, error) {
	handle, err := randomID("", browserHandleBytes)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
	if len(m.entries) >= maxBrowserLogins {
		return "", errBrowserFull
	}
	if m.entries == nil {
		m.entries = make(map[string]*browserLogin)
	}
	m.entries[handle] = &browserLogin{
		Handle: handle, RedirectURI: strings.Clone(req.RedirectURI), State: strings.Clone(req.State),
		Challenge: strings.Clone(req.CodeChallenge), Created: now, Expires: now.Add(browserPendingLife),
	}
	return handle, nil
}

// live returns the entry handle while it exists and has not expired. The
// caller holds the mutex.
func (m *browserMap) live(handle string, now time.Time) (*browserLogin, bool) {
	p, ok := m.entries[handle]
	if !ok || !now.Before(p.Expires) {
		return nil, false
	}
	return p, true
}

// waiting reports whether the browser login handle waits for its sign-in.
func (m *browserMap) waiting(handle string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.live(handle, now)
	return ok && p.Status == browserWaiting
}

// loopback is the address a finished sign-in sends the browser to.
type loopback struct{ redirectURI, state string }

// approve moves a waiting entry to approved with the identity the issuer
// admitted and the hash of its one-time code. The entry then lives
// browserApprovedLife more, never past browserMaxLife from its start. It
// returns the loopback address of the client, and false when the entry is
// gone or no longer waits.
func (m *browserMap) approve(handle string, now time.Time, id identity.Identity, codeHash string) (loopback, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.live(handle, now)
	if !ok || p.Status != browserWaiting {
		return loopback{}, false
	}
	p.Status, p.Identity, p.CodeHash = browserApproved, id, codeHash
	p.Expires = now.Add(browserApprovedLife)
	if latest := p.Created.Add(browserMaxLife); p.Expires.After(latest) {
		p.Expires = latest
	}
	return loopback{p.RedirectURI, p.State}, true
}

// deny moves a waiting entry to denied and returns the loopback address of
// the client. The entry stays until the client asks about it or it expires.
func (m *browserMap) deny(handle string, now time.Time) (loopback, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.live(handle, now)
	if !ok || p.Status != browserWaiting {
		return loopback{}, false
	}
	p.Status = browserDenied
	return loopback{p.RedirectURI, p.State}, true
}

// fail removes a waiting entry whose sign-in failed and returns the loopback
// address of the client.
func (m *browserMap) fail(handle string, now time.Time) (loopback, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.live(handle, now)
	if !ok || p.Status != browserWaiting {
		return loopback{}, false
	}
	delete(m.entries, handle)
	return loopback{p.RedirectURI, p.State}, true
}

// finishOutcome is what asking to finish a browser login came to.
type finishOutcome int

const (
	// finishUnknown: no such entry, a wrong code, or a verifier that is not
	// the client's.
	finishUnknown finishOutcome = iota
	// finishPending: the user has not finished at the issuer.
	finishPending
	// finishDenied: the account was refused.
	finishDenied
	// finishDone: the entry is released, with its identity.
	finishDone
)

// finish answers auth/browser/finish for an entry. An approved entry is
// released only to the one who holds both the one-time code, which went
// through the browser, and the verifier of the challenge the login started
// with, which never did. A right code with a wrong verifier means the code
// went somewhere else: the entry is removed, and so is the identity in it. A
// wrong code changes nothing, as the code cannot be guessed. The comparisons
// take constant time.
func (m *browserMap) finish(req wire.BrowserFinishRequest, now time.Time) (finishOutcome, identity.Identity) {
	codeHash := identity.HashToken(req.Code)
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.live(req.Handle, now)
	if !ok {
		return finishUnknown, identity.Identity{}
	}
	switch p.Status {
	case browserWaiting:
		return finishPending, identity.Identity{}
	case browserDenied:
		delete(m.entries, req.Handle)
		return finishDenied, identity.Identity{}
	}
	if !equalSecret(p.CodeHash, codeHash) {
		return finishUnknown, identity.Identity{}
	}
	delete(m.entries, req.Handle)
	if !oauth.ValidPKCE(req.CodeVerifier) || !equalSecret(p.Challenge, oauth.S256(req.CodeVerifier)) {
		return finishUnknown, identity.Identity{}
	}
	return finishDone, p.Identity
}

// sweep drops the expired entries.
func (m *browserMap) sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
}

func (m *browserMap) sweepLocked(now time.Time) {
	for h, p := range m.entries {
		if !now.Before(p.Expires) {
			delete(m.entries, h)
		}
	}
}

// upstreamKind says what a sign-in at the issuer is for.
type upstreamKind int

// The targets of a sign-in at the issuer.
const (
	// upstreamCLI: a browser login of the CLI, whose Target is its handle.
	upstreamCLI upstreamKind = iota
	// upstreamFacade: the sign-in of a pending authorization of the OAuth
	// facade, whose Target is its id.
	upstreamFacade
)

// upstreamRecord is one sign-in at the issuer: the secrets of its
// authorization request and the target it ends in. The state sent to the
// issuer is "<ID>.<Secret>", the browser holds Binding in a cookie, and
// Nonce and Verifier never leave the broker but as the nonce parameter and
// the S256 challenge. A record is removed the first time a callback proves
// the state and the cookie, so it serves one callback.
type upstreamRecord struct {
	ID       string
	Secret   string
	Binding  string
	Nonce    string
	Verifier string
	Kind     upstreamKind
	Target   string
	Expires  time.Time
}

// upstreamMap holds the sign-ins at the issuer, under one mutex.
type upstreamMap struct {
	mu      sync.Mutex
	entries map[string]*upstreamRecord
}

// create adds a sign-in with fresh secrets and returns a copy of it. Expired
// records go first, and a map that is still full refuses with
// errUpstreamFull.
func (m *upstreamMap) create(now time.Time, kind upstreamKind, target string) (upstreamRecord, error) {
	rec := &upstreamRecord{Kind: kind, Target: target, Expires: now.Add(upstreamLife)}
	for _, f := range []struct {
		dst *string
		n   int
	}{
		{&rec.ID, upstreamIDBytes},
		{&rec.Secret, upstreamSecretBytes},
		{&rec.Binding, upstreamValueBytes},
		{&rec.Nonce, upstreamValueBytes},
		{&rec.Verifier, upstreamValueBytes},
	} {
		v, err := randomID("", f.n)
		if err != nil {
			return upstreamRecord{}, err
		}
		*f.dst = v
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
	if len(m.entries) >= maxUpstreams {
		return upstreamRecord{}, errUpstreamFull
	}
	if m.entries == nil {
		m.entries = make(map[string]*upstreamRecord)
	}
	m.entries[rec.ID] = rec
	return *rec, nil
}

// remove drops the record id, if there is one.
func (m *upstreamMap) remove(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, id)
}

// take removes and returns the record id when it exists, has not expired and
// both the state's secret and the browser's cookie value match, in constant
// time. Anything else changes nothing: a request that cannot prove the
// record must not be able to spend it.
func (m *upstreamMap) take(id, secret, binding string, now time.Time) (upstreamRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.entries[id]
	if !ok {
		return upstreamRecord{}, false
	}
	good := equalSecret(rec.Secret, secret)
	good = equalSecret(rec.Binding, binding) && good
	if !good {
		return upstreamRecord{}, false
	}
	delete(m.entries, id)
	if !now.Before(rec.Expires) {
		return upstreamRecord{}, false
	}
	return *rec, true
}

// sweep drops the expired records.
func (m *upstreamMap) sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
}

func (m *upstreamMap) sweepLocked(now time.Time) {
	for id, rec := range m.entries {
		if !now.Before(rec.Expires) {
			delete(m.entries, id)
		}
	}
}

// splitState splits the state of a callback into the id and the secret of a
// sign-in, and reports whether it has that form: both in unpadded base64url
// and of the sizes the broker makes them.
func splitState(state string) (id, secret string, ok bool) {
	id, secret, found := strings.Cut(state, ".")
	if !found || len(id) != base64.RawURLEncoding.EncodedLen(upstreamIDBytes) ||
		len(secret) != base64.RawURLEncoding.EncodedLen(upstreamSecretBytes) {
		return "", "", false
	}
	if !base64URL(id) || !base64URL(secret) {
		return "", "", false
	}
	return id, secret, true
}

// base64URL reports whether s holds only the characters of unpadded base64url.
func base64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// validLoopbackRedirect reports whether raw is the loopback address of a
// client: an http URL on 127.0.0.1, [::1] or localhost with an explicit valid
// port, no query, no fragment, no user info, printable ASCII only and at most
// maxLoopbackRedirect bytes. It is the only place a finished sign-in sends
// the browser to.
func validLoopbackRedirect(raw string) bool {
	if raw == "" || len(raw) > maxLoopbackRedirect || strings.ContainsAny(raw, "?#") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.ForceQuery {
		return false
	}
	return oauth.IsLoopbackHost(u.Hostname()) && oauth.ValidPort(u.Port())
}

// validBrowserState reports whether s is a state a client may give: 16 to 256
// characters of the unreserved set.
func validBrowserState(s string) bool {
	if len(s) < minBrowserState || len(s) > maxBrowserState {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}

// codeFlow returns the authorization code flow of the provider, or the error
// "unsupported" for a provider that has none.
func (s *Service) codeFlow() (identity.CodeFlow, error) {
	flow, ok := identity.CodeFlowOf(s.provider)
	if !ok {
		return nil, wire.Unsupported("this broker has no browser login")
	}
	return flow, nil
}

// BrowserStart begins a browser login of the CLI. It needs no token. The
// request names the loopback address the client listens on, its own state and
// the PKCE challenge of a verifier it keeps; the reply holds the address the
// user opens in a browser. Starts count against the same limit as device
// starts, over all callers.
func (s *Service) BrowserStart(req wire.BrowserStartRequest) (wire.BrowserStartReply, error) {
	if _, err := s.codeFlow(); err != nil {
		return wire.BrowserStartReply{}, err
	}
	switch {
	case !validLoopbackRedirect(req.RedirectURI):
		return wire.BrowserStartReply{}, wire.BadRequest("redirect_uri must be an http address on 127.0.0.1, [::1] " +
			"or localhost with a port, and no query or fragment")
	case !validBrowserState(req.State):
		return wire.BrowserStartReply{}, wire.BadRequest("state must be 16 to 256 characters of A-Z a-z 0-9 - . _ ~")
	case req.CodeChallengeMethod != oauth.MethodS256 || !oauth.ValidPKCE(req.CodeChallenge):
		return wire.BrowserStartReply{}, wire.BadRequest("the code challenge must be an S256 challenge")
	}
	if ok, retryAfter := s.deviceStarts.take(s.now()); !ok {
		return wire.BrowserStartReply{}, wire.RateLimited("too many logins are being started: try again later",
			ceilSeconds(retryAfter))
	}
	handle, err := s.browsers.create(s.now(), req)
	if errors.Is(err, errBrowserFull) {
		return wire.BrowserStartReply{}, wire.RateLimited("too many logins are waiting: try again later", 60)
	}
	if err != nil {
		return wire.BrowserStartReply{}, err
	}
	return wire.BrowserStartReply{
		Handle:    handle,
		URL:       strings.TrimSuffix(s.cfg.PublicURL, "/") + wire.PathOIDCLogin + "?b=" + url.QueryEscape(handle),
		ExpiresIn: int(browserPendingLife / time.Second),
	}, nil
}

// BrowserFinish completes a browser login of the CLI. It needs no token. While
// the user has not finished at the issuer the reply is "pending". Once the
// client presents the one-time code of the result page and the verifier of its
// challenge, the identity the issuer admitted is recorded with its token in
// one transaction (see admit, which also deals with a login that changed
// hands, and a name another account holds), and the reply carries the token.
func (s *Service) BrowserFinish(req wire.BrowserFinishRequest) (wire.DevicePollReply, error) {
	if _, err := s.codeFlow(); err != nil {
		return wire.DevicePollReply{}, err
	}
	outcome, id := s.browsers.finish(req, s.now())
	switch outcome {
	case finishPending:
		return wire.DevicePollReply{Status: wire.DeviceStatusPending}, nil
	case finishDenied:
		return wire.DevicePollReply{}, wire.NotAllowed("this login is not allowed on this broker")
	case finishUnknown:
		return wire.DevicePollReply{}, wire.UnknownHandle(
			"unknown handle or code: it was never issued, has expired, was refused or was used already")
	}
	adm, err := s.admit(id, nil)
	if errors.Is(err, store.ErrNameHeld) {
		return wire.DevicePollReply{}, wire.NotAllowed("this login is not allowed on this broker")
	}
	if err != nil {
		return wire.DevicePollReply{}, err
	}
	s.recordLogin(adm.Identity)
	return wire.DevicePollReply{
		Status:    wire.DeviceStatusOK,
		Token:     adm.Token,
		Login:     adm.Identity.Login,
		ExpiresAt: timeOrNil(adm.Row.Expires),
	}, nil
}

// addOIDCRoutes adds the pages of the browser login, while the provider has
// the authorization code flow. The broker sees request paths without the
// proxy's prefix.
func (a *api) addOIDCRoutes() {
	if _, ok := identity.CodeFlowOf(a.s.provider); !ok {
		return
	}
	a.routes[wire.PathOIDCLogin] = http.HandlerFunc(a.serveOIDCLogin)
	a.routes[wire.PathOIDCCallback] = http.HandlerFunc(a.serveOIDCCallback)
	if a.s.cfg.OAuthEnabled() {
		a.routes[wire.PathOAuthAuthorizeOIDC] = http.HandlerFunc(a.serveAuthorizeOIDC)
		a.routes[wire.PathOAuthAuthorizeOIDCGo] = http.HandlerFunc(a.serveAuthorizeOIDCGo)
	}
}

// upstreamCookie returns the cookie that binds a sign-in at the issuer to the
// browser that started it. It is Lax: the callback is a top-level navigation
// from the issuer, on which a Strict cookie is not sent.
func (s *Service) upstreamCookie(id, binding string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: upstreamCookiePrefix + id, Value: binding, Path: s.publicPath() + "/oidc/",
		MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"),
	}
}

// writeRedirect answers 302 to location with the headers of every page of the
// flow. The location may hold a state and a nonce: nothing logs it.
func writeRedirect(w http.ResponseWriter, location string) {
	oauth.SetPageHeaders(w.Header())
	w.Header().Del("Content-Type")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// beginUpstream creates a sign-in at the issuer for a target and answers the
// browser: the cookie that binds it and the redirect to the issuer. It writes
// the error page itself when it cannot. When bind is set it runs once the
// record exists, before anything is sent, and says whether the target still
// takes the sign-in: if not, the record is dropped and the page says the
// sign-in has expired.
func (a *api) beginUpstream(w http.ResponseWriter, kind upstreamKind, target string, bind func(upstreamRecord) bool) {
	s := a.s
	flow, err := s.codeFlow()
	if err != nil {
		a.writeErrorPage(w, http.StatusNotFound, msgRequest)
		return
	}
	if ok, _ := s.upstreamStarts.take(s.now()); !ok {
		a.writeErrorPage(w, http.StatusTooManyRequests, msgBusy)
		return
	}
	rec, err := s.upstream.create(s.now(), kind, target)
	switch {
	case errors.Is(err, errUpstreamFull):
		a.writeErrorPage(w, http.StatusTooManyRequests, msgBusy)
		return
	case err != nil:
		s.log.Error("oidc sign-in could not be started", "err", err)
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if bind != nil && !bind(rec) {
		s.upstream.remove(rec.ID)
		a.writeErrorPage(w, http.StatusBadRequest, msgExpired)
		return
	}
	location := flow.AuthURL(identity.CodeRequest{
		RedirectURI:   s.cfg.OIDCRedirectURL(),
		State:         rec.ID + "." + rec.Secret,
		Nonce:         rec.Nonce,
		CodeChallenge: oauth.S256(rec.Verifier),
	})
	if location == "" {
		s.log.Error("oidc sign-in could not be started: the provider built no authorization request")
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
		return
	}
	http.SetCookie(w, s.upstreamCookie(rec.ID, rec.Binding, int(upstreamLife/time.Second)))
	writeRedirect(w, location)
}

// serveOIDCLogin answers GET /oidc/login?b=<handle>: the browser of a browser
// login of the CLI goes to the issuer.
func (a *api) serveOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	handle := r.URL.Query().Get("b")
	if !a.s.browsers.waiting(handle, a.s.now()) {
		a.writeErrorPage(w, http.StatusBadRequest, msgBrowserGone)
		return
	}
	a.beginUpstream(w, upstreamCLI, handle, nil)
}

// serveOIDCCallback answers GET /oidc/callback, where the issuer sends the
// browser back. Its first step proves the sign-in: the state names a record,
// holds its secret, and the browser's cookie holds its binding. The record is
// then spent, whatever follows.
func (a *api) serveOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodGet) {
		return
	}
	s := a.s
	q := r.URL.Query()
	id, secret, ok := splitState(q.Get("state"))
	var cookie *http.Cookie
	if ok {
		var err error
		cookie, err = r.Cookie(upstreamCookiePrefix + id)
		ok = err == nil
	}
	var rec upstreamRecord
	if ok {
		rec, ok = s.upstream.take(id, secret, cookie.Value, s.now())
	}
	if !ok {
		a.writeErrorPage(w, http.StatusForbidden, msgUpstreamForeign)
		return
	}
	http.SetCookie(w, s.upstreamCookie(rec.ID, "", -1))

	outcome, user := s.callbackOutcome(r.Context(), q, rec)
	switch rec.Kind {
	case upstreamCLI:
		a.finishCLICallback(w, rec.Target, outcome, user)
	case upstreamFacade:
		a.finishFacadeCallback(w, rec, outcome, user)
	default:
		a.writeErrorPage(w, http.StatusBadRequest, msgBrowserNotUsed)
	}
}

// callbackOutcome checks a callback and, when it brings a code, redeems it:
// the outcome is one of the oauth.Outcome constants, and the identity is set
// for oauth.OutcomeOK. Nothing it logs holds a value of the request.
func (s *Service) callbackOutcome(ctx context.Context, q url.Values, rec upstreamRecord) (string, identity.Identity) {
	flow, err := s.codeFlow()
	if err != nil {
		return oauth.OutcomeFailed, identity.Identity{}
	}
	if !s.issuerResponse(q["iss"]) {
		s.log.Warn("oidc callback refused: the iss parameter is missing or is not the issuer's")
		return oauth.OutcomeFailed, identity.Identity{}
	}
	if q.Has("error") {
		code := oidc.SafeCode(q.Get("error"))
		if code == "access_denied" {
			return oauth.OutcomeCancelled, identity.Identity{}
		}
		s.log.Warn("oidc callback refused: the issuer answered with an error", "error", code)
		return oauth.OutcomeFailed, identity.Identity{}
	}
	code := q.Get("code")
	if code == "" || len(code) > maxCallbackCode {
		s.log.Warn("oidc callback refused: no usable code")
		return oauth.OutcomeFailed, identity.Identity{}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeBound)
	defer cancel()
	user, err := flow.Exchange(ctx, identity.CodeExchange{
		Code: code, RedirectURI: s.cfg.OIDCRedirectURL(), Verifier: rec.Verifier, Nonce: rec.Nonce,
	})
	switch {
	case errors.Is(err, identity.ErrNotAllowed):
		s.logNotAllowed(err)
		return oauth.OutcomeDenied, identity.Identity{}
	case err != nil:
		s.log.Warn("oidc browser login failed", "err", err)
		return oauth.OutcomeFailed, identity.Identity{}
	}
	return oauth.OutcomeOK, user
}

// issuerResponse checks the iss parameter of a callback (RFC 9207): when it is
// there it must be the issuer's, once, and when the issuer says it sends it,
// it must be there.
func (s *Service) issuerResponse(iss []string) bool {
	switch len(iss) {
	case 0:
		return !s.oidc.issParam
	case 1:
		return iss[0] == s.oidc.issuer
	}
	return false
}

// finishCLICallback applies the outcome of a callback to the browser login of
// the CLI named handle and answers the result page. Only an entry that still
// waits takes it: one that expired or moved on gets nothing, and the page says
// so. An approved entry keeps the identity in memory and records nothing: the
// login is recorded when the client finishes it.
func (a *api) finishCLICallback(w http.ResponseWriter, handle, outcome string, user identity.Identity) {
	s := a.s
	now := s.now()
	var (
		to     loopback
		ok     bool
		params url.Values
	)
	switch outcome {
	case oauth.OutcomeOK:
		code, err := randomID(browserCodePrefix, browserCodeBytes)
		if err != nil {
			s.log.Error("browser login code could not be made", "err", err)
			a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
			return
		}
		if to, ok = s.browsers.approve(handle, now, user, identity.HashToken(code)); ok {
			params = url.Values{"code": {code}, "state": {to.state}}
			s.log.Info("browser login approved at the issuer", "login", framing.Field(user.Login))
		}
	case oauth.OutcomeFailed:
		if to, ok = s.browsers.fail(handle, now); ok {
			params = url.Values{"error": {"temporarily_unavailable"}, "state": {to.state}}
		}
	default:
		if to, ok = s.browsers.deny(handle, now); ok {
			params = url.Values{"error": {"access_denied"}, "state": {to.state}}
		}
	}
	if !ok {
		a.writeErrorPage(w, http.StatusBadRequest, msgBrowserGone)
		return
	}
	target, err := oauth.AppendQuery(to.redirectURI, params)
	if err != nil {
		s.log.Error("browser login target could not be built")
		a.writeErrorPage(w, http.StatusInternalServerError, msgInternal)
		return
	}
	a.writePage(w, http.StatusOK, oauth.PageLoginResult, oauth.PageData{
		Outcome: outcome, Login: user.Login, IssuerHost: s.oidc.host, Target: target,
	})
}

// finishFacadeCallback applies the outcome of a callback to the pending
// authorization of the facade the sign-in was started for, and answers the
// continue page, which sends the browser on to the wait page from the broker's
// own origin: a redirect would be one chain that began at the issuer, which the
// Strict cookie of the pending authorization does not follow. Only an entry
// still waiting for this very sign-in takes the outcome: one that was
// cancelled, replaced by a second start or has expired gets nothing, and a code
// made for it is deleted again.
func (a *api) finishFacadeCallback(w http.ResponseWriter, rec upstreamRecord, outcome string, user identity.Identity) {
	s := a.s
	id := rec.Target
	end := func(apply func(e *pendingAuth)) bool { return s.pending.endUpstream(id, rec.ID, s.now(), apply) }
	var ok bool
	switch outcome {
	case oauth.OutcomeOK:
		ok = s.completeUpstream(id, rec.ID, user, end)
	case oauth.OutcomeFailed:
		notice := "The sign-in at " + s.oidc.host + " could not be completed: try again."
		ok = end(func(e *pendingAuth) { e.Status, e.Notice = statusChoose, notice })
	case oauth.OutcomeCancelled:
		notice := "The sign-in at " + s.oidc.host + " was cancelled."
		ok = end(func(e *pendingAuth) { e.Status, e.Notice = statusChoose, notice })
	default:
		ok = end(func(e *pendingAuth) { e.Status, e.Notice = statusDenied, "" })
	}
	if !ok {
		a.writeErrorPage(w, http.StatusBadRequest, msgExpired)
		return
	}
	a.writePage(w, http.StatusOK, oauth.PageContinue, oauth.PageData{
		IssuerHost: s.oidc.host, Target: s.pagePath(wire.PathOAuthAuthorizeWait, id),
	})
}

// completeUpstream records the login the issuer admitted together with the
// code of the sign-in and moves the entry to approved, with no lock held while
// the store is written (see completeSignIn). It reports whether the entry took
// the outcome: one that moved on before the sign-in returned, or while it was
// recorded, gets nothing.
func (s *Service) completeUpstream(id, recID string, user identity.Identity, end func(func(*pendingAuth)) bool) bool {
	p, ok := s.pending.upstreamEntry(id, recID, s.now())
	if !ok {
		return false
	}
	return s.completeSignIn(p, user, methodOIDC, end)
}
