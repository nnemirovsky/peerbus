package broker

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
)

const (
	// accessPrefix, refreshPrefix and grantPrefix start the access tokens,
	// the refresh tokens and the ids of the grants of the facade. A token is
	// the prefix and facadeTokenBytes random bytes in unpadded base64url.
	accessPrefix     = "pbat_"
	refreshPrefix    = "pbrt_"
	grantPrefix      = "pbgr_"
	facadeTokenBytes = 32
	grantIDBytes     = 16

	// accessLife is the life of an access token. A refresh leaves the earlier
	// access tokens live to their own expiry.
	accessLife = time.Hour
	// refreshLife is the life of a refresh token, and so of its grant from
	// the last rotation.
	refreshLife = 30 * 24 * time.Hour
	// refreshGrace is how long after its rotation a refresh token presented
	// again revokes nothing: a client that raced itself got the new pair on
	// the other request.
	refreshGrace = 30 * time.Second
	// keepRotated and keepAccess are the rows a grant keeps of its rotated
	// refresh tokens and its live access tokens.
	keepRotated = 10
	keepAccess  = 10
	// maxGrantsPerLogin is how many live grants a login keeps. The next one
	// revokes the oldest.
	maxGrantsPerLogin = 50
)

// Fixed descriptions of the token endpoint's errors. None repeats an input.
const (
	descGrantInvalid = "the code or refresh token is invalid, expired, revoked or was already used"
	descTarget       = "resource is not the one the code or token was issued for"
	descBusy         = "too many failed requests: try again later"
	descServer       = "the request could not be completed"
)

// tokenAnswer is the body of a successful token response (RFC 6749 section
// 5.1).
type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// facadeToken makes a token with the prefix and the hash that is stored.
func facadeToken(prefix string) (plain, hash string, err error) {
	raw := make([]byte, facadeTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	plain = prefix + base64.RawURLEncoding.EncodeToString(raw)
	return plain, identity.HashToken(plain), nil
}

// serveToken answers POST /oauth/token (RFC 6749 section 3.2): the two grant
// types of the facade, for public clients.
func (a *api) serveToken(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodPost) {
		return
	}
	if h := r.Header.Get("Authorization"); len(h) >= len("basic ") && strings.EqualFold(h[:len("basic ")], "basic ") {
		w.Header().Set("WWW-Authenticate", "Basic")
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidClient,
			"clients of this broker are public: send client_id in the body and no client authentication"), 0)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != formContentType {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the Content-Type must be "+formContentType), 0)
		return
	}
	s := a.s
	// A request costs the broker-wide budget until it succeeds: only
	// failures use it up.
	if ok, retry := s.tokenFailures.take(s.now()); !ok {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeTemporarilyUnavailable, descBusy), retry)
		return
	}
	body, err := a.readBody(w, r, formBodyLimit)
	if err != nil {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body could not be read"), 0)
		return
	}
	// The error of ParseQuery quotes its input, so it is never shown.
	form, err := url.ParseQuery(string(body))
	if err != nil {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body is not a form"), 0)
		return
	}
	req, oerr := oauth.ParseTokenRequest(form)
	var answer tokenAnswer
	if oerr == nil {
		if req.GrantType == oauth.GrantAuthorizationCode {
			answer, oerr = s.exchangeCode(req)
		} else {
			answer, oerr = s.refreshToken(req)
		}
	}
	if oerr != nil {
		a.writeOAuthError(w, oerr, 0)
		return
	}
	s.tokenFailures.refund()
	w.Header().Set("Pragma", "no-cache")
	a.writeJSON(w, http.StatusOK, answer)
}

// newAnswer builds the token response for the tokens just made.
func (s *Service) newAnswer(access, refresh string, grant store.Grant) tokenAnswer {
	life := min(accessLife, grant.Expires.Sub(s.now()))
	return tokenAnswer{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: max(int((life+time.Second-1)/time.Second), 1),
		RefreshToken: refresh, Scope: oauth.ScopeBus,
	}
}

// exchangeCode is the authorization_code grant: see store.ExchangeCode for
// the steps and their order. A hand-over waits for it (the read side of
// holders), and nothing else is held or called.
func (s *Service) exchangeCode(req oauth.TokenRequest) (tokenAnswer, *oauth.Error) {
	serverError := oauth.NewError(oauth.CodeServerError, descServer)
	grantID, err := newGrantID()
	if err != nil {
		s.log.Error("oauth grant id could not be made", "err", err)
		return tokenAnswer{}, serverError
	}
	access, accessHash, err := facadeToken(accessPrefix)
	if err != nil {
		s.log.Error("oauth token could not be made", "err", err)
		return tokenAnswer{}, serverError
	}
	refresh, refreshHash, err := facadeToken(refreshPrefix)
	if err != nil {
		s.log.Error("oauth token could not be made", "err", err)
		return tokenAnswer{}, serverError
	}
	var superseded []store.Grant
	s.holders.RLock()
	grant, err := s.store.ExchangeCode(store.CodeExchange{
		CodeHash:        identity.HashToken(req.Code),
		ClientID:        req.ClientID,
		RedirectURI:     req.RedirectURI,
		Challenge:       oauth.S256(req.CodeVerifier),
		Resource:        req.Resource,
		CurrentResource: oauth.Resource(s.cfg.PublicURL),
		GrantID:         grantID,
		AccessHash:      accessHash,
		RefreshHash:     refreshHash,
		AccessTTL:       accessLife,
		RefreshTTL:      refreshLife,
		TokenTTL:        s.cfg.TokenTTL,
		MaxGrants:       s.maxGrants,
		Superseded:      &superseded,
	}, s.checkAccount)
	s.holders.RUnlock()
	if err != nil {
		if errors.Is(err, store.ErrCodeReused) {
			s.auditGrantRevoked(grant, store.RevokedCodeReuse)
		}
		return tokenAnswer{}, s.tokenError(err)
	}
	s.pending.markUsed(req.Code)
	if err := s.store.TouchClient(grant.ClientID, true); err != nil {
		s.log.Warn("oauth client touch failed", "client_id", grant.ClientID, "err", err)
	}
	s.auditEvent(oauthGrantEvent{Login: grant.Login, ClientID: grant.ClientID, Grant: grant.ID, Method: grant.Method})
	s.log.Info("oauth grant created", "login", grant.Login, "grant", grant.ID, "client_id", grant.ClientID, "method", grant.Method)
	for _, g := range superseded {
		s.auditGrantRevoked(g, store.RevokedSuperseded)
	}
	return s.newAnswer(access, refresh, grant), nil
}

// refreshToken is the refresh_token grant: see store.Refresh for the steps. A
// hand-over waits for it, as for an exchange.
func (s *Service) refreshToken(req oauth.TokenRequest) (tokenAnswer, *oauth.Error) {
	access, accessHash, err := facadeToken(accessPrefix)
	if err != nil {
		s.log.Error("oauth token could not be made", "err", err)
		return tokenAnswer{}, oauth.NewError(oauth.CodeServerError, descServer)
	}
	refresh, refreshHash, err := facadeToken(refreshPrefix)
	if err != nil {
		s.log.Error("oauth token could not be made", "err", err)
		return tokenAnswer{}, oauth.NewError(oauth.CodeServerError, descServer)
	}
	s.holders.RLock()
	grant, err := s.store.Refresh(store.RefreshExchange{
		RefreshHash:     identity.HashToken(req.RefreshToken),
		ClientID:        req.ClientID,
		Resource:        req.Resource,
		CurrentResource: oauth.Resource(s.cfg.PublicURL),
		AccessHash:      accessHash,
		NewRefreshHash:  refreshHash,
		AccessTTL:       accessLife,
		RefreshTTL:      refreshLife,
		TokenTTL:        s.cfg.TokenTTL,
		Grace:           refreshGrace,
		KeepRefresh:     keepRotated,
		KeepAccess:      keepAccess,
	}, s.checkAccount)
	s.holders.RUnlock()
	if err != nil {
		if errors.Is(err, store.ErrTokenReused) {
			s.auditGrantRevoked(grant, store.RevokedRefreshReuse)
		}
		return tokenAnswer{}, s.tokenError(err)
	}
	return s.newAnswer(access, refresh, grant), nil
}

// newGrantID returns the id of a new grant.
func newGrantID() (string, error) {
	raw := make([]byte, grantIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return grantPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// tokenError maps a refusal of the store to the OAuth error of the token
// endpoint. Which step refused is not told: every refusal of a code or a
// token is invalid_grant, so the answer says nothing about which part of a
// guess was right. Anything the store did not name is the broker's failure.
func (s *Service) tokenError(err error) *oauth.Error {
	switch {
	case errors.Is(err, store.ErrResourceMismatch):
		return oauth.NewError(oauth.CodeInvalidTarget, descTarget)
	case errors.Is(err, store.ErrCodeInvalid), errors.Is(err, store.ErrCodeBinding),
		errors.Is(err, store.ErrCodeReused), errors.Is(err, store.ErrTokenReused),
		errors.Is(err, store.ErrGrantRefused):
		return oauth.NewError(oauth.CodeInvalidGrant, descGrantInvalid)
	}
	s.log.Error("oauth token request failed", "err", err)
	return oauth.NewError(oauth.CodeServerError, descServer)
}

// serveRevoke answers POST /oauth/revoke (RFC 7009): the grant of the access
// or refresh token is revoked when the token was issued to the client_id that
// asks. The answer is 200 with an empty body whatever the token was (unknown,
// already revoked, another client's), so the endpoint tells nothing about
// which tokens exist. token_type_hint is read and ignored, as the RFC allows:
// a token is looked up among both kinds.
func (a *api) serveRevoke(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodPost) {
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != formContentType {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the Content-Type must be "+formContentType), 0)
		return
	}
	s := a.s
	if ok, retry := s.revocations.take(s.now()); !ok {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeTemporarilyUnavailable, descBusy), retry)
		return
	}
	body, err := a.readBody(w, r, formBodyLimit)
	if err != nil {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body could not be read"), 0)
		return
	}
	// The error of ParseQuery quotes its input, so it is never shown.
	form, err := url.ParseQuery(string(body))
	if err != nil {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body is not a form"), 0)
		return
	}
	req, oerr := oauth.ParseRevoke(form)
	if oerr != nil {
		a.writeOAuthError(w, oerr, 0)
		return
	}
	if err := s.revokeFacadeToken(req); err != nil {
		s.log.Error("oauth revocation failed", "err", err)
		a.writeOAuthError(w, oauth.NewError(oauth.CodeServerError, descServer), 0)
		return
	}
	w.Header().Set("Content-Length", "0")
	noStore(w.Header())
	w.WriteHeader(http.StatusOK)
}

// revokeFacadeToken revokes the grant the token belongs to when its client is
// the one named. A token that is unknown, or belongs to another client, is
// left alone and is no error.
func (s *Service) revokeFacadeToken(req oauth.RevokeRequest) error {
	_, grant, err := s.store.LookupFacadeToken(identity.HashToken(req.Token))
	if errors.Is(err, store.ErrUnknownToken) {
		return nil
	}
	if err != nil {
		return err
	}
	if grant.ClientID != req.ClientID {
		return nil
	}
	revoked, err := s.store.RevokeGrant(grant.ID, store.RevokedClient)
	if err != nil {
		return err
	}
	if revoked {
		s.auditGrantRevoked(grant, store.RevokedClient)
	}
	return nil
}
