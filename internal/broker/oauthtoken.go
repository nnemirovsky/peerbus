package broker

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// accessPrefix, refreshPrefix and grantPrefix start the access tokens,
	// the refresh tokens and the ids of the grants of the facade. An access
	// token is the prefix and facadeTokenBytes random bytes in unpadded
	// base64url. A refresh token is the prefix, the family secret of its
	// grant (familyBytes random bytes in unpadded base64url), familySep and
	// facadeTokenBytes random bytes: every refresh token of a grant carries
	// the grant's family, so a rotated one whose row was deleted is still
	// known as the grant's and its reuse still revokes the grant.
	accessPrefix     = "pbat_"
	refreshPrefix    = "pbrt_"
	grantPrefix      = "pbgr_"
	facadeTokenBytes = 32
	grantIDBytes     = 16
	familyBytes      = 16
	familySep        = "."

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

	// basicScheme starts an Authorization header of HTTP Basic, which the
	// token endpoint refuses: its clients are public.
	basicScheme = "Basic"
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
	plain, err = randomID(prefix, facadeTokenBytes)
	if err != nil {
		return "", "", err
	}
	return plain, identity.HashToken(plain), nil
}

// tokenPair is a new access token and refresh token, each with the hash that
// is stored.
type tokenPair struct {
	access, accessHash   string
	refresh, refreshHash string
}

// newTokenPair makes the tokens a token response hands out, the refresh
// token carrying family. A failure is logged and answered with the server
// error of the token endpoint.
func (s *Service) newTokenPair(family string) (tokenPair, *oauth.Error) {
	var p tokenPair
	var err error
	if p.access, p.accessHash, err = facadeToken(accessPrefix); err == nil {
		p.refresh, p.refreshHash, err = facadeToken(refreshPrefix + family + familySep)
	}
	if err != nil {
		s.log.Error("oauth token could not be made", "err", err)
		return tokenPair{}, oauth.NewError(oauth.CodeServerError, descServer)
	}
	return p, nil
}

// refreshFamily returns the family secret a refresh token carries, or false
// when the token has not the shape of one.
func refreshFamily(token string) (string, bool) {
	rest, ok := strings.CutPrefix(token, refreshPrefix)
	if !ok {
		return "", false
	}
	family, _, ok := strings.Cut(rest, familySep)
	if !ok || base64.RawURLEncoding.DecodedLen(len(family)) != familyBytes {
		return "", false
	}
	if _, err := base64.RawURLEncoding.DecodeString(family); err != nil {
		return "", false
	}
	return family, true
}

// isBasicAuth reports whether r carries HTTP Basic client authentication.
func isBasicAuth(r *http.Request) bool {
	scheme, _, found := strings.Cut(r.Header.Get("Authorization"), " ")
	return found && strings.EqualFold(scheme, basicScheme)
}

// serveToken answers POST /oauth/token (RFC 6749 section 3.2): the two grant
// types of the facade, for public clients.
func (a *api) serveToken(w http.ResponseWriter, r *http.Request) {
	if !a.allowOAuthMethod(w, r, http.MethodPost) {
		return
	}
	if isBasicAuth(r) {
		w.Header().Set("WWW-Authenticate", basicScheme)
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidClient,
			"clients of this broker are public: send client_id in the body and no client authentication"), 0)
		return
	}
	s := a.s
	// A request costs the broker-wide budget until it succeeds: only
	// failures use it up.
	form, ok := a.oauthForm(w, r, s.tokenFailures)
	if !ok {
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

// oauthForm reads the form body of a POST to the token or the revocation
// endpoint: the content type is a form, the request takes from limit, and
// the body (at most formBodyLimit) parses. It answers the OAuth error itself
// when one of them fails.
func (a *api) oauthForm(w http.ResponseWriter, r *http.Request, limit *bucket) (url.Values, bool) {
	if !isForm(r) {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the Content-Type must be "+formContentType), 0)
		return nil, false
	}
	if ok, retry := limit.take(a.s.now()); !ok {
		a.writeOAuthError(w, oauth.NewError(oauth.CodeTemporarilyUnavailable, descBusy), retry)
		return nil, false
	}
	form, err := a.readForm(w, r)
	switch {
	case errors.Is(err, errNotAForm):
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body is not a form"), 0)
		return nil, false
	case err != nil:
		a.writeOAuthError(w, oauth.NewError(oauth.CodeInvalidRequest, "the request body could not be read"), 0)
		return nil, false
	}
	return form, true
}

// newAnswer builds the token response for the tokens just made.
func (s *Service) newAnswer(tokens tokenPair, grant store.Grant) tokenAnswer {
	life := min(accessLife, grant.Expires.Sub(s.now()))
	return tokenAnswer{
		AccessToken: tokens.access, TokenType: wire.AuthScheme, ExpiresIn: max(int((life+time.Second-1)/time.Second), 1),
		RefreshToken: tokens.refresh, Scope: oauth.ScopeBus,
	}
}

// exchangeCode is the authorization_code grant: see store.ExchangeCode for
// the steps and their order. A hand-over waits for it (the read side of
// holders), and nothing else is held or called.
func (s *Service) exchangeCode(req oauth.TokenRequest) (tokenAnswer, *oauth.Error) {
	grantID, err := randomID(grantPrefix, grantIDBytes)
	var family string
	if err == nil {
		family, err = randomID("", familyBytes)
	}
	if err != nil {
		s.log.Error("oauth grant id could not be made", "err", err)
		return tokenAnswer{}, oauth.NewError(oauth.CodeServerError, descServer)
	}
	tokens, oerr := s.newTokenPair(family)
	if oerr != nil {
		return tokenAnswer{}, oerr
	}
	s.holders.RLock()
	grant, superseded, err := s.store.ExchangeCode(store.CodeExchange{
		CodeHash:        identity.HashToken(req.Code),
		ClientID:        req.ClientID,
		RedirectURI:     req.RedirectURI,
		Challenge:       oauth.S256(req.CodeVerifier),
		Resource:        req.Resource,
		CurrentResource: oauth.Resource(s.cfg.PublicURL),
		GrantID:         grantID,
		AccessHash:      tokens.accessHash,
		RefreshHash:     tokens.refreshHash,
		FamilyHash:      identity.HashToken(family),
		AccessTTL:       accessLife,
		RefreshTTL:      refreshLife,
		TokenTTL:        s.cfg.TokenTTL,
		MaxGrants:       s.maxGrants,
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
	return s.newAnswer(tokens, grant), nil
}

// refreshToken is the refresh_token grant: see store.Refresh for the steps. A
// hand-over waits for it, as for an exchange. A token that carries no family
// was never issued by this broker.
func (s *Service) refreshToken(req oauth.TokenRequest) (tokenAnswer, *oauth.Error) {
	family, ok := refreshFamily(req.RefreshToken)
	if !ok {
		return tokenAnswer{}, s.tokenError(store.ErrGrantInvalid)
	}
	tokens, oerr := s.newTokenPair(family)
	if oerr != nil {
		return tokenAnswer{}, oerr
	}
	s.holders.RLock()
	grant, err := s.store.Refresh(store.RefreshExchange{
		RefreshHash:     identity.HashToken(req.RefreshToken),
		FamilyHash:      identity.HashToken(family),
		ClientID:        req.ClientID,
		Resource:        req.Resource,
		CurrentResource: oauth.Resource(s.cfg.PublicURL),
		AccessHash:      tokens.accessHash,
		NewRefreshHash:  tokens.refreshHash,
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
	return s.newAnswer(tokens, grant), nil
}

// tokenError maps a refusal of the store to the OAuth error of the token
// endpoint. Which step refused is not told: every refusal of a code or a
// token is invalid_grant, so the answer says nothing about which part of a
// guess was right. Anything the store did not name is the broker's failure.
func (s *Service) tokenError(err error) *oauth.Error {
	switch {
	case errors.Is(err, store.ErrResourceMismatch):
		return oauth.NewError(oauth.CodeInvalidTarget, descTarget)
	case errors.Is(err, store.ErrGrantInvalid), errors.Is(err, store.ErrBindingMismatch),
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
	s := a.s
	form, ok := a.oauthForm(w, r, s.revocations)
	if !ok {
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
		return fmt.Errorf("revoke: %w", err)
	}
	if grant.ClientID != req.ClientID {
		return nil
	}
	revoked, err := s.store.RevokeGrant(grant.ID, store.RevokedClient)
	if err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	if revoked {
		s.auditGrantRevoked(grant, store.RevokedClient)
	}
	return nil
}
