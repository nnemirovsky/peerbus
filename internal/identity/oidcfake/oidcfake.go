// Package oidcfake is a fake OpenID Connect issuer: the discovery document,
// the key set, the device authorization and token endpoints, the authorize
// endpoint of the authorization code flow with PKCE, and the userinfo
// endpoint. It is for tests of the oidc identity provider and of everything
// built on it.
//
// The fake answers like an issuer, not like GitHub: an error of the token
// endpoint or of the device authorization endpoint is HTTP 400 (401 for
// invalid_client) with a JSON body holding an error member (RFC 6749 section
// 5.2), never a 200 (RFC 8628 section 3.5). It signs ID tokens with the
// algorithm chosen by WithAlg (ES256 by default, the cheapest to make) and
// publishes the public key at the key set endpoint.
//
// A test drives the fake through the methods of Server: it adds users with
// their claims, approves or denies a device code, arms the next authorize
// step, and breaks things on purpose, either for good (options of New and
// the setters) or for one answer (the Next methods). The fake imports no
// package of this module, so the tests of internal/identity can use it.
//
// Nothing here is a model of security: a token is a random string and the
// client secret is whatever the test says.
package oidcfake

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // registers SHA-384 and SHA-512 for RS384 and RS512
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// ClientID is the client id the fake accepts.
const ClientID = "peerbus-client"

// The signature algorithms the fake signs with.
const (
	RS256 = "RS256"
	ES256 = "ES256"
	EdDSA = "EdDSA"
)

// The names of the endpoints Requests counts.
const (
	EndpointDiscovery = "discovery"
	EndpointJWKS      = "jwks"
	EndpointDevice    = "device"
	EndpointToken     = "token"
	EndpointAuthorize = "authorize"
	EndpointUserinfo  = "userinfo"
)

// The fake's defaults.
const (
	defaultInterval  = 5               // seconds between two polls
	defaultExpiresIn = 900             // seconds a device code lives
	slowDownStep     = 5               // seconds a slow_down answer adds
	defaultLifetime  = time.Hour       // lifetime of an ID token
	accessLifetime   = 5 * time.Minute // expires_in of an access token
)

// deviceGrant is the grant type of a device-flow token request.
const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// Claims is a set of claims of an ID token or a userinfo answer.
type Claims map[string]any

// Header is the protected header of an ID token.
type Header map[string]any

// Option configures New.
type Option func(*Server)

// The states of a device code.
const (
	devicePending = iota
	deviceApproved
	deviceDenied
	deviceExpired
	deviceConsumed
)

type user struct {
	sub      string
	claims   Claims
	disabled bool
}

type device struct {
	userCode string
	scope    string
	interval int
	state    int
	sub      string
	expires  time.Time
}

type authCode struct {
	sub         string
	redirectURI string
	challenge   string
	nonce       string
	scope       string
	used        bool
}

type refreshRecord struct {
	sub     string
	scope   string
	revoked bool
}

type signingKey struct {
	kid string
	alg string
	key any // *rsa.PrivateKey, *ecdsa.PrivateKey or ed25519.PrivateKey
}

// Server is a running fake issuer. Its methods are safe for concurrent use.
// A method called with a name the fake does not know fails the test, so it
// belongs on the test's own goroutine.
type Server struct {
	t    testing.TB
	srv  *httptest.Server
	base string // the issuer without a trailing slash

	// Set by the options, before the server starts.
	path            string
	alg             string
	clock           func() time.Time
	secret          string
	redirects       []string
	noDevice        bool
	verificationURL bool
	deviceClientID  bool
	noUserinfo      bool
	noRefresh       bool
	noRefreshIDTok  bool
	rotation        bool
	issParam        bool
	noS256          bool
	discoveryIssuer *string
	scopesSupported []string
	authMethods     []string
	idTokenClaims   []string // nil: every claim of the user
	jwksCache       string

	mu         sync.Mutex
	users      map[string]*user
	devices    map[string]*device // by device code
	codes      map[string]*authCode
	refresh    map[string]*refreshRecord
	access     map[string]string // access token → sub
	issued     []string          // every token a granted answer carried
	keys       []signingKey      // the published keys, newest first
	spare      map[string]signingKey
	interval   int
	slowDown   bool
	outage     int
	nextAnswer *answer
	nextGrant  func(map[string]any)
	nextToken  func(*Claims, *Header)
	dropNext   bool
	authorizeA string // the sub the next authorize step approves, when armed
	denyAuth   bool
	nextIss    *string
	userinfoOf string
	counts     map[string]int
	lastAuth   url.Values
	lastAuthN  string // the client authentication of the last token request
	lastUser   string
	kidSeq     int
}

type answer struct {
	status int
	body   string
}

// New starts a fake issuer and stops it when the test ends.
func New(t testing.TB, opts ...Option) *Server {
	t.Helper()
	s := &Server{
		t:        t,
		alg:      ES256,
		clock:    time.Now,
		users:    make(map[string]*user),
		devices:  make(map[string]*device),
		codes:    make(map[string]*authCode),
		refresh:  make(map[string]*refreshRecord),
		access:   make(map[string]string),
		spare:    make(map[string]signingKey),
		counts:   make(map[string]int),
		interval: defaultInterval,
	}
	for _, o := range opts {
		o(s)
	}
	if !slices.Contains([]string{RS256, ES256, EdDSA}, s.alg) {
		t.Fatalf("oidcfake: WithAlg(%q): not RS256, ES256 or EdDSA", s.alg)
	}
	s.keys = []signingKey{s.newKey(s.alg)}

	trimmed := strings.TrimSuffix(s.path, "/")
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+trimmed+"/.well-known/openid-configuration", s.counted(EndpointDiscovery, s.discovery))
	mux.HandleFunc("GET "+trimmed+"/jwks", s.counted(EndpointJWKS, s.jwks))
	mux.HandleFunc("POST "+trimmed+"/device", s.counted(EndpointDevice, s.deviceAuthorization))
	mux.HandleFunc("POST "+trimmed+"/token", s.counted(EndpointToken, s.token))
	mux.HandleFunc("GET "+trimmed+"/authorize", s.counted(EndpointAuthorize, s.authorize))
	mux.HandleFunc("GET "+trimmed+"/userinfo", s.counted(EndpointUserinfo, s.userinfo))
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	s.base = s.srv.URL + trimmed
	return s
}

// WithPath puts the issuer at a path under the fake's address: "/tenant/x"
// makes the issuer URL() "http://127.0.0.1:port/tenant/x", and a path that
// ends in "/" makes an issuer with a trailing slash (every endpoint stays
// under the path without it).
func WithPath(path string) Option { return func(s *Server) { s.path = path } }

// WithAlg sets the algorithm ID tokens are signed with: RS256, ES256 (the
// default) or EdDSA.
func WithAlg(alg string) Option { return func(s *Server) { s.alg = alg } }

// WithClock sets the clock the fake reads for token times and the life of a
// device code.
func WithClock(now func() time.Time) Option { return func(s *Server) { s.clock = now } }

// WithClientSecret makes the client confidential: the device authorization
// and token endpoints refuse (401 invalid_client) a request that does not
// carry secret, as client_secret_basic or as client_secret_post. Without it
// the client is public and sends only client_id.
func WithClientSecret(secret string) Option { return func(s *Server) { s.secret = secret } }

// WithRedirectURI registers a redirect URI for the authorize endpoint. An
// authorize request with a redirect_uri that is not registered is refused
// with a plain 400 and no redirect.
func WithRedirectURI(uri string) Option {
	return func(s *Server) { s.redirects = append(s.redirects, uri) }
}

// WithoutDevice leaves the device authorization endpoint out of the
// discovery document and refuses requests to it.
func WithoutDevice() Option { return func(s *Server) { s.noDevice = true } }

// WithVerificationURLMember makes the device authorization endpoint name
// the verification address verification_url, as an issuer that predates
// RFC 8628 does, in place of verification_uri.
func WithVerificationURLMember() Option { return func(s *Server) { s.verificationURL = true } }

// WithDeviceClientIDRequired makes the device authorization endpoint refuse
// a request without client_id in its form (invalid_request), however the
// client authenticated: some issuers do not take the id from a Basic header
// there.
func WithDeviceClientIDRequired() Option { return func(s *Server) { s.deviceClientID = true } }

// WithoutUserinfo leaves the userinfo endpoint out of the discovery document
// and answers 404 there.
func WithoutUserinfo() Option { return func(s *Server) { s.noUserinfo = true } }

// WithoutRefreshTokens makes every grant answer without a refresh token.
func WithoutRefreshTokens() Option { return func(s *Server) { s.noRefresh = true } }

// WithoutIDTokenOnRefresh makes a refresh grant answer without an ID token.
func WithoutIDTokenOnRefresh() Option { return func(s *Server) { s.noRefreshIDTok = true } }

// WithRefreshRotation makes a refresh grant answer with a new refresh token
// and end the old one (a presented old token is then invalid_grant). Without
// it the answer holds no refresh_token and the old one stays good.
func WithRefreshRotation() Option { return func(s *Server) { s.rotation = true } }

// WithIssParameter makes the authorize endpoint answer with an iss parameter
// (RFC 9207) and the discovery document say so.
func WithIssParameter() Option { return func(s *Server) { s.issParam = true } }

// WithS256Missing lists code_challenge_methods_supported without S256.
func WithS256Missing() Option { return func(s *Server) { s.noS256 = true } }

// WithDiscoveryIssuer makes the discovery document's issuer member differ
// from the issuer the fake serves (and signs tokens for).
func WithDiscoveryIssuer(issuer string) Option {
	return func(s *Server) { s.discoveryIssuer = &issuer }
}

// WithScopesSupported sets scopes_supported of the discovery document (the
// default lists openid, profile, email and offline_access).
func WithScopesSupported(scopes ...string) Option {
	return func(s *Server) { s.scopesSupported = scopes }
}

// WithAuthMethods sets token_endpoint_auth_methods_supported of the
// discovery document, for example only "client_secret_post". It does not
// change what the endpoints accept.
func WithAuthMethods(methods ...string) Option { return func(s *Server) { s.authMethods = methods } }

// WithIDTokenClaims limits the claims of a user that an ID token carries to
// these names (sub is always there); the userinfo endpoint still answers all
// of them, so a provider has to fill the rest from it.
func WithIDTokenClaims(names ...string) Option {
	return func(s *Server) { s.idTokenClaims = append([]string{}, names...) }
}

// WithJWKSCacheControl sets the Cache-Control header of the key set answer.
func WithJWKSCacheControl(value string) Option { return func(s *Server) { s.jwksCache = value } }

// URL returns the issuer: the address of the fake plus the path of WithPath.
func (s *Server) URL() string { return s.srv.URL + s.path }

// ClientID returns the client id the fake accepts.
func (s *Server) ClientID() string { return ClientID }

// ClientSecret returns the secret of WithClientSecret, "" for a public client.
func (s *Server) ClientSecret() string { return s.secret }

// Requests returns how many requests an endpoint has seen (one of the
// Endpoint constants).
func (s *Server) Requests(endpoint string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[endpoint]
}

// Issued returns every access, ID and refresh token a granted answer of the
// fake carried, in order: a test scans its output for them.
func (s *Server) Issued() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.issued)
}

// LastAuthorize returns the query of the last authorize request.
func (s *Server) LastAuthorize() url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuth
}

// LastClientAuth returns how the last request to the token or device
// endpoint authenticated the client: "basic", "post" or "none".
func (s *Server) LastClientAuth() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuthN
}

// LastUserCode returns the user code of the last device authorization.
func (s *Server) LastUserCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUser
}

// AddUser adds an account with the given subject and claims. The claims are
// what the ID token and the userinfo answer carry besides sub, iss, aud and
// the times, which the fake sets itself.
func (s *Server) AddUser(sub string, claims Claims) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.users[sub]; taken {
		s.t.Fatalf("oidcfake: AddUser(%q): the subject is taken", sub)
	}
	s.users[sub] = &user{sub: sub, claims: cloneClaims(claims)}
}

// SetClaims replaces the claims of an account.
func (s *Server) SetClaims(sub string, claims Claims) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.mustUser("SetClaims", sub); u != nil {
		u.claims = cloneClaims(claims)
	}
}

// Rename sets the preferred_username claim of an account.
func (s *Server) Rename(sub, login string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.mustUser("Rename", sub); u != nil {
		u.claims["preferred_username"] = login
	}
}

// Disable makes the refresh tokens of an account answer invalid_grant.
func (s *Server) Disable(sub string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.mustUser("Disable", sub); u != nil {
		u.disabled = true
	}
}

// ApproveDevice approves the device code with the user code as sub.
func (s *Server) ApproveDevice(userCode, sub string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mustUser("ApproveDevice", sub) == nil {
		return
	}
	s.setDevice("ApproveDevice", userCode, deviceApproved, sub)
}

// DenyDevice makes the device code with the user code answer access_denied.
func (s *Server) DenyDevice(userCode string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setDevice("DenyDevice", userCode, deviceDenied, "")
}

// ExpireDevice makes the device code with the user code answer
// expired_token.
func (s *Server) ExpireDevice(userCode string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setDevice("ExpireDevice", userCode, deviceExpired, "")
}

// SetSlowDown makes the next device poll answer slow_down and raises the
// interval of that code by five seconds.
func (s *Server) SetSlowDown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slowDown = true
}

// SetInterval sets the poll interval, in seconds, of the device codes issued
// from now on.
func (s *Server) SetInterval(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.interval = seconds
}

// AuthorizeAs makes the next authorize request answer with a code for sub.
func (s *Server) AuthorizeAs(sub string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mustUser("AuthorizeAs", sub) != nil {
		s.authorizeA, s.denyAuth = sub, false
	}
}

// DenyAuthorize makes the next authorize request answer error=access_denied.
func (s *Server) DenyAuthorize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.denyAuth, s.authorizeA = true, ""
}

// NextIss makes the next authorize answer carry this iss parameter, whatever
// WithIssParameter says.
func (s *Server) NextIss(iss string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextIss = &iss
}

// RotateKeys makes a new signing key. With keepOld the key set publishes both
// keys, without it only the new one.
func (s *Server) RotateKeys(keepOld bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.newKey(s.alg)
	if keepOld {
		s.keys = append([]signingKey{k}, s.keys...)
	} else {
		s.keys = []signingKey{k}
	}
}

// Outage makes the token endpoint answer every request with this status and
// an error body until Heal.
func (s *Server) Outage(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outage = status
}

// Heal ends an Outage.
func (s *Server) Heal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outage = 0
}

// NextIDToken lets edit change the claims and the header of the next ID
// token the fake makes, and only that one. It is called with the claims as
// they would have been and the header (alg, kid, typ); the token is then
// signed by the header's alg: the published key when it is the fake's own,
// an unpublished key of that kind otherwise, the client id as an HMAC secret
// for HS256 and no signature for "none".
func (s *Server) NextIDToken(edit func(*Claims, *Header)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextToken = edit
}

// NextTokenAnswer makes the next request to the token endpoint answer with
// this status and body, without looking at the request.
func (s *Server) NextTokenAnswer(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextAnswer = &answer{status: status, body: body}
}

// NextGrant lets edit change the members of the next granted answer of the
// token endpoint, and only that one, after the grant was carried out (a
// rotated refresh token is then already the only good one).
func (s *Server) NextGrant(edit func(members map[string]any)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextGrant = edit
}

// DropNextAnswer makes the token endpoint carry out the next refresh grant,
// rotation included, and then close the connection without an answer.
func (s *Server) DropNextAnswer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropNext = true
}

// SetUserinfoSub makes the userinfo endpoint answer with this sub instead of
// the account's own; "" ends it.
func (s *Server) SetUserinfoSub(sub string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userinfoOf = sub
}

func (s *Server) mustUser(method, sub string) *user {
	u := s.users[sub]
	if u == nil {
		s.t.Fatalf("oidcfake: %s(%q): no such user", method, sub)
	}
	return u
}

func (s *Server) setDevice(method, userCode string, state int, sub string) {
	for _, d := range s.devices {
		if d.userCode == userCode {
			d.state, d.sub = state, sub
			return
		}
	}
	s.t.Fatalf("oidcfake: %s(%q): no such user code", method, userCode)
}

func cloneClaims(c Claims) Claims {
	out := Claims{}
	for k, v := range c {
		out[k] = v
	}
	return out
}

// counted counts the requests of an endpoint.
func (s *Server) counted(name string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.counts[name]++
		s.mu.Unlock()
		h(w, r)
	}
}

// issuer is the issuer the fake signs tokens for.
func (s *Server) issuer() string { return s.srv.URL + s.path }

// --- keys and tokens ---

// newKey makes a signing key of the algorithm. The caller holds s.mu or is
// New.
func (s *Server) newKey(alg string) signingKey {
	s.kidSeq++
	k := signingKey{kid: "key-" + strconv.Itoa(s.kidSeq), alg: alg}
	var err error
	switch alg {
	case RS256:
		k.key, err = rsa.GenerateKey(rand.Reader, 2048)
	case ES256:
		k.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EdDSA:
		_, k.key, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		s.t.Fatalf("oidcfake: generate %s key: %v", alg, err)
	}
	return k
}

func publicOf(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	}
	return nil
}

// signerFor returns the key that signs a token whose header says alg. The
// caller holds s.mu.
func (s *Server) signerFor(alg string) (signingKey, bool) {
	if alg == s.keys[0].alg {
		return s.keys[0], true
	}
	family := alg
	if alg == "RS384" || alg == "RS512" {
		family = RS256
	}
	if !slices.Contains([]string{RS256, ES256, EdDSA}, family) {
		return signingKey{}, false
	}
	if family == s.keys[0].alg {
		return s.keys[0], true
	}
	if k, ok := s.spare[family]; ok {
		return k, true
	}
	k := s.newKey(family)
	s.spare[family] = k
	return k, true
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// idToken makes an ID token for sub. The caller holds s.mu.
func (s *Server) idToken(u *user, nonce string) string {
	now := s.clock()
	claims := Claims{}
	for k, v := range u.claims {
		if s.idTokenClaims == nil || slices.Contains(s.idTokenClaims, k) {
			claims[k] = v
		}
	}
	claims["iss"] = s.issuer()
	claims["sub"] = u.sub
	claims["aud"] = ClientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(defaultLifetime).Unix()
	if nonce != "" {
		claims["nonce"] = nonce
	}
	key := s.keys[0]
	header := Header{"alg": key.alg, "kid": key.kid, "typ": "JWT"}
	if edit := s.nextToken; edit != nil {
		s.nextToken = nil
		edit(&claims, &header)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		s.t.Fatalf("oidcfake: marshal claims: %v", err)
	}
	head, err := json.Marshal(header)
	if err != nil {
		s.t.Fatalf("oidcfake: marshal header: %v", err)
	}
	input := b64(head) + "." + b64(payload)
	alg, _ := header["alg"].(string)
	return input + "." + b64(s.sign(alg, input))
}

// sign signs input as alg does. The caller holds s.mu.
func (s *Server) sign(alg, input string) []byte {
	switch alg {
	case "none":
		return nil
	case "HS256":
		m := hmac.New(sha256.New, []byte(ClientID))
		m.Write([]byte(input))
		return m.Sum(nil)
	}
	key, ok := s.signerFor(alg)
	if !ok {
		s.t.Fatalf("oidcfake: NextIDToken: cannot sign with %q", alg)
	}
	switch k := key.key.(type) {
	case *rsa.PrivateKey:
		h := crypto.SHA256
		switch alg {
		case "RS384":
			h = crypto.SHA384
		case "RS512":
			h = crypto.SHA512
		}
		hh := h.New()
		hh.Write([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, h, hh.Sum(nil))
		if err != nil {
			s.t.Fatalf("oidcfake: sign: %v", err)
		}
		return sig
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256([]byte(input))
		r, ss, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			s.t.Fatalf("oidcfake: sign: %v", err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		return sig
	case ed25519.PrivateKey:
		return ed25519.Sign(k, []byte(input))
	}
	return nil
}

// --- handlers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// oauthError answers as the token endpoint of an issuer does (RFC 6749
// section 5.2): 400, or 401 for invalid_client, with a JSON error.
func oauthError(w http.ResponseWriter, code string) {
	status := http.StatusBadRequest
	if code == "invalid_client" {
		status = http.StatusUnauthorized
	}
	writeJSON(w, status, map[string]any{"error": code, "error_description": "fake issuer: " + code})
}

func (s *Server) discovery(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	issuer := s.issuer()
	if s.discoveryIssuer != nil {
		issuer = *s.discoveryIssuer
	}
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                s.base + "/authorize",
		"token_endpoint":                        s.base + "/token",
		"jwks_uri":                              s.base + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{s.alg},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
	}
	if s.noS256 {
		doc["code_challenge_methods_supported"] = []string{"plain"}
	}
	if s.scopesSupported != nil {
		doc["scopes_supported"] = s.scopesSupported
	}
	if s.authMethods != nil {
		doc["token_endpoint_auth_methods_supported"] = s.authMethods
	}
	if !s.noDevice {
		doc["device_authorization_endpoint"] = s.base + "/device"
	}
	if !s.noUserinfo {
		doc["userinfo_endpoint"] = s.base + "/userinfo"
	}
	if s.issParam {
		doc["authorization_response_iss_parameter_supported"] = true
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]jose.JSONWebKey, 0, len(s.keys))
	for _, k := range s.keys {
		keys = append(keys, jose.JSONWebKey{Key: publicOf(k.key), KeyID: k.kid, Algorithm: k.alg, Use: "sig"})
	}
	if s.jwksCache != "" {
		w.Header().Set("Cache-Control", s.jwksCache)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

// authClient checks the client authentication of a request to the device
// authorization or token endpoint and notes how it was made. The caller holds
// s.mu and has parsed the form.
func (s *Server) authClient(r *http.Request) bool {
	id, secret, basic := r.BasicAuth()
	method := "none"
	switch {
	case basic:
		method = "basic"
		if u, err := url.QueryUnescape(id); err == nil {
			id = u
		}
		if u, err := url.QueryUnescape(secret); err == nil {
			secret = u
		}
	case r.PostForm.Has("client_secret"):
		method = "post"
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	default:
		id = r.PostForm.Get("client_id")
	}
	s.lastAuthN = method
	if id != ClientID {
		return false
	}
	if s.secret == "" {
		return method == "none"
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(s.secret)) == 1
}

func (s *Server) deviceAuthorization(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.noDevice {
		http.NotFound(w, r)
		return
	}
	if !s.authClient(r) {
		oauthError(w, "invalid_client")
		return
	}
	if s.deviceClientID && r.PostForm.Get("client_id") != ClientID {
		oauthError(w, "invalid_request")
		return
	}
	d := &device{
		userCode: strings.ToUpper(rand.Text()[:4] + "-" + rand.Text()[:4]),
		scope:    r.PostForm.Get("scope"),
		interval: s.interval,
		expires:  s.clock().Add(defaultExpiresIn * time.Second),
	}
	code := strings.ToLower(rand.Text())
	s.devices[code] = d
	s.lastUser = d.userCode
	verification := "verification_uri"
	if s.verificationURL {
		verification = "verification_url"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": code,
		"user_code":   d.userCode,
		verification:  s.base + "/device/verify",
		"expires_in":  defaultExpiresIn,
		"interval":    d.interval,
	})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	if a := s.nextAnswer; a != nil {
		s.nextAnswer = nil
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
		return
	}
	if s.outage != 0 {
		status := s.outage
		s.mu.Unlock()
		writeJSON(w, status, map[string]any{"error": "temporarily_unavailable"})
		return
	}
	drop := false
	func() {
		defer s.mu.Unlock()
		if !s.authClient(r) {
			if _, _, basic := r.BasicAuth(); basic {
				w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
			}
			oauthError(w, "invalid_client")
			return
		}
		switch r.PostForm.Get("grant_type") {
		case deviceGrant:
			s.deviceGrant(w, r)
		case "authorization_code":
			s.codeGrant(w, r)
		case "refresh_token":
			drop = s.refreshGrant(w, r)
		default:
			oauthError(w, "unsupported_grant_type")
		}
	}()
	if drop {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}
}

// grant writes a granted answer. The caller holds s.mu.
func (s *Server) grant(w http.ResponseWriter, u *user, scope, nonce string, refresh string, withID bool) {
	access := "at-" + rand.Text()
	s.access[access] = u.sub
	out := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(accessLifetime / time.Second),
		"scope":        scope,
	}
	if withID {
		out["id_token"] = s.idToken(u, nonce)
	}
	if refresh != "" {
		out["refresh_token"] = refresh
	}
	if edit := s.nextGrant; edit != nil {
		s.nextGrant = nil
		edit(out)
	}
	for _, name := range []string{"access_token", "id_token", "refresh_token"} {
		if v, ok := out[name].(string); ok && v != "" {
			s.issued = append(s.issued, v)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// newRefresh makes a refresh token for sub unless the fake issues none. The
// caller holds s.mu.
func (s *Server) newRefresh(sub, scope string) string {
	if s.noRefresh {
		return ""
	}
	token := "rt-" + rand.Text()
	s.refresh[token] = &refreshRecord{sub: sub, scope: scope}
	return token
}

func (s *Server) deviceGrant(w http.ResponseWriter, r *http.Request) {
	d := s.devices[r.PostForm.Get("device_code")]
	if d == nil || d.state == deviceConsumed {
		oauthError(w, "invalid_grant")
		return
	}
	if s.slowDown {
		s.slowDown = false
		d.interval += slowDownStep
		oauthError(w, "slow_down")
		return
	}
	if d.state == devicePending && !s.clock().Before(d.expires) {
		d.state = deviceExpired
	}
	switch d.state {
	case deviceDenied:
		oauthError(w, "access_denied")
	case deviceExpired:
		oauthError(w, "expired_token")
	case deviceApproved:
		d.state = deviceConsumed
		u := s.users[d.sub]
		s.grant(w, u, d.scope, "", s.newRefresh(u.sub, d.scope), true)
	default:
		oauthError(w, "authorization_pending")
	}
}

// s256 is the S256 code challenge of a verifier (RFC 7636 section 4.2).
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return b64(sum[:])
}

func (s *Server) codeGrant(w http.ResponseWriter, r *http.Request) {
	c := s.codes[r.PostForm.Get("code")]
	if c == nil || c.used {
		oauthError(w, "invalid_grant")
		return
	}
	c.used = true
	verifier := r.PostForm.Get("code_verifier")
	if r.PostForm.Get("redirect_uri") != c.redirectURI ||
		subtle.ConstantTimeCompare([]byte(s256(verifier)), []byte(c.challenge)) != 1 {
		oauthError(w, "invalid_grant")
		return
	}
	u := s.users[c.sub]
	s.grant(w, u, c.scope, c.nonce, s.newRefresh(u.sub, c.scope), true)
}

// refreshGrant serves a refresh grant and reports whether the answer is to be
// dropped.
func (s *Server) refreshGrant(w http.ResponseWriter, r *http.Request) bool {
	rec := s.refresh[r.PostForm.Get("refresh_token")]
	if rec == nil || rec.revoked || s.users[rec.sub].disabled {
		oauthError(w, "invalid_grant")
		return false
	}
	u := s.users[rec.sub]
	next := ""
	if s.rotation {
		rec.revoked = true
		next = s.newRefresh(rec.sub, rec.scope)
	}
	if s.dropNext {
		s.dropNext = false
		return true
	}
	s.grant(w, u, rec.scope, "", next, !s.noRefreshIDTok)
	return false
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAuth = q
	redirect := q.Get("redirect_uri")
	if q.Get("client_id") != ClientID || !slices.Contains(s.redirects, redirect) {
		http.Error(w, "invalid client or redirect_uri", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	out := target.Query()
	if state := q.Get("state"); state != "" {
		out.Set("state", state)
	}
	finish := func() {
		if s.nextIss != nil {
			out.Set("iss", *s.nextIss)
			s.nextIss = nil
		} else if s.issParam {
			out.Set("iss", s.issuer())
		}
		target.RawQuery = out.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	}
	switch {
	case q.Get("response_type") != "code":
		out.Set("error", "unsupported_response_type")
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		out.Set("error", "invalid_request")
	case s.denyAuth:
		s.denyAuth = false
		out.Set("error", "access_denied")
	case s.authorizeA == "":
		out.Set("error", "login_required")
	default:
		code := "ac-" + rand.Text()
		s.codes[code] = &authCode{
			sub:         s.authorizeA,
			redirectURI: redirect,
			challenge:   q.Get("code_challenge"),
			nonce:       q.Get("nonce"),
			scope:       q.Get("scope"),
		}
		s.authorizeA = ""
		out.Set("code", code)
	}
	finish()
}

func (s *Server) userinfo(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.noUserinfo {
		http.NotFound(w, r)
		return
	}
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sub, ok := s.access[token]
	if !ok || token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	out := cloneClaims(s.users[sub].claims)
	out["sub"] = sub
	if s.userinfoOf != "" {
		out["sub"] = s.userinfoOf
	}
	writeJSON(w, http.StatusOK, out)
}
