// Package githubfake is a fake of the parts of GitHub that the github
// identity provider talks to: the OAuth device flow, the signed-in user, the
// user's own org memberships, the org member check and the account behind a
// login.
//
// One Server answers both the web routes (/login/...) and the API routes
// (/user, /orgs/...), so a provider under test takes URL() as its base URL
// and as its API URL. A test drives the fake through the methods of Server:
// it adds users, approves or denies a device code and breaks things on
// purpose.
//
// The fake also serves the public SSH key lists of an account
// (/users/{login}/ssh_signing_keys and /users/{login}/keys), paginated with a
// Link header, for the key sources of internal/keys.
//
// The fake copies the behaviour a client depends on: it answers the OAuth
// routes form-encoded unless JSON was asked for, it accepts only the access
// tokens it issued, it refuses a membership lookup made without the read:org
// scope, and it redirects an org member check to the public-members route
// when the org token's owner is not a member of the org.
package githubfake

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// ClientID is the OAuth app client id the fake accepts.
const ClientID = "Iv1.0123456789abcdef"

// ScopeReadOrg is the scope a token needs to read its user's org
// memberships.
const ScopeReadOrg = "read:org"

// The fake's defaults for a device code.
const (
	defaultInterval  = 5   // seconds between two polls
	defaultExpiresIn = 900 // seconds a device code lives
	slowDownStep     = 5   // seconds a slow_down answer adds to the interval
)

// deviceGrant is the grant type of a device-flow token request.
const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// The states of a device code.
const (
	statePending = iota
	stateApproved
	stateDenied
	stateExpired
	stateConsumed
)

// user is a GitHub account. The id never changes; the login can (Rename).
type user struct {
	id    int64
	login string
	orgs  map[string]bool // lowercase org name → member

	signing []ssh.PublicKey // SSH signing keys, in the order they were added
	auth    []ssh.PublicKey // SSH authentication keys, in the order they were added
}

// device is one device-flow login.
type device struct {
	userCode string
	scope    string
	interval int
	state    int
	userID   int64 // the approving user, once approved
}

// grant is what an issued access token stands for.
type grant struct {
	userID int64
	scope  string
}

// Server is a running fake GitHub. Its methods are safe for concurrent use.
// A method that is called with a name the fake does not know fails the test,
// so it belongs on the test's own goroutine.
type Server struct {
	t   testing.TB
	srv *httptest.Server

	mu            sync.Mutex
	users         map[int64]*user
	devices       map[string]*device // by device code
	tokens        map[string]grant   // by access token
	issued        []string           // access tokens in the order they were issued
	orgToken      string
	ownerIsMember bool
	interval      int
	slowDown      bool
	failNext      int
	failAt        string // the path prefix failNext waits for; empty for any
	keyPageSize   int    // 0 for the page size the client asked for
	requests      []string
}

// New starts a fake GitHub and stops it when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		t:        t,
		users:    make(map[int64]*user),
		devices:  make(map[string]*device),
		tokens:   make(map[string]grant),
		interval: defaultInterval,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login/device/code", s.deviceCode)
	mux.HandleFunc("POST /login/oauth/access_token", s.accessToken)
	mux.HandleFunc("GET /user", s.currentUser)
	mux.HandleFunc("GET /users/{login}", s.userByLogin)
	mux.HandleFunc("GET /users/{login}/ssh_signing_keys", s.signingKeys)
	mux.HandleFunc("GET /users/{login}/keys", s.authKeys)
	mux.HandleFunc("GET /user/memberships/orgs/{org}", s.ownMembership)
	mux.HandleFunc("GET /orgs/{org}/members/{login}", s.orgMember)
	mux.HandleFunc("GET /orgs/{org}/public_members/{login}", s.publicMember)
	s.srv = httptest.NewServer(s.record(mux))
	t.Cleanup(s.srv.Close)
	return s
}

// URL returns the address of the fake, without a trailing slash. It serves
// as GitHub's base URL and as its API URL.
func (s *Server) URL() string { return s.srv.URL }

// AddUser adds an account with the given login and numeric id as an active,
// private member of orgs. Logins and org names are matched without regard to
// case, as GitHub matches them; /user answers the login as written here.
func (s *Server) AddUser(login string, id int64, orgs ...string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.users[id]; taken {
		s.t.Fatalf("githubfake: AddUser(%q, %d): the id is taken", login, id)
	}
	if s.byLogin(login) != nil {
		s.t.Fatalf("githubfake: AddUser(%q, %d): the login is taken", login, id)
	}
	u := &user{id: id, login: login, orgs: make(map[string]bool)}
	for _, org := range orgs {
		u.orgs[strings.ToLower(org)] = true
	}
	s.users[id] = u
}

// Rename gives the account oldLogin the login newLogin. Its id stays, so the
// old login is free for AddUser to hand to another account, and a token
// issued before the rename answers /user with the new login.
func (s *Server) Rename(oldLogin, newLogin string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	u, other := s.byLogin(oldLogin), s.byLogin(newLogin)
	switch {
	case u == nil:
		s.t.Fatalf("githubfake: Rename(%q, %q): no such user", oldLogin, newLogin)
	case other != nil && other != u:
		s.t.Fatalf("githubfake: Rename(%q, %q): the new login is taken", oldLogin, newLogin)
	default:
		u.login = newLogin
	}
}

// RemoveFromOrg ends the membership of login in org.
func (s *Server) RemoveFromOrg(login, org string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.byLogin(login)
	if u == nil {
		s.t.Fatalf("githubfake: RemoveFromOrg(%q, %q): no such user", login, org)
		return
	}
	delete(u.orgs, strings.ToLower(org))
}

// AddSigningKey registers key as an SSH signing key of login.
func (s *Server) AddSigningKey(login string, key ssh.PublicKey) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.mustUser("AddSigningKey", login); u != nil {
		u.signing = append(u.signing, key)
	}
}

// AddAuthKey registers key as an SSH authentication key of login.
func (s *Server) AddAuthKey(login string, key ssh.PublicKey) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.mustUser("AddAuthKey", login); u != nil {
		u.auth = append(u.auth, key)
	}
}

// RemoveKey removes key from both key lists of login. A key the account does
// not hold is ignored.
func (s *Server) RemoveKey(login string, key ssh.PublicKey) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.mustUser("RemoveKey", login)
	if u == nil {
		return
	}
	same := func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == ssh.FingerprintSHA256(key) }
	u.signing = slices.DeleteFunc(u.signing, same)
	u.auth = slices.DeleteFunc(u.auth, same)
}

// SetKeyPageSize makes the key lists answer at most n keys a page, whatever
// per_page asks for, so a test can reach the second page with a few keys. 0
// restores the page size the request asks for.
func (s *Server) SetKeyPageSize(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyPageSize = n
}

// Approve lets login approve the device code shown as userCode. The next
// token poll for that code answers an access token of login.
func (s *Server) Approve(userCode, login string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.byLogin(login)
	if u == nil {
		s.t.Fatalf("githubfake: Approve(%q, %q): no such user", userCode, login)
		return
	}
	s.decide("Approve", userCode, stateApproved, u.id)
}

// Deny lets the user refuse the device code shown as userCode. Token polls
// for that code answer access_denied.
func (s *Server) Deny(userCode string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decide("Deny", userCode, stateDenied, 0)
}

// Expire ends the life of the device code shown as userCode. Token polls for
// that code answer expired_token.
func (s *Server) Expire(userCode string) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decide("Expire", userCode, stateExpired, 0)
}

// SetSlowDown makes the next token poll answer slow_down and raises the
// interval of the polled device code by five seconds, as GitHub does to a
// client that polls too early.
func (s *Server) SetSlowDown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slowDown = true
}

// SetInterval sets the poll interval, in seconds, of the device codes issued
// from now on. The default is 5.
func (s *Server) SetInterval(seconds int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.interval = seconds
}

// SetOrgToken sets the token the org member check accepts. ownerIsMember
// says whether the token's owner is a member of the orgs it asks about; when
// not, the member check redirects to the public-members route, which answers
// 404 for every member here because every member is private.
func (s *Server) SetOrgToken(token string, ownerIsMember bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.orgToken = token
	s.ownerIsMember = ownerIsMember
}

// FailNext makes the next request, whatever its route, fail with the given
// HTTP status.
func (s *Server) FailNext(status int) { s.FailNextAt("", status) }

// FailNextAt makes the next request whose path starts with prefix fail with
// the given HTTP status. The requests before it are served.
func (s *Server) FailNextAt(prefix string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext, s.failAt = status, prefix
}

// Requests returns the requests received so far as "METHOD /path", in order.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Tokens returns the access tokens issued so far, in order. A test uses them
// to check that none leaked into a log line or an error.
func (s *Server) Tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.issued)
}

// Scope returns the scope the device code shown as userCode was requested
// with.
func (s *Server) Scope(userCode string) string {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.byUserCode(userCode)
	if d == nil {
		s.t.Fatalf("githubfake: Scope(%q): no such user code", userCode)
		return ""
	}
	return d.scope
}

// byLogin returns the account with the given login, or nil. s.mu is held.
func (s *Server) byLogin(login string) *user {
	for _, u := range s.users {
		if strings.EqualFold(u.login, login) {
			return u
		}
	}
	return nil
}

// mustUser returns the account with the given login and fails the test when
// there is none. s.mu is held.
func (s *Server) mustUser(op, login string) *user {
	s.t.Helper()
	u := s.byLogin(login)
	if u == nil {
		s.t.Fatalf("githubfake: %s(%q): no such user", op, login)
	}
	return u
}

// byUserCode returns the device code shown as userCode, or nil. s.mu is
// held.
func (s *Server) byUserCode(userCode string) *device {
	for _, d := range s.devices {
		if d.userCode == userCode {
			return d
		}
	}
	return nil
}

// decide moves the pending device code shown as userCode to state, on behalf
// of the account userID. It fails the test when there is no such code or the
// user has already decided on it. s.mu is held.
func (s *Server) decide(op, userCode string, state int, userID int64) {
	s.t.Helper()
	d := s.byUserCode(userCode)
	switch {
	case d == nil:
		s.t.Fatalf("githubfake: %s(%q): no such user code", op, userCode)
	case d.state != statePending:
		s.t.Fatalf("githubfake: %s(%q): the code is not pending any more", op, userCode)
	default:
		d.state = state
		d.userID = userID
	}
}

// record notes every request and serves the failure FailNext armed.
func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		fail := 0
		if strings.HasPrefix(r.URL.Path, s.failAt) {
			fail, s.failNext, s.failAt = s.failNext, 0, ""
		}
		s.mu.Unlock()
		if fail != 0 {
			writeJSON(w, fail, map[string]any{"message": "fake failure"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// deviceCode serves POST /login/device/code.
func (s *Server) deviceCode(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("client_id") != ClientID {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Not Found"})
		return
	}
	text := rand.Text()
	d := &device{userCode: text[:4] + "-" + text[4:8], scope: r.PostFormValue("scope")}
	code := strings.ToLower(rand.Text())

	s.mu.Lock()
	d.interval = s.interval
	s.devices[code] = d
	s.mu.Unlock()

	writeOAuth(w, r, map[string]any{
		"device_code":      code,
		"user_code":        d.userCode,
		"verification_uri": s.srv.URL + "/login/device",
		"expires_in":       defaultExpiresIn,
		"interval":         d.interval,
	})
}

// accessToken serves POST /login/oauth/access_token.
func (s *Server) accessToken(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("client_id") != ClientID {
		writeOAuth(w, r, map[string]any{"error": "incorrect_client_credentials"})
		return
	}
	if r.PostFormValue("grant_type") != deviceGrant {
		writeOAuth(w, r, map[string]any{"error": "unsupported_grant_type"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[r.PostFormValue("device_code")]
	if d == nil || d.state == stateConsumed {
		writeOAuth(w, r, map[string]any{"error": "incorrect_device_code"})
		return
	}
	if s.slowDown {
		s.slowDown = false
		d.interval += slowDownStep
		writeOAuth(w, r, map[string]any{"error": "slow_down", "interval": d.interval})
		return
	}
	switch d.state {
	case stateDenied:
		writeOAuth(w, r, map[string]any{"error": "access_denied"})
	case stateExpired:
		writeOAuth(w, r, map[string]any{"error": "expired_token"})
	case stateApproved:
		token := "gho_" + rand.Text()
		s.tokens[token] = grant{userID: d.userID, scope: d.scope}
		s.issued = append(s.issued, token)
		d.state = stateConsumed
		writeOAuth(w, r, map[string]any{"access_token": token, "token_type": "bearer", "scope": d.scope})
	default:
		writeOAuth(w, r, map[string]any{"error": "authorization_pending"})
	}
}

// currentUser serves GET /user.
func (s *Server) currentUser(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, _, ok := s.tokenUser(r)
	if !ok {
		badCredentials(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": u.login, "id": u.id})
}

// userByLogin serves GET /users/{login}: the public profile of the account
// that holds the login now, for the org token and for any token the fake
// issued.
func (s *Server) userByLogin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := bearer(r)
	if _, issued := s.tokens[token]; !ok || (!issued && (s.orgToken == "" || token != s.orgToken)) {
		badCredentials(w)
		return
	}
	u := s.byLogin(r.PathValue("login"))
	if u == nil {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"login": u.login, "id": u.id})
}

// signingKeys serves GET /users/{login}/ssh_signing_keys.
func (s *Server) signingKeys(w http.ResponseWriter, r *http.Request) {
	s.serveKeys(w, r, func(u *user) []ssh.PublicKey { return u.signing })
}

// authKeys serves GET /users/{login}/keys.
func (s *Server) authKeys(w http.ResponseWriter, r *http.Request) {
	s.serveKeys(w, r, func(u *user) []ssh.PublicKey { return u.auth })
}

// serveKeys answers one page of a key list of the account in the path. The
// list is public: no token is needed and none is checked. A page that has a
// successor carries a Link header with rel="next".
func (s *Server) serveKeys(w http.ResponseWriter, r *http.Request, list func(*user) []ssh.PublicKey) {
	s.mu.Lock()
	u := s.byLogin(r.PathValue("login"))
	var keys []ssh.PublicKey
	if u != nil {
		keys = slices.Clone(list(u))
	}
	size := s.keyPageSize
	s.mu.Unlock()
	if u == nil {
		notFound(w)
		return
	}
	if perPage, err := strconv.Atoi(r.URL.Query().Get("per_page")); size == 0 && err == nil && perPage > 0 {
		size = perPage
	}
	if size == 0 {
		size = 30
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	lo := min((page-1)*size, len(keys))
	hi := min(lo+size, len(keys))
	body := make([]map[string]any, 0, hi-lo)
	for i, k := range keys[lo:hi] {
		body = append(body, map[string]any{
			"id":  lo + i + 1,
			"key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))),
		})
	}
	if hi < len(keys) {
		next := url.Values{"per_page": {strconv.Itoa(size)}, "page": {strconv.Itoa(page + 1)}}
		w.Header().Set("Link", "<"+s.srv.URL+r.URL.Path+"?"+next.Encode()+`>; rel="next"`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(body)
}

// ownMembership serves GET /user/memberships/orgs/{org}.
func (s *Server) ownMembership(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, scope, ok := s.tokenUser(r)
	if !ok {
		badCredentials(w)
		return
	}
	if !slices.Contains(strings.FieldsFunc(scope, isScopeSeparator), ScopeReadOrg) {
		writeJSON(w, http.StatusForbidden, map[string]any{"message": "the token lacks the read:org scope"})
		return
	}
	org := r.PathValue("org")
	if !u.orgs[strings.ToLower(org)] {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":        "active",
		"role":         "member",
		"organization": map[string]any{"login": org},
	})
}

// orgMember serves GET /orgs/{org}/members/{login}.
func (s *Server) orgMember(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token, ok := bearer(r); !ok || s.orgToken == "" || token != s.orgToken {
		badCredentials(w)
		return
	}
	org, login := r.PathValue("org"), r.PathValue("login")
	if !s.ownerIsMember {
		location := s.srv.URL + "/orgs/" + url.PathEscape(org) + "/public_members/" + url.PathEscape(login)
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusFound)
		return
	}
	if u := s.byLogin(login); u == nil || !u.orgs[strings.ToLower(org)] {
		notFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// publicMember serves GET /orgs/{org}/public_members/{login}. Every member
// of the fake is a private one, so nobody is found here.
func (s *Server) publicMember(w http.ResponseWriter, _ *http.Request) {
	notFound(w)
}

// tokenUser returns the account and the scope behind the request's access
// token, and false when the fake did not issue the token. s.mu is held.
func (s *Server) tokenUser(r *http.Request) (*user, string, bool) {
	token, ok := bearer(r)
	if !ok {
		return nil, "", false
	}
	g, ok := s.tokens[token]
	if !ok {
		return nil, "", false
	}
	u, ok := s.users[g.userID]
	return u, g.scope, ok
}

// bearer returns the token of an "Authorization: Bearer <token>" header.
func bearer(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token, ok && token != ""
}

// isScopeSeparator reports the characters that separate scopes in a list.
func isScopeSeparator(c rune) bool { return c == ' ' || c == ',' }

func badCredentials(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
}

func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
}

// writeJSON answers status with v as JSON.
func writeJSON(w http.ResponseWriter, status int, v map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeOAuth answers an OAuth route the way GitHub does: with status 200
// whether it worked or not, as JSON when the request asked for JSON and
// form-encoded otherwise.
func writeOAuth(w http.ResponseWriter, r *http.Request, v map[string]any) {
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, v)
		return
	}
	form := url.Values{}
	for key, value := range v {
		switch value := value.(type) {
		case string:
			form.Set(key, value)
		case int:
			form.Set(key, strconv.Itoa(value))
		}
	}
	w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	_, _ = w.Write([]byte(form.Encode()))
}
