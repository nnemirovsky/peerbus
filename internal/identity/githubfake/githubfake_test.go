package githubfake_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"golang.org/x/crypto/ssh"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

// reply is what one request to the fake came back with.
type reply struct {
	status   int
	location string
	ctype    string
	raw      string
	json     map[string]any
}

// str returns a string member of the JSON reply, "" when it is absent.
func (r reply) str(key string) string {
	s, _ := r.json[key].(string)
	return s
}

// send performs one request without following redirects.
func send(t *testing.T, req *http.Request) reply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the reply: %v", req.Method, req.URL.Path, err)
	}
	out := reply{
		status:   resp.StatusCode,
		location: resp.Header.Get("Location"),
		ctype:    resp.Header.Get("Content-Type"),
		raw:      string(body),
	}
	if strings.HasPrefix(out.ctype, "application/json") && !strings.HasPrefix(out.raw, "[") {
		if err := json.Unmarshal(body, &out.json); err != nil {
			t.Fatalf("%s %s: reply is not JSON: %v", req.Method, req.URL.Path, err)
		}
	}
	return out
}

// postForm posts a form and asks for a JSON reply.
func postForm(t *testing.T, target string, form url.Values) reply {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return send(t, req)
}

// get sends a GET with a bearer token; an empty token sends no header.
func get(t *testing.T, target, token string) reply {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return send(t, req)
}

// startDevice asks for a device code and returns the device code and the
// user code.
func startDevice(t *testing.T, gh *githubfake.Server, scope string) (deviceCode, userCode string) {
	t.Helper()
	form := url.Values{"client_id": {githubfake.ClientID}}
	if scope != "" {
		form.Set("scope", scope)
	}
	r := postForm(t, gh.URL()+"/login/device/code", form)
	if r.status != http.StatusOK || r.str("device_code") == "" || r.str("user_code") == "" {
		t.Fatalf("device code: status %d, body %s", r.status, r.raw)
	}
	return r.str("device_code"), r.str("user_code")
}

// poll sends one token poll.
func poll(t *testing.T, gh *githubfake.Server, deviceCode string) reply {
	t.Helper()
	return postForm(t, gh.URL()+"/login/oauth/access_token", url.Values{
		"client_id":   {githubfake.ClientID},
		"device_code": {deviceCode},
		"grant_type":  {deviceGrant},
	})
}

// login runs a whole device flow for a user and returns the access token.
func login(t *testing.T, gh *githubfake.Server, user, scope string) string {
	t.Helper()
	deviceCode, userCode := startDevice(t, gh, scope)
	gh.Approve(userCode, user)
	token := poll(t, gh, deviceCode).str("access_token")
	if token == "" {
		t.Fatalf("no access token for %s", user)
	}
	return token
}

func TestDeviceCode(t *testing.T) {
	gh := githubfake.New(t)
	r := postForm(t, gh.URL()+"/login/device/code", url.Values{
		"client_id": {githubfake.ClientID},
		"scope":     {githubfake.ScopeReadOrg},
	})
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", r.status, r.raw)
	}
	if got := r.str("verification_uri"); got != gh.URL()+"/login/device" {
		t.Errorf("verification_uri = %q", got)
	}
	if got := r.json["interval"]; got != float64(5) {
		t.Errorf("interval = %v, want 5", got)
	}
	if got := r.json["expires_in"]; got != float64(900) {
		t.Errorf("expires_in = %v, want 900", got)
	}
	userCode := r.str("user_code")
	if len(userCode) != 9 || userCode[4] != '-' {
		t.Errorf("user_code = %q, want the XXXX-XXXX shape", userCode)
	}
	if got := gh.Scope(userCode); got != githubfake.ScopeReadOrg {
		t.Errorf("Scope = %q, want %q", got, githubfake.ScopeReadOrg)
	}

	gh.SetInterval(1)
	r = postForm(t, gh.URL()+"/login/device/code", url.Values{"client_id": {githubfake.ClientID}})
	if got := r.json["interval"]; got != float64(1) {
		t.Errorf("interval after SetInterval(1) = %v, want 1", got)
	}
	if got := gh.Scope(r.str("user_code")); got != "" {
		t.Errorf("Scope of a request without one = %q, want empty", got)
	}
}

func TestDeviceCodeWrongClient(t *testing.T) {
	gh := githubfake.New(t)
	r := postForm(t, gh.URL()+"/login/device/code", url.Values{"client_id": {"Iv1.someone-else"}})
	if r.status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (%s)", r.status, r.raw)
	}
}

// TestOAuthRepliesAreFormEncodedByDefault pins the GitHub habit a client has
// to know about: without "Accept: application/json" the OAuth routes answer
// a form, so a client that forgets the header cannot decode the reply.
func TestOAuthRepliesAreFormEncodedByDefault(t *testing.T) {
	gh := githubfake.New(t)
	form := url.Values{"client_id": {githubfake.ClientID}}
	req, err := http.NewRequest(http.MethodPost, gh.URL()+"/login/device/code", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r := send(t, req)
	if !strings.HasPrefix(r.ctype, "application/x-www-form-urlencoded") {
		t.Fatalf("Content-Type = %q, want a form", r.ctype)
	}
	values, err := url.ParseQuery(r.raw)
	if err != nil {
		t.Fatalf("reply is not a form: %v", err)
	}
	for _, key := range []string{"device_code", "user_code", "verification_uri", "expires_in", "interval"} {
		if values.Get(key) == "" {
			t.Errorf("form reply lacks %s: %s", key, r.raw)
		}
	}
}

func TestTokenPoll(t *testing.T) {
	cases := []struct {
		name      string
		decide    func(gh *githubfake.Server, userCode string)
		wantError string // the OAuth error; empty means a token
	}{
		{"pending", func(*githubfake.Server, string) {}, "authorization_pending"},
		{"denied", func(gh *githubfake.Server, code string) { gh.Deny(code) }, "access_denied"},
		{"expired", func(gh *githubfake.Server, code string) { gh.Expire(code) }, "expired_token"},
		{"approved", func(gh *githubfake.Server, code string) { gh.Approve(code, "alice") }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gh := githubfake.New(t)
			gh.AddUser("alice", 1001)
			deviceCode, userCode := startDevice(t, gh, "")
			tc.decide(gh, userCode)

			r := poll(t, gh, deviceCode)
			if r.status != http.StatusOK {
				t.Fatalf("status = %d, want 200: the OAuth routes report errors in the body", r.status)
			}
			if got := r.str("error"); got != tc.wantError {
				t.Fatalf("error = %q, want %q (%s)", got, tc.wantError, r.raw)
			}
			if tc.wantError != "" {
				if len(gh.Tokens()) != 0 {
					t.Fatalf("a token was issued: %v", gh.Tokens())
				}
				return
			}
			token := r.str("access_token")
			if !slices.Equal(gh.Tokens(), []string{token}) {
				t.Fatalf("Tokens = %v, want the issued token only", gh.Tokens())
			}
			// A device code yields one token.
			if got := poll(t, gh, deviceCode).str("error"); got != "incorrect_device_code" {
				t.Fatalf("second poll: error = %q, want incorrect_device_code", got)
			}
		})
	}
}

func TestTokenPollSlowDown(t *testing.T) {
	gh := githubfake.New(t)
	deviceCode, _ := startDevice(t, gh, "")
	gh.SetSlowDown()

	r := poll(t, gh, deviceCode)
	if got := r.str("error"); got != "slow_down" {
		t.Fatalf("error = %q, want slow_down", got)
	}
	if got := r.json["interval"]; got != float64(10) {
		t.Fatalf("interval = %v, want 10 (5 more than before)", got)
	}
	if got := poll(t, gh, deviceCode).str("error"); got != "authorization_pending" {
		t.Fatalf("poll after slow_down: error = %q, want authorization_pending", got)
	}
}

func TestTokenPollRefusals(t *testing.T) {
	gh := githubfake.New(t)
	deviceCode, _ := startDevice(t, gh, "")
	cases := []struct {
		name      string
		form      url.Values
		wantError string
	}{
		{
			"wrong client id",
			url.Values{"client_id": {"Iv1.someone-else"}, "device_code": {deviceCode}, "grant_type": {deviceGrant}},
			"incorrect_client_credentials",
		},
		{
			"wrong grant type",
			url.Values{"client_id": {githubfake.ClientID}, "device_code": {deviceCode}, "grant_type": {"password"}},
			"unsupported_grant_type",
		},
		{
			"unknown device code",
			url.Values{"client_id": {githubfake.ClientID}, "device_code": {"nope"}, "grant_type": {deviceGrant}},
			"incorrect_device_code",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := postForm(t, gh.URL()+"/login/oauth/access_token", tc.form)
			if got := r.str("error"); got != tc.wantError {
				t.Fatalf("error = %q, want %q", got, tc.wantError)
			}
		})
	}
}

func TestUser(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("Alice", 1001)
	token := login(t, gh, "alice", "")

	r := get(t, gh.URL()+"/user", token)
	if r.status != http.StatusOK || r.str("login") != "Alice" || r.json["id"] != float64(1001) {
		t.Fatalf("GET /user = %d %s, want Alice with id 1001", r.status, r.raw)
	}
	for name, bad := range map[string]string{"no token": "", "a token the fake did not issue": "gho_forged"} {
		if got := get(t, gh.URL()+"/user", bad).status; got != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, got)
		}
	}

	// A rename keeps the id, and frees the login for another account.
	gh.Rename("alice", "alice-old")
	gh.AddUser("alice", 2002)
	r = get(t, gh.URL()+"/user", token)
	if r.str("login") != "alice-old" || r.json["id"] != float64(1001) {
		t.Fatalf("GET /user after the rename = %s, want alice-old with id 1001", r.raw)
	}
	r = get(t, gh.URL()+"/user", login(t, gh, "alice", ""))
	if r.str("login") != "alice" || r.json["id"] != float64(2002) {
		t.Fatalf("GET /user for the new holder = %s, want alice with id 2002", r.raw)
	}
}

func TestUserByLogin(t *testing.T) {
	gh := githubfake.New(t)
	gh.SetOrgToken("ghp_org-token", true)
	gh.AddUser("Alice", 1001)

	for name, token := range map[string]string{"the org token": "ghp_org-token", "a user's token": login(t, gh, "alice", "")} {
		r := get(t, gh.URL()+"/users/alice", token)
		if r.status != http.StatusOK || r.str("login") != "Alice" || r.json["id"] != float64(1001) {
			t.Fatalf("%s: GET /users/alice = %d %s, want Alice with id 1001", name, r.status, r.raw)
		}
	}
	if got := get(t, gh.URL()+"/users/nobody", "ghp_org-token").status; got != http.StatusNotFound {
		t.Errorf("an unknown login: status = %d, want 404", got)
	}
	for name, bad := range map[string]string{"no token": "", "a token the fake does not know": "gho_forged"} {
		if got := get(t, gh.URL()+"/users/alice", bad).status; got != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, got)
		}
	}

	// The login names whoever holds it now.
	gh.Rename("alice", "alice-old")
	if got := get(t, gh.URL()+"/users/alice", "ghp_org-token").status; got != http.StatusNotFound {
		t.Errorf("a login nobody holds: status = %d, want 404", got)
	}
	gh.AddUser("alice", 2002)
	if r := get(t, gh.URL()+"/users/alice", "ghp_org-token"); r.json["id"] != float64(2002) {
		t.Fatalf("GET /users/alice for the new holder = %s, want id 2002", r.raw)
	}
	if r := get(t, gh.URL()+"/users/alice-old", "ghp_org-token"); r.json["id"] != float64(1001) {
		t.Fatalf("GET /users/alice-old = %s, want id 1001", r.raw)
	}
}

func TestOwnMembership(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("bob", 1002, "example-org")
	scoped := login(t, gh, "bob", githubfake.ScopeReadOrg)
	unscoped := login(t, gh, "bob", "")

	cases := []struct {
		name       string
		org, token string
		want       int
	}{
		{"member", "example-org", scoped, http.StatusOK},
		{"org name in another case", "Example-Org", scoped, http.StatusOK},
		{"not a member", "other-org", scoped, http.StatusNotFound},
		{"token without read:org", "example-org", unscoped, http.StatusForbidden},
		{"no token", "example-org", "", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := get(t, gh.URL()+"/user/memberships/orgs/"+tc.org, tc.token)
			if r.status != tc.want {
				t.Fatalf("status = %d, want %d (%s)", r.status, tc.want, r.raw)
			}
			if tc.want == http.StatusOK && r.str("state") != "active" {
				t.Fatalf("state = %q, want active", r.str("state"))
			}
		})
	}

	gh.RemoveFromOrg("bob", "example-org")
	if got := get(t, gh.URL()+"/user/memberships/orgs/example-org", scoped).status; got != http.StatusNotFound {
		t.Fatalf("after RemoveFromOrg: status = %d, want 404", got)
	}
}

func TestOrgMember(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("bob", 1002, "example-org")
	const orgToken = "ghp_org-token-of-the-broker"

	if got := get(t, gh.URL()+"/orgs/example-org/members/bob", orgToken).status; got != http.StatusUnauthorized {
		t.Fatalf("before SetOrgToken: status = %d, want 401", got)
	}
	gh.SetOrgToken(orgToken, true)

	cases := []struct {
		name              string
		org, login, token string
		want              int
	}{
		{"member", "example-org", "bob", orgToken, http.StatusNoContent},
		{"login in another case", "example-org", "Bob", orgToken, http.StatusNoContent},
		{"member of another org", "other-org", "bob", orgToken, http.StatusNotFound},
		{"unknown login", "example-org", "carol", orgToken, http.StatusNotFound},
		{"wrong token", "example-org", "bob", "ghp_wrong", http.StatusUnauthorized},
		{"no token", "example-org", "bob", "", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := get(t, gh.URL()+"/orgs/"+tc.org+"/members/"+tc.login, tc.token)
			if r.status != tc.want {
				t.Fatalf("status = %d, want %d (%s)", r.status, tc.want, r.raw)
			}
		})
	}

	gh.RemoveFromOrg("bob", "example-org")
	if got := get(t, gh.URL()+"/orgs/example-org/members/bob", orgToken).status; got != http.StatusNotFound {
		t.Fatalf("after RemoveFromOrg: status = %d, want 404", got)
	}
}

// TestOrgMemberRedirectsAnOutsider pins the trap the provider must not walk
// into: asked by a token whose owner is not a member of the org, GitHub
// redirects the member check to the public-members route, and that route
// answers 404 for a member whose membership is private.
func TestOrgMemberRedirectsAnOutsider(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("bob", 1002, "example-org")
	const orgToken = "ghp_org-token-of-an-outsider"
	gh.SetOrgToken(orgToken, false)

	r := get(t, gh.URL()+"/orgs/example-org/members/bob", orgToken)
	if r.status != http.StatusFound {
		t.Fatalf("status = %d, want 302", r.status)
	}
	want := gh.URL() + "/orgs/example-org/public_members/bob"
	if r.location != want {
		t.Fatalf("Location = %q, want %q", r.location, want)
	}
	if got := get(t, r.location, orgToken).status; got != http.StatusNotFound {
		t.Fatalf("the public-members route answered %d for a private member, want 404", got)
	}
}

func TestFailNext(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("alice", 1001)
	token := login(t, gh, "alice", "")

	gh.FailNext(http.StatusServiceUnavailable)
	if got := get(t, gh.URL()+"/user", token).status; got != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", got)
	}
	if got := get(t, gh.URL()+"/user", token).status; got != http.StatusOK {
		t.Fatalf("the request after the failure: status = %d, want 200", got)
	}
}

func TestFailNextAt(t *testing.T) {
	gh := githubfake.New(t)
	gh.SetOrgToken("ghp_org-token", true)
	gh.AddUser("alice", 1001)
	token := login(t, gh, "alice", "")

	gh.FailNextAt("/users/", http.StatusForbidden)
	if got := get(t, gh.URL()+"/user", token).status; got != http.StatusOK {
		t.Fatalf("a request of another route: status = %d, want 200", got)
	}
	if got := get(t, gh.URL()+"/users/alice", "ghp_org-token").status; got != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", got)
	}
	if got := get(t, gh.URL()+"/users/alice", "ghp_org-token").status; got != http.StatusOK {
		t.Fatalf("the request after the failure: status = %d, want 200", got)
	}
}

func TestRequests(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("alice", 1001)
	token := login(t, gh, "alice", "")
	get(t, gh.URL()+"/user", token)
	gh.FailNext(http.StatusBadGateway)
	get(t, gh.URL()+"/user/memberships/orgs/example-org", token)

	want := []string{
		"POST /login/device/code",
		"POST /login/oauth/access_token",
		"GET /user",
		"GET /user/memberships/orgs/example-org",
	}
	if got := gh.Requests(); !slices.Equal(got, want) {
		t.Fatalf("Requests = %v, want %v", got, want)
	}
}

func TestUnknownRoutesAndMethods(t *testing.T) {
	gh := githubfake.New(t)
	if got := get(t, gh.URL()+"/login/device/code", "").status; got != http.StatusMethodNotAllowed {
		t.Errorf("GET on a POST route: status = %d, want 405", got)
	}
	if got := get(t, gh.URL()+"/nothing/here", "").status; got != http.StatusNotFound {
		t.Errorf("unknown route: status = %d, want 404", got)
	}
}

// recordingTB stands in for the test a fake is bound to. It records a
// Fatalf and returns, which lets a test see that the fake refused a call.
type recordingTB struct {
	testing.TB
	fatal string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatalf(format string, args ...any) {
	if r.fatal == "" {
		r.fatal = fmt.Sprintf(format, args...)
	}
}

// TestMisuseFailsTheTest checks that a control call naming something the
// fake does not know fails the test and does not pass silently.
func TestMisuseFailsTheTest(t *testing.T) {
	cases := []struct {
		name string
		call func(gh *githubfake.Server, userCode string)
		want string // part of the failure message
	}{
		{"approve an unknown code", func(gh *githubfake.Server, _ string) { gh.Approve("NOPE-NOPE", "alice") }, "no such user code"},
		{"approve as an unknown user", func(gh *githubfake.Server, code string) { gh.Approve(code, "carol") }, "no such user"},
		{
			"decide twice",
			func(gh *githubfake.Server, code string) { gh.Approve(code, "alice"); gh.Deny(code) },
			"not pending any more",
		},
		{
			"add a signing key to an unknown user",
			func(gh *githubfake.Server, _ string) { gh.AddSigningKey("carol", testKey(t)) },
			"no such user",
		},
		{
			"add an auth key to an unknown user",
			func(gh *githubfake.Server, _ string) { gh.AddAuthKey("carol", testKey(t)) },
			"no such user",
		},
		{
			"remove a key of an unknown user",
			func(gh *githubfake.Server, _ string) { gh.RemoveKey("carol", testKey(t)) },
			"no such user",
		},
		{"expire an unknown code", func(gh *githubfake.Server, _ string) { gh.Expire("NOPE-NOPE") }, "no such user code"},
		{"scope of an unknown code", func(gh *githubfake.Server, _ string) { gh.Scope("NOPE-NOPE") }, "no such user code"},
		{"add a taken login", func(gh *githubfake.Server, _ string) { gh.AddUser("ALICE", 3003) }, "the login is taken"},
		{"add a taken id", func(gh *githubfake.Server, _ string) { gh.AddUser("carol", 1001) }, "the id is taken"},
		{"rename an unknown user", func(gh *githubfake.Server, _ string) { gh.Rename("carol", "dave") }, "no such user"},
		{"rename to a taken login", func(gh *githubfake.Server, _ string) { gh.Rename("alice", "bob") }, "the new login is taken"},
		{
			"remove an unknown user from an org",
			func(gh *githubfake.Server, _ string) { gh.RemoveFromOrg("carol", "example-org") },
			"no such user",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tb := &recordingTB{TB: t}
			gh := githubfake.New(tb)
			gh.AddUser("alice", 1001)
			gh.AddUser("bob", 1002)
			_, userCode := startDevice(t, gh, "")
			if tb.fatal != "" {
				t.Fatalf("the setup failed: %s", tb.fatal)
			}
			tc.call(gh, userCode)
			if !strings.Contains(tb.fatal, tc.want) {
				t.Fatalf("failure = %q, want one containing %q", tb.fatal, tc.want)
			}
		})
	}
}

// testKey returns a fresh SSH public key.
func testKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// keyLines returns the "key" members of a JSON key list.
func keyLines(t *testing.T, raw string) []string {
	t.Helper()
	var list []struct {
		ID  int    `json:"id"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		t.Fatalf("not a key list: %v: %s", err, raw)
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.Key)
	}
	return out
}

func authorized(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func TestKeyLists(t *testing.T) {
	gh := githubfake.New(t)
	gh.AddUser("Alice", 1001)
	sign1, sign2, auth := testKey(t), testKey(t), testKey(t)
	gh.AddSigningKey("alice", sign1)
	gh.AddSigningKey("alice", sign2)
	gh.AddAuthKey("alice", auth)

	t.Run("signing keys, no token needed", func(t *testing.T) {
		r := get(t, gh.URL()+"/users/alice/ssh_signing_keys", "")
		if r.status != http.StatusOK {
			t.Fatalf("status %d: %s", r.status, r.raw)
		}
		want := []string{authorized(sign1), authorized(sign2)}
		if got := keyLines(t, r.raw); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("authentication keys", func(t *testing.T) {
		r := get(t, gh.URL()+"/users/ALICE/keys", "")
		if got, want := keyLines(t, r.raw), []string{authorized(auth)}; !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("an account without keys answers an empty list", func(t *testing.T) {
		gh.AddUser("bob", 1002)
		r := get(t, gh.URL()+"/users/bob/ssh_signing_keys", "")
		if r.status != http.StatusOK || strings.TrimSpace(r.raw) != "[]" {
			t.Fatalf("status %d: %s", r.status, r.raw)
		}
	})
	t.Run("an unknown account is a 404", func(t *testing.T) {
		for _, path := range []string{"/users/carol/ssh_signing_keys", "/users/carol/keys"} {
			if r := get(t, gh.URL()+path, ""); r.status != http.StatusNotFound {
				t.Fatalf("%s: status %d", path, r.status)
			}
		}
	})
	t.Run("pages are linked", func(t *testing.T) {
		gh.SetKeyPageSize(1)
		defer gh.SetKeyPageSize(0)
		req, err := http.NewRequest(http.MethodGet, gh.URL()+"/users/alice/ssh_signing_keys?per_page=100", nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		resp, err := http.DefaultClient.Do(req.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		link := resp.Header.Get("Link")
		if want := "<" + gh.URL() + "/users/alice/ssh_signing_keys?page=2&per_page=1>; rel=\"next\""; link != want {
			t.Fatalf("Link = %q, want %q", link, want)
		}
		last := get(t, gh.URL()+"/users/alice/ssh_signing_keys?page=2&per_page=1", "")
		if got, want := keyLines(t, last.raw), []string{authorized(sign2)}; !slices.Equal(got, want) {
			t.Fatalf("page 2 = %v, want %v", got, want)
		}
	})
	t.Run("a removed key leaves both lists", func(t *testing.T) {
		gh.RemoveKey("alice", sign1)
		r := get(t, gh.URL()+"/users/alice/ssh_signing_keys", "")
		if got, want := keyLines(t, r.raw), []string{authorized(sign2)}; !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
	t.Run("FailNextAt reaches the key routes", func(t *testing.T) {
		gh.FailNextAt("/users/alice/keys", http.StatusBadGateway)
		if r := get(t, gh.URL()+"/users/alice/keys", ""); r.status != http.StatusBadGateway {
			t.Fatalf("status %d", r.status)
		}
	})
}
