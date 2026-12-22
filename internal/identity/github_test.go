package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
)

const (
	tokenRoute = "POST /login/oauth/access_token"
	userRoute  = "GET /user"
	// testOrgToken is the org token of the provider under test.
	testOrgToken = "ghp_org-token-0123456789abcdef"
)

// testClock is a clock a test moves by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// logCapture collects everything a provider logs, at every level.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logCapture) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// githubTest is a provider wired to a fake GitHub, a hand-moved clock and a
// captured log.
type githubTest struct {
	g     *GitHub
	gh    *githubfake.Server
	clock *testClock
	log   *logCapture
}

// newGitHubTest builds a provider for policy against a fresh fake. edit, when
// not nil, changes the configuration before the provider is built.
func newGitHubTest(t *testing.T, policy Policy, edit func(*GitHubConfig)) githubTest {
	t.Helper()
	gh := githubfake.New(t)
	clock := newTestClock()
	capture := &logCapture{}
	cfg := GitHubConfig{
		ClientID: githubfake.ClientID,
		BaseURL:  gh.URL(),
		APIURL:   gh.URL(),
		Policy:   policy,
		Clock:    clock.Now,
		Logger:   capture.logger(),
	}
	if edit != nil {
		edit(&cfg)
	}
	g, err := NewGitHub(cfg)
	if err != nil {
		t.Fatalf("NewGitHub: %v", err)
	}
	return githubTest{g: g, gh: gh, clock: clock, log: capture}
}

// testContext returns a context that ends with the test, or after a timeout
// when a request hangs.
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// start begins a login and fails the test when that does not work.
func (gt githubTest) start(t *testing.T) DeviceStart {
	t.Helper()
	ds, err := gt.g.Start(testContext(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return ds
}

// count returns how many requests of the given route the fake has received.
func (gt githubTest) count(route string) int {
	n := 0
	for _, r := range gt.gh.Requests() {
		if r == route {
			n++
		}
	}
	return n
}

// countPrefix returns how many requests starting with prefix the fake has
// received.
func (gt githubTest) countPrefix(prefix string) int {
	n := 0
	for _, r := range gt.gh.Requests() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

// failOn is a transport that makes the fake fail the first request to one
// path. FailNext alone cannot do that for a request the provider sends in
// the middle of a Poll.
type failOn struct {
	gh     *githubfake.Server
	path   string
	status int
	once   sync.Once
}

func (f *failOn) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == f.path {
		f.once.Do(func() { f.gh.FailNext(f.status) })
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestNewGitHub(t *testing.T) {
	valid := Policy{AllowedUsers: []string{"alice"}}
	cases := []struct {
		name    string
		cfg     GitHubConfig
		wantErr string // substring; empty means valid
	}{
		{"defaults", GitHubConfig{ClientID: "Iv1.x", Policy: valid}, ""},
		{
			"enterprise urls with trailing slashes",
			GitHubConfig{ClientID: "Iv1.x", Policy: valid, BaseURL: "https://github.example/", APIURL: "https://github.example/api/v3/"},
			"",
		},
		{"no client id", GitHubConfig{Policy: valid}, "client id"},
		{"policy allows nobody", GitHubConfig{ClientID: "Iv1.x"}, "allows nobody"},
		{"relative base url", GitHubConfig{ClientID: "Iv1.x", Policy: valid, BaseURL: "github.example"}, "base url"},
		{"base url with another scheme", GitHubConfig{ClientID: "Iv1.x", Policy: valid, BaseURL: "ftp://github.example"}, "base url"},
		{"api url without a host", GitHubConfig{ClientID: "Iv1.x", Policy: valid, APIURL: "https://"}, "api url"},
		{"api url that does not parse", GitHubConfig{ClientID: "Iv1.x", Policy: valid, APIURL: "https://bad host"}, "api url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, err := NewGitHub(tc.cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("NewGitHub = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewGitHub: %v", err)
			}
			if g.Name() != ProviderGitHub || ProviderGitHub != "github" {
				t.Errorf("Name = %q, want github", g.Name())
			}
			wantBase, wantAPI := "https://github.com", "https://api.github.com"
			if tc.cfg.BaseURL != "" {
				wantBase, wantAPI = "https://github.example", "https://github.example/api/v3"
			}
			if g.baseURL != wantBase || g.apiURL != wantAPI {
				t.Errorf("urls = %q, %q, want %q, %q", g.baseURL, g.apiURL, wantBase, wantAPI)
			}
		})
	}
}

// TestNewGitHubLeavesTheCallersClientAlone checks that the provider turns
// redirects off on its own copy of the HTTP client.
func TestNewGitHubLeavesTheCallersClientAlone(t *testing.T) {
	client := &http.Client{Timeout: time.Minute}
	g, err := NewGitHub(GitHubConfig{ClientID: "Iv1.x", Policy: Policy{AllowedUsers: []string{"alice"}}, HTTPClient: client})
	if err != nil {
		t.Fatalf("NewGitHub: %v", err)
	}
	if client.CheckRedirect != nil {
		t.Error("the caller's client was changed")
	}
	if g.client.CheckRedirect == nil || g.client.Timeout != time.Minute {
		t.Error("the provider's client does not refuse redirects, or lost the caller's timeout")
	}
}

func TestGitHubAllowed(t *testing.T) {
	gt := newGitHubTest(t, Policy{
		AllowedOrgs:  []string{"example-org"},
		AllowedUsers: []string{"alice"},
		DeniedUsers:  []string{"mallory"},
	}, nil)
	cases := []struct {
		name string
		id   Identity
		want error
	}{
		{"allowed user", Identity{Login: "alice", Provider: ProviderGitHub, Via: ViaUser}, nil},
		{"admitted through an allowed org", Identity{Login: "bob", Provider: ProviderGitHub, Via: ViaOrg("example-org")}, nil},
		{"admitted through an org that is gone", Identity{Login: "bob", Provider: ProviderGitHub, Via: ViaOrg("old-org")}, ErrNotAllowed},
		{"denied user", Identity{Login: "mallory", Provider: ProviderGitHub, Via: ViaOrg("example-org")}, ErrNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gt.g.Allowed(tc.id); !errors.Is(err, tc.want) {
				t.Fatalf("Allowed = %v, want %v", err, tc.want)
			}
		})
	}
	if n := len(gt.gh.Requests()); n != 0 {
		t.Fatalf("Allowed sent %d requests to GitHub, want none", n)
	}
}

func TestGitHubLogin(t *testing.T) {
	cases := []struct {
		name      string
		policy    Policy
		approver  string
		want      Identity
		wantErr   error
		wantScope string
		// wantAsked is the number of membership lookups the login costs.
		wantAsked int
	}{
		{
			name:     "allowed user",
			policy:   Policy{AllowedUsers: []string{"alice"}},
			approver: "alice",
			want:     Identity{Login: "alice", Provider: ProviderGitHub, Subject: "1001", Via: ViaUser},
		},
		{
			name:      "allowed user is not asked about orgs",
			policy:    Policy{AllowedUsers: []string{"ALICE"}, AllowedOrgs: []string{"example-org"}},
			approver:  "alice",
			want:      Identity{Login: "alice", Provider: ProviderGitHub, Subject: "1001", Via: ViaUser},
			wantScope: scopeReadOrg,
		},
		{
			name:      "org member",
			policy:    Policy{AllowedOrgs: []string{"example-org"}},
			approver:  "bob",
			want:      Identity{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: "org:example-org"},
			wantScope: scopeReadOrg,
			wantAsked: 1,
		},
		{
			name:      "member of the second allowed org, spelled as the policy spells it",
			policy:    Policy{AllowedOrgs: []string{"other-org", "Example-Org"}},
			approver:  "bob",
			want:      Identity{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: "org:Example-Org"},
			wantScope: scopeReadOrg,
			wantAsked: 2,
		},
		{
			name:     "a login in another case is lowercased",
			policy:   Policy{AllowedUsers: []string{"carol"}},
			approver: "Carol",
			want:     Identity{Login: "carol", Provider: ProviderGitHub, Subject: "1003", Via: ViaUser},
		},
		{
			name:     "not on the allowlist",
			policy:   Policy{AllowedUsers: []string{"alice"}},
			approver: "bob",
			wantErr:  ErrNotAllowed,
		},
		{
			name:      "not a member of an allowed org",
			policy:    Policy{AllowedOrgs: []string{"other-org"}},
			approver:  "bob",
			wantErr:   ErrNotAllowed,
			wantScope: scopeReadOrg,
			wantAsked: 1,
		},
		{
			name:      "denied user who is an org member",
			policy:    Policy{AllowedOrgs: []string{"example-org"}, DeniedUsers: []string{"bob"}},
			approver:  "bob",
			wantErr:   ErrNotAllowed,
			wantScope: scopeReadOrg,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gt := newGitHubTest(t, tc.policy, nil)
			gt.gh.AddUser("alice", 1001)
			gt.gh.AddUser("bob", 1002, "example-org")
			gt.gh.AddUser("Carol", 1003)

			ds := gt.start(t)
			if ds.Handle == "" || ds.UserCode == "" || ds.VerificationURI != gt.gh.URL()+"/login/device" {
				t.Fatalf("Start = %+v", ds)
			}
			if ds.Interval != 5*time.Second || ds.ExpiresIn != 15*time.Minute {
				t.Fatalf("Start: interval %v, expires in %v, want 5s and 15m", ds.Interval, ds.ExpiresIn)
			}
			if got := gt.gh.Scope(ds.UserCode); got != tc.wantScope {
				t.Fatalf("requested scope = %q, want %q", got, tc.wantScope)
			}
			gt.gh.Approve(ds.UserCode, tc.approver)

			id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
			if pending {
				t.Fatal("Poll: still pending after the approval")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Poll error = %v, want %v", err, tc.wantErr)
			}
			if id != tc.want {
				t.Fatalf("Poll identity = %+v, want %+v", id, tc.want)
			}
			if got := gt.countPrefix("GET /user/memberships/orgs/"); got != tc.wantAsked {
				t.Fatalf("membership lookups = %d, want %d (%v)", got, tc.wantAsked, gt.gh.Requests())
			}

			// The handle is spent, whether the login was admitted or not.
			if _, _, err := gt.g.Poll(testContext(t), ds.Handle); !errors.Is(err, ErrUnknownHandle) {
				t.Fatalf("second Poll = %v, want ErrUnknownHandle", err)
			}
			if got := gt.count(tokenRoute); got != 1 {
				t.Fatalf("token requests = %d, want 1: a spent handle must not reach GitHub", got)
			}
		})
	}
}

func TestGitHubPollPendingThenApproved(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
	gt.gh.AddUser("alice", 1001)
	ds := gt.start(t)

	for i := range 3 {
		id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
		if err != nil || !pending || id != (Identity{}) {
			t.Fatalf("poll %d = %+v, %v, %v, want pending", i, id, pending, err)
		}
		gt.clock.Advance(ds.Interval)
	}
	gt.gh.Approve(ds.UserCode, "alice")
	id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
	if err != nil || pending || id.Login != "alice" {
		t.Fatalf("Poll after the approval = %+v, %v, %v", id, pending, err)
	}
	if got := gt.count(tokenRoute); got != 4 {
		t.Fatalf("token requests = %d, want 4", got)
	}
}

// TestGitHubPollHonoursTheInterval checks that a poll that comes early
// answers pending without a request to GitHub.
func TestGitHubPollHonoursTheInterval(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
	ds := gt.start(t)

	steps := []struct {
		advance   time.Duration
		wantCalls int
	}{
		{0, 1},                       // the first poll goes out at once
		{0, 1},                       // at once again: early
		{4 * time.Second, 1},         // 4s after the request: early
		{time.Second, 2},             // 5s: due
		{4999 * time.Millisecond, 2}, // just short of the interval
		{time.Millisecond, 3},
	}
	for i, step := range steps {
		gt.clock.Advance(step.advance)
		if _, pending, err := gt.g.Poll(testContext(t), ds.Handle); err != nil || !pending {
			t.Fatalf("step %d: Poll = pending %v, %v, want pending", i, pending, err)
		}
		if got := gt.count(tokenRoute); got != step.wantCalls {
			t.Fatalf("step %d: token requests = %d, want %d", i, got, step.wantCalls)
		}
	}
}

func TestGitHubPollSlowDown(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
	gt.gh.AddUser("alice", 1001)
	ds := gt.start(t)
	gt.gh.SetSlowDown()

	if _, pending, err := gt.g.Poll(testContext(t), ds.Handle); err != nil || !pending {
		t.Fatalf("Poll answered slow_down = pending %v, %v, want pending", pending, err)
	}
	gt.gh.Approve(ds.UserCode, "alice")

	// The old interval is not enough any more.
	gt.clock.Advance(5 * time.Second)
	if _, pending, err := gt.g.Poll(testContext(t), ds.Handle); err != nil || !pending {
		t.Fatalf("Poll after the old interval = pending %v, %v, want pending", pending, err)
	}
	if got := gt.count(tokenRoute); got != 1 {
		t.Fatalf("token requests = %d, want 1: the poll came before the longer interval", got)
	}

	gt.clock.Advance(5 * time.Second)
	id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
	if err != nil || pending || id.Login != "alice" {
		t.Fatalf("Poll after the longer interval = %+v, %v, %v", id, pending, err)
	}
}

// TestGitHubPollSlowDownInterval checks which interval a slow_down answer
// leaves behind: the one GitHub names when it is longer than the current
// one, and five seconds more than the current one otherwise.
func TestGitHubPollSlowDownInterval(t *testing.T) {
	cases := []struct {
		name  string
		reply string
		want  time.Duration
	}{
		{"no interval named", `{"error":"slow_down"}`, 10 * time.Second},
		{"a longer interval named", `{"error":"slow_down","interval":30}`, 30 * time.Second},
		{"a shorter interval named", `{"error":"slow_down","interval":3}`, 10 * time.Second},
		{"the same interval named", `{"error":"slow_down","interval":5}`, 10 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := stubGitHub(t, map[string]http.HandlerFunc{
				"POST /login/device/code": jsonReply(stubDeviceCode),
				tokenRoute:                jsonReply(tc.reply),
			})
			g := newStubProvider(t, srv, Policy{AllowedUsers: []string{"alice"}})
			ds, err := g.Start(testContext(t))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if _, pending, err := g.Poll(testContext(t), ds.Handle); err != nil || !pending {
				t.Fatalf("Poll = pending %v, %v, want pending", pending, err)
			}
			p := g.logins.pending[ds.Handle]
			if p == nil {
				t.Fatal("the login is not pending any more")
			}
			if p.interval != tc.want || !p.nextPoll.Equal(g.now().Add(tc.want)) {
				t.Fatalf("interval = %v, next poll in %v, want %v for both",
					p.interval, p.nextPoll.Sub(g.now()), tc.want)
			}
		})
	}
}

func TestGitHubPollEndedLogins(t *testing.T) {
	cases := []struct {
		name string
		end  func(gt githubTest, ds DeviceStart)
		// wantCalls is the number of token requests the first Poll costs.
		wantCalls int
	}{
		{"denied by the user", func(gt githubTest, ds DeviceStart) { gt.gh.Deny(ds.UserCode) }, 1},
		{"expired at GitHub", func(gt githubTest, ds DeviceStart) { gt.gh.Expire(ds.UserCode) }, 1},
		{"expired here", func(gt githubTest, ds DeviceStart) { gt.clock.Advance(ds.ExpiresIn) }, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
			ds := gt.start(t)
			tc.end(gt, ds)

			for i := range 2 {
				id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
				if !errors.Is(err, ErrUnknownHandle) || pending || id != (Identity{}) {
					t.Fatalf("poll %d = %+v, %v, %v, want ErrUnknownHandle", i, id, pending, err)
				}
				gt.clock.Advance(ds.Interval)
			}
			if got := gt.count(tokenRoute); got != tc.wantCalls {
				t.Fatalf("token requests = %d, want %d", got, tc.wantCalls)
			}
			if n := len(gt.g.logins.pending); n != 0 {
				t.Fatalf("%d logins still pending, want none", n)
			}
		})
	}
}

func TestGitHubPollUnknownHandle(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
	gt.start(t)
	for _, handle := range []string{"", "never-issued"} {
		if _, pending, err := gt.g.Poll(testContext(t), handle); !errors.Is(err, ErrUnknownHandle) || pending {
			t.Errorf("Poll(%q) = pending %v, %v, want ErrUnknownHandle", handle, pending, err)
		}
	}
	if got := gt.count(tokenRoute); got != 0 {
		t.Fatalf("token requests = %d, want none", got)
	}
}

func TestGitHubStartForgetsExpiredLogins(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, nil)
	first := gt.start(t)
	gt.clock.Advance(10 * time.Minute)
	second := gt.start(t)
	if first.Handle == second.Handle {
		t.Fatal("two logins share a handle")
	}
	if n := len(gt.g.logins.pending); n != 2 {
		t.Fatalf("pending = %d, want 2", n)
	}

	// The first login is past its 15 minutes now, the second is not.
	gt.clock.Advance(5 * time.Minute)
	third := gt.start(t)
	if n := len(gt.g.logins.pending); n != 2 {
		t.Fatalf("pending = %d, want 2 (the first one forgotten)", n)
	}
	if _, kept := gt.g.logins.pending[first.Handle]; kept {
		t.Fatal("the expired login is still pending")
	}
	for _, ds := range []DeviceStart{second, third} {
		if _, pending, err := gt.g.Poll(testContext(t), ds.Handle); err != nil || !pending {
			t.Fatalf("a live login answered pending %v, %v", pending, err)
		}
	}
}

func TestGitHubWrongClientID(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedUsers: []string{"alice"}}, func(cfg *GitHubConfig) {
		cfg.ClientID = "Iv1.not-the-app"
	})
	_, err := gt.g.Start(testContext(t))
	if err == nil || isSentinel(err) {
		t.Fatalf("Start = %v, want a plain error", err)
	}
	if !strings.Contains(err.Error(), "status 404") {
		t.Fatalf("Start = %v, want it to name the status", err)
	}
	if n := len(gt.g.logins.pending); n != 0 {
		t.Fatalf("pending = %d, want none", n)
	}
}

// isSentinel reports whether err wraps one of the package's sentinels. A
// failure to reach GitHub must wrap none: it is neither a refusal nor a dead
// handle.
func isSentinel(err error) bool {
	return errors.Is(err, ErrNotAllowed) || errors.Is(err, ErrUnknownHandle) || errors.Is(err, ErrUnsupported)
}

func TestGitHubServerErrors(t *testing.T) {
	policy := Policy{AllowedOrgs: []string{"example-org"}}

	t.Run("device code", func(t *testing.T) {
		gt := newGitHubTest(t, policy, nil)
		gt.gh.FailNext(http.StatusInternalServerError)
		if _, err := gt.g.Start(testContext(t)); err == nil || isSentinel(err) {
			t.Fatalf("Start = %v, want a plain error", err)
		}
		if n := len(gt.g.logins.pending); n != 0 {
			t.Fatalf("pending = %d, want none", n)
		}
	})

	t.Run("token poll: the handle survives", func(t *testing.T) {
		gt := newGitHubTest(t, policy, nil)
		gt.gh.AddUser("bob", 1002, "example-org")
		ds := gt.start(t)
		gt.gh.Approve(ds.UserCode, "bob")

		gt.gh.FailNext(http.StatusBadGateway)
		_, pending, err := gt.g.Poll(testContext(t), ds.Handle)
		if err == nil || pending || isSentinel(err) {
			t.Fatalf("Poll = pending %v, %v, want a plain error", pending, err)
		}
		gt.clock.Advance(ds.Interval)
		id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
		if err != nil || pending || id.Login != "bob" {
			t.Fatalf("Poll after the failure = %+v, %v, %v", id, pending, err)
		}
	})

	afterGrant := []struct {
		name   string
		path   string
		status int
	}{
		{"user lookup", "/user", http.StatusInternalServerError},
		{"user lookup refused", "/user", http.StatusUnauthorized},
		{"membership lookup", "/user/memberships/orgs/example-org", http.StatusServiceUnavailable},
		{"membership lookup forbidden by the org", "/user/memberships/orgs/example-org", http.StatusForbidden},
	}
	for _, tc := range afterGrant {
		t.Run(tc.name+": the handle is spent", func(t *testing.T) {
			breakAt := &failOn{path: tc.path, status: tc.status}
			gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) {
				cfg.HTTPClient = &http.Client{Transport: breakAt}
			})
			breakAt.gh = gt.gh
			gt.gh.AddUser("bob", 1002, "example-org")
			ds := gt.start(t)
			gt.gh.Approve(ds.UserCode, "bob")

			id, pending, err := gt.g.Poll(testContext(t), ds.Handle)
			if err == nil || pending || isSentinel(err) || id != (Identity{}) {
				t.Fatalf("Poll = %+v, %v, %v, want a plain error", id, pending, err)
			}
			if want := fmt.Sprintf("status %d", tc.status); !strings.Contains(err.Error(), want) {
				t.Fatalf("Poll = %v, want it to name %s", err, want)
			}
			gt.clock.Advance(ds.Interval)
			if _, _, err := gt.g.Poll(testContext(t), ds.Handle); !errors.Is(err, ErrUnknownHandle) {
				t.Fatalf("Poll after the failure = %v, want ErrUnknownHandle", err)
			}
		})
	}
}

// TestGitHubConcurrentPollsSendOneRequest checks that polls for one handle
// that overlap do not hammer GitHub: only the first one goes out.
func TestGitHubConcurrentPollsSendOneRequest(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	// The interval is zero, so nothing but the poll in flight holds a second
	// poll back.
	srv := stubGitHub(t, map[string]http.HandlerFunc{
		"POST /login/device/code": jsonReply(`{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/login/device","expires_in":900,"interval":0}`),
		tokenRoute: func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				close(entered)
				<-release
			}
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
		},
	})
	// Registered after the stub, so it runs before the stub closes: a test
	// that fails halfway must not leave the held request hanging.
	letGo := sync.OnceFunc(func() { close(release) })
	t.Cleanup(letGo)
	g := newStubProvider(t, srv, Policy{AllowedUsers: []string{"alice"}})
	ds, err := g.Start(testContext(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	type result struct {
		pending bool
		err     error
	}
	first := make(chan result, 1)
	ctx := testContext(t)
	go func() {
		_, pending, err := g.Poll(ctx, ds.Handle)
		first <- result{pending, err}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first poll never reached GitHub")
	}

	// The first poll is at GitHub. A second one answers at once, without a
	// request of its own.
	if _, pending, err := g.Poll(ctx, ds.Handle); err != nil || !pending {
		t.Fatalf("overlapping Poll = pending %v, %v, want pending", pending, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("token requests while a poll is in flight = %d, want 1", got)
	}
	letGo()
	select {
	case r := <-first:
		if r.err != nil || !r.pending {
			t.Fatalf("first Poll = pending %v, %v, want pending", r.pending, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first poll never returned")
	}

	// With the first poll back, the next one goes out again.
	if _, pending, err := g.Poll(ctx, ds.Handle); err != nil || !pending {
		t.Fatalf("Poll after the first one returned = pending %v, %v, want pending", pending, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("token requests = %d, want 2", got)
	}
}

// stubGitHub serves canned replies for the routes given as "METHOD /path";
// any other request fails the test.
func stubGitHub(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, ok := routes[r.Method+" "+r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// jsonReply answers 200 with a fixed JSON body.
func jsonReply(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func newStubProvider(t *testing.T, srv *httptest.Server, policy Policy) *GitHub {
	t.Helper()
	g, err := NewGitHub(GitHubConfig{
		ClientID: "Iv1.stub",
		BaseURL:  srv.URL,
		APIURL:   srv.URL,
		Policy:   policy,
		Clock:    newTestClock().Now,
	})
	if err != nil {
		t.Fatalf("NewGitHub: %v", err)
	}
	return g
}

const stubDeviceCode = `{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/login/device","expires_in":900,"interval":5}`

func TestGitHubStartOddReplies(t *testing.T) {
	cases := []struct {
		name         string
		reply        string
		wantErr      string // substring; empty means a started login
		wantInterval time.Duration
	}{
		{"complete", stubDeviceCode, "", 5 * time.Second},
		{
			"no interval means five seconds",
			`{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/login/device","expires_in":900}`,
			"", 5 * time.Second,
		},
		{
			"interval zero is taken as given",
			`{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/login/device","expires_in":900,"interval":0}`,
			"", 0,
		},
		{
			"negative interval means five seconds",
			`{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/login/device","expires_in":900,"interval":-1}`,
			"", 5 * time.Second,
		},
		{"no device code", `{"user_code":"UC","verification_uri":"https://github.example/x","expires_in":900}`, "incomplete reply", 0},
		{"no user code", `{"device_code":"dc","verification_uri":"https://github.example/x","expires_in":900}`, "incomplete reply", 0},
		{"no verification uri", `{"device_code":"dc","user_code":"UC","expires_in":900}`, "incomplete reply", 0},
		{"no lifetime", `{"device_code":"dc","user_code":"UC","verification_uri":"https://github.example/x"}`, "incomplete reply", 0},
		{"device flow disabled on the app", `{"error":"device_flow_disabled"}`, "device_flow_disabled", 0},
		{"an error that is not a code is not repeated", `{"error":"Not a code: dc-secret"}`, "an unrecognised error", 0},
		{"not json", `device_code=dc-secret&user_code=UC`, "not the expected JSON", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := stubGitHub(t, map[string]http.HandlerFunc{"POST /login/device/code": jsonReply(tc.reply)})
			g := newStubProvider(t, srv, Policy{AllowedUsers: []string{"alice"}})
			ds, err := g.Start(testContext(t))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || isSentinel(err) {
					t.Fatalf("Start = %v, want a plain error containing %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "dc-secret") {
					t.Fatalf("the error repeats a part of the reply: %v", err)
				}
				if n := len(g.logins.pending); n != 0 {
					t.Fatalf("pending = %d, want none", n)
				}
				return
			}
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if ds.Interval != tc.wantInterval || ds.UserCode != "UC" {
				t.Fatalf("Start = %+v, want interval %v", ds, tc.wantInterval)
			}
		})
	}
}

func TestGitHubPollOddReplies(t *testing.T) {
	const granted = `{"access_token":"gho_stub-secret","token_type":"bearer","scope":"read:org"}`
	alice := Policy{AllowedUsers: []string{"alice"}}
	org := Policy{AllowedOrgs: []string{"example-org"}}
	cases := []struct {
		name       string
		policy     Policy
		token      string // reply of the token route
		user       string // reply of GET /user; empty means the route is not expected
		membership string // reply of the membership route; empty means not expected
		wantErr    string // substring of a plain error
		wantIs     error  // a sentinel the error wraps
		wantLogin  string
		// wantKept says the handle is still pending afterwards.
		wantKept bool
	}{
		{name: "empty token reply", policy: alice, token: `{}`, wantErr: "incomplete reply", wantKept: true},
		{
			name: "app credentials refused", policy: alice, token: `{"error":"incorrect_client_credentials"}`,
			wantErr: "incorrect_client_credentials", wantKept: true,
		},
		{
			name: "form-encoded token reply", policy: alice, token: `access_token=gho_stub-secret&token_type=bearer`,
			wantErr: "not the expected JSON", wantKept: true,
		},
		{
			name: "an error that is not a code is not repeated", policy: alice, token: `{"error":"gho_stub-secret"}`,
			wantErr: "an unrecognised error", wantKept: true,
		},
		{name: "user without an id", policy: alice, token: granted, user: `{"login":"alice"}`, wantErr: "no usable login and id"},
		{name: "user without a login", policy: alice, token: granted, user: `{"id":1001}`, wantErr: "no usable login and id"},
		{
			name: "a login that is not a valid peerbus login", policy: alice, token: granted,
			user: `{"login":"alice+example","id":1001}`, wantErr: "no usable login and id",
		},
		{name: "user reply that is not json", policy: alice, token: granted, user: `<html>`, wantErr: "not the expected JSON"},
		{
			name: "a login with an underscore", policy: Policy{AllowedUsers: []string{"alice_example"}}, token: granted,
			user: `{"login":"Alice_example","id":1001}`, wantLogin: "alice_example",
		},
		{
			name: "active membership", policy: org, token: granted, user: `{"login":"bob","id":1002}`,
			membership: `{"state":"active"}`, wantLogin: "bob",
		},
		{
			name: "an invitation that was not accepted is no membership", policy: org, token: granted,
			user: `{"login":"bob","id":1002}`, membership: `{"state":"pending"}`, wantIs: ErrNotAllowed,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]http.HandlerFunc{
				"POST /login/device/code": jsonReply(stubDeviceCode),
				tokenRoute:                jsonReply(tc.token),
			}
			if tc.user != "" {
				routes[userRoute] = jsonReply(tc.user)
			}
			if tc.membership != "" {
				routes["GET /user/memberships/orgs/example-org"] = jsonReply(tc.membership)
			}
			g := newStubProvider(t, stubGitHub(t, routes), tc.policy)
			ds, err := g.Start(testContext(t))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}

			id, pending, err := g.Poll(testContext(t), ds.Handle)
			if pending {
				t.Fatal("Poll: pending")
			}
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || isSentinel(err) {
					t.Fatalf("Poll = %v, want a plain error containing %q", err, tc.wantErr)
				}
			case tc.wantIs != nil:
				if !errors.Is(err, tc.wantIs) {
					t.Fatalf("Poll = %v, want %v", err, tc.wantIs)
				}
			default:
				if err != nil || id.Login != tc.wantLogin || id.Provider != ProviderGitHub {
					t.Fatalf("Poll = %+v, %v, want login %q", id, err, tc.wantLogin)
				}
			}
			if err != nil && strings.Contains(err.Error(), "gho_stub-secret") {
				t.Fatalf("the error holds the GitHub token: %v", err)
			}
			if _, kept := g.logins.pending[ds.Handle]; kept != tc.wantKept {
				t.Fatalf("handle still pending = %v, want %v", kept, tc.wantKept)
			}
		})
	}
}

// TestGitHubFollowsNoRedirect checks that a token never travels along a
// redirect: a redirected request fails where it is.
func TestGitHubFollowsNoRedirect(t *testing.T) {
	elsewhere := stubGitHub(t, nil) // any request here fails the test
	srv := stubGitHub(t, map[string]http.HandlerFunc{
		"POST /login/device/code": jsonReply(stubDeviceCode),
		tokenRoute:                jsonReply(`{"access_token":"gho_stub-secret"}`),
		userRoute: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/user", http.StatusFound)
		},
	})
	g := newStubProvider(t, srv, Policy{AllowedUsers: []string{"alice"}})
	ds, err := g.Start(testContext(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	_, _, err = g.Poll(testContext(t), ds.Handle)
	if err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("Poll = %v, want an error naming status 302", err)
	}
}

// TestGitHubNeverLeaksAToken runs logins that succeed, are refused and fail
// halfway, plus a re-check with a bad org token, and then looks for every
// secret GitHub handed out in what the provider returned and logged.
func TestGitHubNeverLeaksAToken(t *testing.T) {
	policy := Policy{AllowedOrgs: []string{"example-org"}, AllowedUsers: []string{"alice"}}
	breakAt := &failOn{}
	gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) {
		cfg.HTTPClient = &http.Client{Transport: breakAt}
		cfg.OrgToken = testOrgToken
	})
	breakAt.gh = gt.gh
	gt.gh.AddUser("alice", 1001)
	gt.gh.AddUser("bob", 1002, "example-org")
	gt.gh.AddUser("carol", 1003)

	var said []string // every error text
	var secrets []string
	note := func(err error) {
		if err != nil {
			said = append(said, err.Error())
		}
	}
	login := func(approver string) {
		ds := gt.start(t)
		gt.g.logins.mu.Lock()
		secrets = append(secrets, gt.g.logins.pending[ds.Handle].deviceCode)
		gt.g.logins.mu.Unlock()
		gt.gh.Approve(ds.UserCode, approver)
		_, _, err := gt.g.Poll(testContext(t), ds.Handle)
		note(err)
		_, _, err = gt.g.Poll(testContext(t), ds.Handle)
		note(err)
	}

	login("alice") // admitted as a user
	login("bob")   // admitted through the org
	login("carol") // refused
	*breakAt = failOn{gh: gt.gh, path: "/user", status: http.StatusInternalServerError}
	login("alice") // fails at the user lookup
	*breakAt = failOn{gh: gt.gh, path: "/user/memberships/orgs/example-org", status: http.StatusForbidden}
	login("bob") // fails at the membership lookup

	// A denied and an expired login, and a failed token poll.
	ds := gt.start(t)
	gt.gh.Deny(ds.UserCode)
	_, _, err := gt.g.Poll(testContext(t), ds.Handle)
	note(err)
	ds = gt.start(t)
	gt.gh.FailNext(http.StatusBadGateway)
	_, _, err = gt.g.Poll(testContext(t), ds.Handle)
	note(err)

	// The fake accepts no org token here, so the re-check is refused.
	_, _, err = gt.g.Recheck(testContext(t), []Identity{
		{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: ViaOrg("example-org")},
	})
	note(err)

	tokens := gt.gh.Tokens()
	if len(tokens) != 5 {
		t.Fatalf("the fake issued %d tokens, want 5", len(tokens))
	}
	if len(said) < 8 {
		t.Fatalf("only %d errors were collected, the scenario did not run as written: %q", len(said), said)
	}
	secrets = append(secrets, tokens...)
	secrets = append(secrets, testOrgToken)
	logged := gt.log.String()
	for _, want := range []string{"github login admitted", "github login refused", "github login failed"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %q, so it was not captured:\n%s", want, logged)
		}
	}
	for _, secret := range secrets {
		if strings.Contains(logged, secret) {
			t.Errorf("the log holds the secret %q:\n%s", secret, logged)
		}
		for _, text := range said {
			if strings.Contains(text, secret) {
				t.Errorf("an error holds the secret %q: %s", secret, text)
			}
		}
	}
}

func TestGitHubRecheck(t *testing.T) {
	twoOrgs := Policy{AllowedOrgs: []string{"example-org", "other-org"}, AllowedUsers: []string{"dave"}}
	// ids are the numeric ids of the accounts at GitHub; an identity carries
	// the id of the account it was admitted as.
	ids := map[string]int64{"bob": 2001, "carol": 2002, "erin": 2003, "dave": 2004}
	member := func(login, org string) Identity {
		return Identity{
			Login: login, Provider: ProviderGitHub, Via: ViaOrg(org),
			Subject: strconv.FormatInt(ids[strings.ToLower(login)], 10),
		}
	}
	cases := []struct {
		name   string
		policy Policy
		// orgs maps a login to the orgs it belongs to at GitHub.
		orgs map[string][]string
		// change is what happens at GitHub after the identities were
		// admitted.
		change        func(gh *githubfake.Server)
		identities    []Identity
		wantConfirmed []Identity
		wantRevoke    []string
		// wantRequests are the checks sent, in order.
		wantRequests []string
	}{
		{
			name:          "still a member",
			policy:        twoOrgs,
			orgs:          map[string][]string{"bob": {"example-org"}},
			identities:    []Identity{member("bob", "example-org")},
			wantConfirmed: []Identity{member("bob", "example-org")},
			wantRequests:  []string{"GET /orgs/example-org/members/bob", "GET /users/bob"},
		},
		{
			// The account was renamed, another member took its login, and
			// the account itself left the org. A check by name alone finds a
			// member called bob and keeps the access of the one who left.
			name:   "the login is another member's account now",
			policy: twoOrgs,
			orgs:   map[string][]string{"bob": nil},
			change: func(gh *githubfake.Server) {
				gh.Rename("bob", "bob-before")
				gh.AddUser("bob", 2999, "example-org")
			},
			identities:   []Identity{member("bob", "example-org")},
			wantRevoke:   []string{"bob"},
			wantRequests: []string{"GET /orgs/example-org/members/bob", "GET /users/bob"},
		},
		{
			name:   "the login is another member's account now, and the first one is still a member",
			policy: twoOrgs,
			orgs:   map[string][]string{"bob": {"other-org"}},
			change: func(gh *githubfake.Server) {
				gh.Rename("bob", "bob-before")
				gh.AddUser("bob", 2999, "example-org")
			},
			identities:   []Identity{member("bob", "example-org")},
			wantRevoke:   []string{"bob"},
			wantRequests: []string{"GET /orgs/example-org/members/bob", "GET /users/bob"},
		},
		{
			name:         "a renamed account whose login nobody took",
			policy:       twoOrgs,
			orgs:         map[string][]string{"bob": {"example-org"}},
			change:       func(gh *githubfake.Server) { gh.Rename("bob", "bob-before") },
			identities:   []Identity{member("bob", "example-org")},
			wantRevoke:   []string{"bob"},
			wantRequests: []string{"GET /orgs/example-org/members/bob", "GET /orgs/other-org/members/bob"},
		},
		{
			name:         "removed from the org",
			policy:       twoOrgs,
			orgs:         map[string][]string{"bob": nil},
			identities:   []Identity{member("bob", "example-org")},
			wantRevoke:   []string{"bob"},
			wantRequests: []string{"GET /orgs/example-org/members/bob", "GET /orgs/other-org/members/bob"},
		},
		{
			name:         "an account that is gone",
			policy:       twoOrgs,
			identities:   []Identity{member("bob", "example-org")},
			wantRevoke:   []string{"bob"},
			wantRequests: []string{"GET /orgs/example-org/members/bob", "GET /orgs/other-org/members/bob"},
		},
		{
			name:          "moved to another allowed org",
			policy:        twoOrgs,
			orgs:          map[string][]string{"bob": {"other-org"}},
			identities:    []Identity{member("bob", "example-org")},
			wantConfirmed: []Identity{member("bob", "other-org")},
			wantRequests: []string{
				"GET /orgs/example-org/members/bob", "GET /orgs/other-org/members/bob", "GET /users/bob",
			},
		},
		{
			name:          "the org of the admission is asked first and kept",
			policy:        twoOrgs,
			orgs:          map[string][]string{"bob": {"example-org", "other-org"}},
			identities:    []Identity{member("bob", "other-org")},
			wantConfirmed: []Identity{member("bob", "other-org")},
			wantRequests:  []string{"GET /orgs/other-org/members/bob", "GET /users/bob"},
		},
		{
			name:          "admitted through an org that is not allowed any more",
			policy:        twoOrgs,
			orgs:          map[string][]string{"bob": {"old-org", "other-org"}},
			identities:    []Identity{member("bob", "old-org")},
			wantConfirmed: []Identity{member("bob", "other-org")},
			wantRequests: []string{
				"GET /orgs/example-org/members/bob", "GET /orgs/other-org/members/bob", "GET /users/bob",
			},
		},
		{
			name:          "the via takes the policy's spelling of the org",
			policy:        Policy{AllowedOrgs: []string{"Example-Org"}},
			orgs:          map[string][]string{"bob": {"example-org"}},
			identities:    []Identity{member("bob", "example-org")},
			wantConfirmed: []Identity{member("bob", "Example-Org")},
			wantRequests:  []string{"GET /orgs/Example-Org/members/bob", "GET /users/bob"},
		},
		{
			name:   "several identities, each decided on its own",
			policy: twoOrgs,
			orgs:   map[string][]string{"bob": {"example-org"}, "carol": nil, "erin": {"other-org"}},
			identities: []Identity{
				member("bob", "example-org"), member("carol", "example-org"), member("erin", "other-org"),
			},
			wantConfirmed: []Identity{member("bob", "example-org"), member("erin", "other-org")},
			wantRevoke:    []string{"carol"},
			wantRequests: []string{
				"GET /orgs/example-org/members/bob", "GET /users/bob",
				"GET /orgs/example-org/members/carol", "GET /orgs/other-org/members/carol",
				"GET /orgs/other-org/members/erin", "GET /users/erin",
			},
		},
		{
			name:   "identities admitted as users are not queried",
			policy: twoOrgs,
			orgs:   map[string][]string{"dave": nil},
			identities: []Identity{
				{Login: "dave", Provider: ProviderGitHub, Subject: "2004", Via: ViaUser},
			},
		},
		{
			name:       "an allowed user who was admitted through an org is not queried",
			policy:     twoOrgs,
			orgs:       map[string][]string{"dave": nil},
			identities: []Identity{member("Dave", "example-org")},
		},
		{
			name:   "identities of another provider are not queried",
			policy: twoOrgs,
			identities: []Identity{
				{Login: "bob", Provider: ProviderStatic, Subject: "bob", Via: ViaStatic},
				{Login: "carol", Provider: ProviderStatic, Subject: "carol", Via: ViaOrg("example-org")},
			},
		},
		{
			name:       "without an allowed org nobody is asked and nobody revoked",
			policy:     Policy{AllowedUsers: []string{"dave"}},
			identities: []Identity{member("bob", "example-org")},
		},
		{name: "no identities", policy: twoOrgs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gt := newGitHubTest(t, tc.policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
			gt.gh.SetOrgToken(testOrgToken, true)
			for login, orgs := range tc.orgs {
				gt.gh.AddUser(login, ids[login], orgs...)
			}
			if tc.change != nil {
				tc.change(gt.gh)
			}

			confirmed, revoke, err := gt.g.Recheck(testContext(t), tc.identities)
			if err != nil {
				t.Fatalf("Recheck: %v", err)
			}
			if !reflect.DeepEqual(confirmed, tc.wantConfirmed) {
				t.Errorf("confirmed = %+v, want %+v", confirmed, tc.wantConfirmed)
			}
			if got := loginsOf(revoke); !slices.Equal(got, tc.wantRevoke) {
				t.Errorf("revoke = %v, want %v", got, tc.wantRevoke)
			}
			// A revoke names the account that was checked, so that the
			// caller can leave a later holder of the name alone.
			for _, id := range revoke {
				if !slices.Contains(tc.identities, id) {
					t.Errorf("revoke holds %+v, which is not one of the identities checked", id)
				}
			}
			if got := gt.gh.Requests(); !slices.Equal(got, tc.wantRequests) {
				t.Errorf("requests = %v, want %v", got, tc.wantRequests)
			}
		})
	}
}

// TestGitHubRecheckUndecided covers the answers that decide nothing. Each of
// them keeps the login's access: it is neither confirmed nor revoked, and
// the call reports a warning.
func TestGitHubRecheckUndecided(t *testing.T) {
	policy := Policy{AllowedOrgs: []string{"example-org", "other-org"}}
	bob := Identity{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: ViaOrg("example-org")}
	carol := Identity{Login: "carol", Provider: ProviderGitHub, Subject: "1003", Via: ViaOrg("example-org")}

	t.Run("api failure keeps access", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, true)
		gt.gh.AddUser("bob", 1002) // a member of nothing: only the failure keeps bob
		gt.gh.FailNext(http.StatusInternalServerError)

		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{bob})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "status 500") || isSentinel(err) {
			t.Fatalf("Recheck = %v, want a warning naming status 500", err)
		}

		// The next run reaches GitHub and decides.
		_, revoke, err = gt.g.Recheck(testContext(t), []Identity{bob})
		if err != nil || !reflect.DeepEqual(revoke, []Identity{bob}) {
			t.Fatalf("second Recheck: revoke %v, %v, want bob", revoke, err)
		}
	})

	t.Run("a failure in one org does not hide a membership in another", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, true)
		gt.gh.AddUser("bob", 1002, "other-org")
		gt.gh.FailNext(http.StatusBadGateway)

		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{bob})
		want := []Identity{{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: ViaOrg("other-org")}}
		if !reflect.DeepEqual(confirmed, want) || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want bob confirmed through other-org", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "status 502") {
			t.Fatalf("Recheck = %v, want a warning naming status 502", err)
		}
	})

	t.Run("an org token whose owner is not a member keeps every private member", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, false)
		gt.gh.AddUser("bob", 1002, "example-org")
		gt.gh.AddUser("carol", 1003, "example-org")

		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{bob, carol})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "status 302") {
			t.Fatalf("Recheck = %v, want a warning naming status 302", err)
		}
		// One warning per org, with the number of logins it stands for.
		for _, want := range []string{`org "example-org"`, `org "other-org"`, "(2 logins)"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("warning lacks %q: %v", want, err)
			}
		}
		if got := strings.Count(err.Error(), "status 302"); got != 2 {
			t.Errorf("the warning names status 302 %d times, want once per org: %v", got, err)
		}
		// Following the redirect would have ended in a 404 for each of them.
		if got := gt.countPrefix("GET /orgs/example-org/public_members/"); got != 0 {
			t.Fatalf("the redirect was followed %d times", got)
		}
		if got := gt.countPrefix("GET /orgs/"); got != 4 {
			t.Fatalf("member checks = %d, want 4", got)
		}
	})

	t.Run("an account check that fails keeps access", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, true)
		gt.gh.AddUser("bob", 1002, "example-org")
		gt.gh.AddUser("carol", 1003, "example-org")
		gt.gh.FailNextAt("/users/", http.StatusForbidden)

		// bob is a member, and whose account the login is could not be read:
		// neither confirmed (the member may be somebody else) nor revoked
		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{bob, carol})
		if !reflect.DeepEqual(confirmed, []Identity{carol}) || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want only carol confirmed", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "account check: status 403") || isSentinel(err) {
			t.Fatalf("Recheck = %v, want a warning naming the account check and status 403", err)
		}

		// The next run reaches GitHub and decides.
		confirmed, revoke, err = gt.g.Recheck(testContext(t), []Identity{bob})
		if err != nil || !reflect.DeepEqual(confirmed, []Identity{bob}) || len(revoke) != 0 {
			t.Fatalf("second Recheck: confirmed %v, revoke %v, %v, want bob confirmed", confirmed, revoke, err)
		}
	})

	t.Run("an identity without a numeric id keeps access", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, true)
		gt.gh.AddUser("bob", 1002, "example-org")
		noID := bob
		noID.Subject = ""

		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{noID})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "no numeric id to compare") {
			t.Fatalf("Recheck = %v, want a warning about the id", err)
		}
	})

	t.Run("a refused org token keeps access", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken("ghp_another-token", true)
		gt.gh.AddUser("bob", 1002)

		confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{bob})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if err == nil || !strings.Contains(err.Error(), "status 401") {
			t.Fatalf("Recheck = %v, want a warning naming status 401", err)
		}
		if strings.Contains(err.Error(), testOrgToken) {
			t.Fatalf("the warning holds the org token: %v", err)
		}
	})

	t.Run("github unreachable keeps access", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close() // nothing listens here any more
		g, err := NewGitHub(GitHubConfig{
			ClientID: "Iv1.x", BaseURL: srv.URL, APIURL: srv.URL, Policy: policy, OrgToken: testOrgToken,
		})
		if err != nil {
			t.Fatalf("NewGitHub: %v", err)
		}
		confirmed, revoke, err := g.Recheck(testContext(t), []Identity{bob, carol})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if err == nil || isSentinel(err) || strings.Contains(err.Error(), testOrgToken) {
			t.Fatalf("Recheck = %v, want a warning without the org token", err)
		}
	})

	t.Run("a cancelled context keeps access", func(t *testing.T) {
		gt := newGitHubTest(t, policy, func(cfg *GitHubConfig) { cfg.OrgToken = testOrgToken })
		gt.gh.SetOrgToken(testOrgToken, true)
		gt.gh.AddUser("bob", 1002)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		confirmed, revoke, err := gt.g.Recheck(ctx, []Identity{bob, carol})
		if len(confirmed) != 0 || len(revoke) != 0 {
			t.Fatalf("confirmed %v, revoke %v, want neither", confirmed, revoke)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Recheck = %v, want context.Canceled", err)
		}
		if n := len(gt.gh.Requests()); n != 0 {
			t.Fatalf("%d requests were sent after the context ended", n)
		}
	})
}

func TestGitHubRecheckNeedsAnOrgToken(t *testing.T) {
	gt := newGitHubTest(t, Policy{AllowedOrgs: []string{"example-org"}}, nil)
	confirmed, revoke, err := gt.g.Recheck(testContext(t), []Identity{
		{Login: "bob", Provider: ProviderGitHub, Subject: "1002", Via: ViaOrg("example-org")},
	})
	if !errors.Is(err, ErrUnsupported) || confirmed != nil || revoke != nil {
		t.Fatalf("Recheck = %v, %v, %v, want ErrUnsupported", confirmed, revoke, err)
	}
	if n := len(gt.gh.Requests()); n != 0 {
		t.Fatalf("%d requests were sent", n)
	}
}

// loginsOf returns the logins of ids, in order.
func loginsOf(ids []Identity) []string {
	var out []string
	for _, id := range ids {
		out = append(out, id.Login)
	}
	return out
}
