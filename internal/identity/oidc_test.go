package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oidc"
)

const oidcTestRedirect = "https://broker.example/oidc/callback"

var oidcNoRedirect = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// oidcTest is a provider wired to a fake issuer, a hand-moved clock and a
// captured log.
type oidcTest struct {
	o     *OIDC
	fake  *oidcfake.Server
	clock *testClock
	log   *logCapture
}

func usersPolicy() OIDCPolicy { return OIDCPolicy{AllowedUsers: []string{"alice", "bob"}} }

// newOIDCTest builds a provider for policy against a fresh fake with the
// users alice, bob and carol. edit, when not nil, changes the configuration
// before the provider is built.
func newOIDCTest(t *testing.T, policy OIDCPolicy, fakeOpts []oidcfake.Option, edit func(*OIDCConfig)) oidcTest {
	t.Helper()
	clock := newTestClock()
	opts := append([]oidcfake.Option{oidcfake.WithClock(clock.Now), oidcfake.WithRedirectURI(oidcTestRedirect)}, fakeOpts...)
	fake := oidcfake.New(t, opts...)
	for _, name := range []string{"alice", "bob", "carol"} {
		fake.AddUser("sub-"+name, oidcfake.Claims{
			"preferred_username": name,
			"groups":             []string{"eng", "ops"},
			"email":              name + "@example.org",
			"email_verified":     true,
		})
	}
	capture := &logCapture{}
	cfg := OIDCConfig{
		Issuer:       fake.URL(),
		ClientID:     fake.ClientID(),
		ClientSecret: fake.ClientSecret(),
		Policy:       policy,
		RedirectURL:  oidcTestRedirect,
		Recheck:      true,
		Clock:        clock.Now,
		Logger:       capture.logger(),
	}
	if edit != nil {
		edit(&cfg)
	}
	o, err := NewOIDC(testContext(t), cfg)
	if err != nil {
		t.Fatalf("NewOIDC: %v", err)
	}
	return oidcTest{o: o, fake: fake, clock: clock, log: capture}
}

// deviceLogin runs a device login for sub from start to poll.
func (ot oidcTest) deviceLogin(t *testing.T, sub string) (Identity, error) {
	t.Helper()
	ctx := testContext(t)
	ds, err := ot.o.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ot.fake.ApproveDevice(ot.fake.LastUserCode(), sub)
	id, pending, err := ot.o.Poll(ctx, ds.Handle)
	if pending {
		t.Fatal("Poll: still pending after the approval")
	}
	return id, err
}

func (ot oidcTest) mustLogin(t *testing.T, sub string) Identity {
	t.Helper()
	id, err := ot.deviceLogin(t, sub)
	if err != nil {
		t.Fatalf("login of %s: %v", sub, err)
	}
	return id
}

// codeFlow holds the values of one code-flow sign-in.
type codeFlow struct {
	req      CodeRequest
	verifier string
}

func newCodeFlow(n string) codeFlow {
	verifier := "verifier-" + strings.Repeat(n, 40)
	return codeFlow{
		req: CodeRequest{
			RedirectURI:   oidcTestRedirect,
			State:         "state-" + n,
			Nonce:         "nonce-" + n,
			CodeChallenge: oauth.S256(verifier),
		},
		verifier: verifier,
	}
}

// authorize drives the authorize step as a browser does and returns the
// callback's query.
func (ot oidcTest) authorize(t *testing.T, sub string, cf codeFlow) url.Values {
	t.Helper()
	ot.fake.AuthorizeAs(sub)
	target := ot.o.AuthURL(cf.req)
	if target == "" {
		t.Fatal("AuthURL is empty")
	}
	req, err := http.NewRequestWithContext(testContext(t), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := oidcNoRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: status %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc.Query()
}

func (ot oidcTest) exchange(t *testing.T, sub string, cf codeFlow) (Identity, error) {
	t.Helper()
	q := ot.authorize(t, sub, cf)
	if q.Get("state") != cf.req.State || q.Get("code") == "" {
		t.Fatalf("callback query: %v", q)
	}
	return ot.o.Exchange(testContext(t), CodeExchange{
		Code:        q.Get("code"),
		RedirectURI: oidcTestRedirect,
		Verifier:    cf.verifier,
		Nonce:       cf.req.Nonce,
	})
}

// rawTokens runs a device flow against the fake with plain HTTP, without
// the provider, and returns the token answer.
func rawTokens(t *testing.T, ot oidcTest, sub string) map[string]any {
	t.Helper()
	d := ot.o.Discovery()
	post := func(endpoint string, form url.Values) map[string]any {
		resp, err := http.PostForm(endpoint, form)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	dev := post(d.DeviceAuthorizationEndpoint, url.Values{"client_id": {oidcfake.ClientID}})
	ot.fake.ApproveDevice(ot.fake.LastUserCode(), sub)
	return post(d.TokenEndpoint, url.Values{
		"client_id":   {oidcfake.ClientID},
		"grant_type":  {deviceGrantType},
		"device_code": {dev["device_code"].(string)},
	})
}

func TestNewOIDCIssuerShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
	}{
		{"root", ""},
		{"path", "/tenant/x"},
		{"trailing slash", "/tenant/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []oidcfake.Option
			if tc.path != "" {
				opts = append(opts, oidcfake.WithPath(tc.path))
			}
			ot := newOIDCTest(t, usersPolicy(), opts, nil)
			if ot.o.Name() != ProviderOIDC || ot.o.Issuer() != ot.fake.URL() {
				t.Fatalf("name %q issuer %q", ot.o.Name(), ot.o.Issuer())
			}
			id := ot.mustLogin(t, "sub-alice")
			if id.Subject != ot.fake.URL()+"#sub-alice" {
				t.Fatalf("subject %q", id.Subject)
			}
			if !ot.o.DeviceEnabled() || !ot.o.CodeEnabled() {
				t.Fatal("both flows should be on")
			}
		})
	}
}

// stubIssuer serves a hand-made discovery document at the root of its own
// address, with the key set of fake.
func stubIssuer(t *testing.T, fake *oidcfake.Server, edit func(doc map[string]any, base string), routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		doc := map[string]any{
			"issuer":                                base,
			"authorization_endpoint":                base + "/authorize",
			"token_endpoint":                        base + "/token",
			"jwks_uri":                              fake.URL() + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
		}
		if edit != nil {
			edit(doc, base)
		}
		_ = json.NewEncoder(w).Encode(doc)
	})
	for pattern, h := range routes {
		mux.HandleFunc(pattern, h)
	}
	srv := httptest.NewServer(mux)
	base = srv.URL
	t.Cleanup(srv.Close)
	return srv
}

func stubConfig(srv *httptest.Server) OIDCConfig {
	return OIDCConfig{
		Issuer:   srv.URL,
		ClientID: oidcfake.ClientID,
		Policy:   usersPolicy(),
		Recheck:  true,
		Logger:   (&logCapture{}).logger(),
	}
}

func TestNewOIDCConfigErrors(t *testing.T) {
	fake := oidcfake.New(t)
	hs := stubIssuer(t, fake, func(doc map[string]any, _ string) {
		doc["id_token_signing_alg_values_supported"] = []string{"HS256", "none"}
	}, nil)
	notFound := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notFound.Close)
	good := stubIssuer(t, fake, nil, nil)

	cases := []struct {
		name string
		cfg  func() OIDCConfig
	}{
		{"mismatched issuer", func() OIDCConfig {
			o := oidcfake.New(t, oidcfake.WithDiscoveryIssuer("https://other.example"))
			return OIDCConfig{Issuer: o.URL(), ClientID: o.ClientID(), Policy: usersPolicy()}
		}},
		{"no allowed algorithm", func() OIDCConfig { return stubConfig(hs) }},
		{"no discovery document", func() OIDCConfig { return stubConfig(notFound) }},
		{"bad issuer", func() OIDCConfig {
			c := stubConfig(good)
			c.Issuer = "ftp://idp.example"
			return c
		}},
		{"no client id", func() OIDCConfig {
			c := stubConfig(good)
			c.ClientID = ""
			return c
		}},
		{"empty policy", func() OIDCConfig {
			c := stubConfig(good)
			c.Policy = OIDCPolicy{}
			return c
		}},
		{"bad scope", func() OIDCConfig {
			c := stubConfig(good)
			c.Scopes = []string{"has space"}
			return c
		}},
		{"reserved auth param", func() OIDCConfig {
			c := stubConfig(good)
			c.AuthParams = url.Values{"state": {"x"}}
			return c
		}},
		{"bad redirect", func() OIDCConfig {
			c := stubConfig(good)
			c.RedirectURL = "callback"
			return c
		}},
		{"email-local without a domain", func() OIDCConfig {
			c := stubConfig(good)
			c.Policy = OIDCPolicy{AllowedUsers: []string{"alice"}, LoginClaim: LoginClaimEmailLocal}
			return c
		}},
		{"email-local with two domains", func() OIDCConfig {
			c := stubConfig(good)
			c.Policy = OIDCPolicy{AllowedDomains: []string{"a.example", "b.example"}, LoginClaim: LoginClaimEmailLocal}
			return c
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewOIDC(testContext(t), tc.cfg())
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("want a *ConfigError, got %v", err)
			}
		})
	}
}

func TestNewOIDCNoFlowAtAll(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithoutDevice()}, func(c *OIDCConfig) { c.RedirectURL = "" })
	if ot.o.DeviceEnabled() || ot.o.CodeEnabled() {
		t.Fatalf("device %v code %v: both should be off", ot.o.DeviceEnabled(), ot.o.CodeEnabled())
	}
	if _, err := ot.o.Start(testContext(t)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Start: %v", err)
	}
	if _, err := ot.o.Exchange(testContext(t), CodeExchange{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Exchange: %v", err)
	}
	if ot.o.AuthURL(newCodeFlow("1").req) != "" {
		t.Fatal("AuthURL should be empty with the code flow off")
	}
	if _, ok := DeviceFlowOf(ot.o); ok {
		t.Fatal("DeviceFlowOf: want no flow")
	}
	if _, ok := CodeFlowOf(ot.o); ok {
		t.Fatal("CodeFlowOf: want no flow")
	}
}

func TestNewOIDCCodeFlowNeedsS256(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithS256Missing()}, nil)
	if ot.o.CodeEnabled() || !ot.o.DeviceEnabled() {
		t.Fatalf("code %v device %v", ot.o.CodeEnabled(), ot.o.DeviceEnabled())
	}
}

func TestNewOIDCUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	start := time.Now()
	_, err = NewOIDC(testContext(t), OIDCConfig{
		Issuer:         "http://" + addr,
		ClientID:       "c",
		Policy:         usersPolicy(),
		discoveryBound: 150 * time.Millisecond,
		discoveryPause: 10 * time.Millisecond,
	})
	var ce *ConfigError
	if err == nil || errors.As(err, &ce) {
		t.Fatalf("want a plain error, got %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("the bound was not honoured")
	}
}

func TestNewOIDCPassingStatusIsNotConfig(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusRequestTimeout, http.StatusBadGateway} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				http.Error(w, "later", status)
			}))
			t.Cleanup(srv.Close)
			_, err := NewOIDC(testContext(t), OIDCConfig{
				Issuer:         srv.URL,
				ClientID:       "c",
				Policy:         usersPolicy(),
				discoveryBound: 150 * time.Millisecond,
				discoveryPause: 5 * time.Millisecond,
			})
			var ce *ConfigError
			if err == nil || errors.As(err, &ce) {
				t.Fatalf("want a plain error, got %v", err)
			}
			if hits.Load() < 2 {
				t.Fatalf("tried %d times, want a retry", hits.Load())
			}
		})
	}
}

func TestNewOIDCRetriesA5xx(t *testing.T) {
	fake := oidcfake.New(t)
	var hits atomic.Int32
	good := stubIssuer(t, fake, nil, nil)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= 2 {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		// Serve the stub's document: its issuer is the stub's address, so the
		// provider is configured with that and this front only gates it.
		resp, err := http.Get(good.URL + r.URL.Path)
		if err != nil {
			http.Error(w, "bad", http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(front.Close)

	// The document names the stub as its issuer, so build the provider
	// against a gate that the provider reaches through the transport.
	cfg := stubConfig(good)
	cfg.discoveryPause = 5 * time.Millisecond
	cfg.HTTPClient = &http.Client{Transport: rewriteTo(good.URL, front.URL)}
	if _, err := NewOIDC(testContext(t), cfg); err != nil {
		t.Fatalf("NewOIDC: %v", err)
	}
	if hits.Load() < 3 {
		t.Fatalf("the discovery was tried %d times, want at least 3", hits.Load())
	}
}

// rewriteTo sends the requests for one address to another.
func rewriteTo(from, to string) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), from) {
			u, err := url.Parse(to + strings.TrimPrefix(r.URL.String(), from))
			if err != nil {
				return nil, err
			}
			r = r.Clone(r.Context())
			r.URL = u
		}
		return http.DefaultTransport.RoundTrip(r)
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOIDCDeviceLoginEachAlgorithm(t *testing.T) {
	for _, alg := range []string{oidcfake.ES256, oidcfake.EdDSA, oidcfake.RS256} {
		t.Run(alg, func(t *testing.T) {
			ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithAlg(alg)}, nil)
			id := ot.mustLogin(t, "sub-alice")
			if id.Login != "alice" || id.Provider != ProviderOIDC || id.Via != ViaUser {
				t.Fatalf("identity %+v", id)
			}
			if id.Subject != ot.fake.URL()+"#sub-alice" {
				t.Fatalf("subject %q", id.Subject)
			}
			if id.Upstream == nil || id.Upstream.RefreshToken == "" {
				t.Fatal("want a refresh token in the upstream")
			}
		})
	}
}

func TestOIDCDeviceVerificationURLMember(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithVerificationURLMember()}, nil)
	ds, err := ot.o.Start(testContext(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if ds.VerificationURI != ot.fake.URL()+"/device/verify" {
		t.Fatalf("verification address %q", ds.VerificationURI)
	}
	if id := ot.mustLogin(t, "sub-alice"); id.Login != "alice" {
		t.Fatalf("identity %+v", id)
	}

	fake := oidcfake.New(t)
	var reply atomic.Value
	srv := stubIssuer(t, fake, func(doc map[string]any, base string) {
		doc["device_authorization_endpoint"] = base + "/device"
	}, map[string]http.HandlerFunc{
		"POST /device": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(reply.Load().(string)))
		},
	})
	o, err := NewOIDC(testContext(t), stubConfig(srv))
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		body string
		want string // the verification address, "" for a refusal
	}{
		"verification_uri wins": {
			`{"device_code":"dc","user_code":"UC","verification_uri":"https://idp.example/uri","verification_url":"https://idp.example/url","expires_in":900}`,
			"https://idp.example/uri",
		},
		"verification_url alone": {
			`{"device_code":"dc","user_code":"UC","verification_url":"https://idp.example/url","expires_in":900}`,
			"https://idp.example/url",
		},
		"verification_url not a usable address": {
			`{"device_code":"dc","user_code":"UC","verification_url":"javascript:alert(1)","expires_in":900}`,
			"",
		},
		"neither": {`{"device_code":"dc","user_code":"UC","expires_in":900}`, ""},
	} {
		reply.Store(tt.body)
		ds, err := o.Start(testContext(t))
		switch {
		case tt.want == "" && (err == nil || !strings.Contains(err.Error(), "incomplete reply")):
			t.Errorf("%s: %+v, %v; want an incomplete reply", name, ds, err)
		case tt.want != "" && (err != nil || ds.VerificationURI != tt.want):
			t.Errorf("%s: %q, %v; want %q", name, ds.VerificationURI, err, tt.want)
		}
	}
}

func TestOIDCDeviceSlowDownDenyExpire(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	ctx := testContext(t)

	ds, err := ot.o.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ds.Handle == "" || ds.UserCode == "" || ds.VerificationURI == "" || ds.Interval != 5*time.Second || ds.ExpiresIn <= 0 {
		t.Fatalf("start %+v", ds)
	}
	// authorization_pending, then slow_down lengthens the interval.
	if _, pending, err := ot.o.Poll(ctx, ds.Handle); err != nil || !pending {
		t.Fatalf("first poll: pending=%v err=%v", pending, err)
	}
	ot.clock.Advance(6 * time.Second)
	ot.fake.SetSlowDown()
	if _, pending, err := ot.o.Poll(ctx, ds.Handle); err != nil || !pending {
		t.Fatalf("slow_down poll: pending=%v err=%v", pending, err)
	}
	before := ot.fake.Requests(oidcfake.EndpointToken)
	ot.clock.Advance(6 * time.Second)
	// 6 s is under the lengthened interval of 10 s: no request goes out.
	if _, pending, _ := ot.o.Poll(ctx, ds.Handle); !pending || ot.fake.Requests(oidcfake.EndpointToken) != before {
		t.Fatalf("a poll inside the lengthened interval sent a request (pending=%v)", pending)
	}
	ot.clock.Advance(5 * time.Second)
	ot.fake.ApproveDevice(ot.fake.LastUserCode(), "sub-alice")
	if id, pending, err := ot.o.Poll(ctx, ds.Handle); err != nil || pending || id.Login != "alice" {
		t.Fatalf("approved poll: %+v pending=%v err=%v", id, pending, err)
	}
	if _, _, err := ot.o.Poll(ctx, ds.Handle); !errors.Is(err, ErrUnknownHandle) {
		t.Fatalf("the spent handle: %v", err)
	}

	for name, act := range map[string]func(string){"deny": ot.fake.DenyDevice, "expire": ot.fake.ExpireDevice} {
		ds, err := ot.o.Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		act(ot.fake.LastUserCode())
		if _, _, err := ot.o.Poll(ctx, ds.Handle); !errors.Is(err, ErrUnknownHandle) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestOIDCLoginRefusals(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	if _, err := ot.deviceLogin(t, "sub-carol"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a user the policy refuses: %v", err)
	}
	if !strings.Contains(ot.log.String(), "oidc login refused") {
		t.Fatalf("log: %s", ot.log)
	}

	for name, value := range map[string]any{
		"an email":  "alice@example.org",
		"a plus":    "alice+smith",
		"too long":  strings.Repeat("a", 40),
		"a number":  42,
		"an object": map[string]any{"a": 1},
	} {
		t.Run(name, func(t *testing.T) {
			ot := newOIDCTest(t, usersPolicy(), nil, nil)
			ot.fake.AddUser("sub-odd", oidcfake.Claims{"preferred_username": value})
			_, err := ot.deviceLogin(t, "sub-odd")
			var lce *LoginClaimError
			if !errors.As(err, &lce) || !errors.Is(err, ErrNotAllowed) || lce.Claim != DefaultLoginClaim {
				t.Fatalf("want a *LoginClaimError, got %v", err)
			}
			if strings.Contains(err.Error(), "alice") {
				t.Fatalf("the error holds the value: %v", err)
			}
		})
	}

	// A mixed-case claim is lowercased.
	ot.fake.AddUser("sub-mixed", oidcfake.Claims{"preferred_username": "Alice"})
	if id, err := ot.deviceLogin(t, "sub-mixed"); err != nil || id.Login != "alice" {
		t.Fatalf("a mixed-case login: %+v %v", id, err)
	}
}

func TestOIDCRefreshTokenRequired(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithoutRefreshTokens()}, nil)
	_, err := ot.deviceLogin(t, "sub-alice")
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("no refresh token with the re-check on: %v", err)
	}
	if strings.Contains(err.Error(), "offline_access") || strings.Contains(err.Error(), "PEERBUS_OIDC") {
		t.Fatalf("the error names the cause: %v", err)
	}
	if !strings.Contains(ot.log.String(), "offline_access") || !strings.Contains(ot.log.String(), "authorization parameter") {
		t.Fatalf("the log does not name the cause: %s", ot.log)
	}

	off := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithoutRefreshTokens()}, func(c *OIDCConfig) { c.Recheck = false })
	id, err := off.deviceLogin(t, "sub-alice")
	if err != nil || id.Upstream != nil {
		t.Fatalf("re-check off: %+v %v", id, err)
	}
	if slicesContain(off.o.Scopes(), "offline_access") {
		t.Fatalf("scopes with the re-check off: %v", off.o.Scopes())
	}
}

func slicesContain(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestOIDCScopes(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) { c.Scopes = []string{"profile", "email"} })
	want := []string{"openid", "profile", "email", "offline_access"}
	if got := ot.o.Scopes(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("scopes %v, want %v", got, want)
	}
	noOffline := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithScopesSupported("openid", "profile")}, nil)
	if slicesContain(noOffline.o.Scopes(), "offline_access") {
		t.Fatalf("an issuer without offline_access: %v", noOffline.o.Scopes())
	}
}

func TestOIDCEmailLocal(t *testing.T) {
	policy := OIDCPolicy{AllowedDomains: []string{"example.org"}, LoginClaim: LoginClaimEmailLocal}
	ot := newOIDCTest(t, policy, nil, nil)
	ot.fake.AddUser("sub-dave", oidcfake.Claims{"email": "dave@example.org", "email_verified": true})
	ot.fake.AddUser("sub-unverified", oidcfake.Claims{"email": "eve@example.org", "email_verified": false})
	ot.fake.AddUser("sub-other", oidcfake.Claims{"email": "frank@other.example", "email_verified": true})
	ot.fake.AddUser("sub-dot", oidcfake.Claims{"email": "Gina.Smith@example.org", "email_verified": true})
	ot.fake.AddUser("sub-plus", oidcfake.Claims{"email": "gina+bus@example.org", "email_verified": true})

	id, err := ot.deviceLogin(t, "sub-dave")
	if err != nil || id.Login != "dave" || id.Via != ViaDomain("example.org") {
		t.Fatalf("a verified address in the allowed domain: %+v %v", id, err)
	}
	if id, err := ot.deviceLogin(t, "sub-dot"); err != nil || id.Login != "gina.smith" {
		t.Fatalf("a local part with a dot: %+v %v", id, err)
	}
	for _, sub := range []string{"sub-unverified", "sub-other", "sub-plus"} {
		if _, err := ot.deviceLogin(t, sub); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("%s: %v", sub, err)
		}
	}
}

func TestOIDCUserinfoFill(t *testing.T) {
	policy := OIDCPolicy{AllowedGroups: []string{"eng"}}
	opts := []oidcfake.Option{oidcfake.WithIDTokenClaims("preferred_username")}
	ot := newOIDCTest(t, policy, opts, nil)
	id, err := ot.deviceLogin(t, "sub-alice")
	if err != nil || id.Via != ViaGroup("eng") {
		t.Fatalf("a group from userinfo: %+v %v", id, err)
	}
	if ot.fake.Requests(oidcfake.EndpointUserinfo) != 1 {
		t.Fatalf("userinfo requests: %d", ot.fake.Requests(oidcfake.EndpointUserinfo))
	}

	// A userinfo answer of another sub is ignored: the group stays missing.
	ot.fake.SetUserinfoSub("sub-other")
	if _, err := ot.deviceLogin(t, "sub-bob"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a userinfo of another sub: %v", err)
	}
	if !strings.Contains(ot.log.String(), "another subject") {
		t.Fatalf("log: %s", ot.log)
	}

	// No userinfo endpoint and the claim missing: refused, nothing asked.
	bare := newOIDCTest(t, policy, append(opts, oidcfake.WithoutUserinfo()), nil)
	if _, err := bare.deviceLogin(t, "sub-alice"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("no userinfo: %v", err)
	}
}

func TestOIDCUserinfoFailureDecidesNothing(t *testing.T) {
	policy := OIDCPolicy{AllowedGroups: []string{"eng"}}
	ot := newOIDCTest(t, policy, []oidcfake.Option{oidcfake.WithIDTokenClaims("preferred_username")}, func(c *OIDCConfig) {
		c.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/userinfo") {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
			}
			return http.DefaultTransport.RoundTrip(r)
		})}
	})
	_, err := ot.deviceLogin(t, "sub-alice")
	if err == nil || errors.Is(err, ErrNotAllowed) {
		t.Fatalf("a failed userinfo call must decide nothing, got %v", err)
	}
}

func TestOIDCAuthURL(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) {
		c.Scopes = []string{"profile"}
		c.AuthParams = url.Values{"acr_values": {"mfa"}, "login_hint": {"a b"}}
	})
	cf := newCodeFlow("1")
	u, err := url.Parse(ot.o.AuthURL(cf.req))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != ot.o.Discovery().AuthorizationEndpoint {
		t.Fatalf("endpoint %s", u)
	}
	q := u.Query()
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             oidcfake.ClientID,
		"redirect_uri":          oidcTestRedirect,
		"scope":                 "openid profile offline_access",
		"state":                 cf.req.State,
		"nonce":                 cf.req.Nonce,
		"code_challenge":        cf.req.CodeChallenge,
		"code_challenge_method": "S256",
		"prompt":                "consent",
		"acr_values":            "mfa",
		"login_hint":            "a b",
	} {
		if got := q.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	// prompt set by the operator is kept and no consent is added.
	own := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) { c.AuthParams = url.Values{"prompt": {"login"}} })
	if p := mustQuery(t, own.o.AuthURL(cf.req)).Get("prompt"); p != "login" {
		t.Fatalf("prompt %q", p)
	}
	// No offline access: no consent prompt.
	off := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) { c.Recheck = false })
	if mustQuery(t, off.o.AuthURL(cf.req)).Has("prompt") {
		t.Fatal("prompt=consent without offline access")
	}
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func TestOIDCAuthURLKeepsTheEndpointQuery(t *testing.T) {
	fake := oidcfake.New(t)
	srv := stubIssuer(t, fake, func(doc map[string]any, base string) {
		doc["authorization_endpoint"] = base + "/authorize?tenant=x"
	}, nil)
	cfg := stubConfig(srv)
	cfg.RedirectURL = oidcTestRedirect
	o, err := NewOIDC(testContext(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	q := mustQuery(t, o.AuthURL(newCodeFlow("1").req))
	if q.Get("tenant") != "x" || q.Get("response_type") != "code" {
		t.Fatalf("query %v", q)
	}
}

func TestOIDCCodeFlowExchange(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	cf := newCodeFlow("1")
	id, err := ot.exchange(t, "sub-alice", cf)
	if err != nil || id.Login != "alice" || id.Upstream == nil {
		t.Fatalf("exchange: %+v %v", id, err)
	}
	if got := ot.fake.LastAuthorize().Get("code_challenge"); got != cf.req.CodeChallenge {
		t.Fatalf("the fake saw challenge %q", got)
	}

	// A wrong nonce: the ID token is refused, and it is no policy refusal.
	wrong := newCodeFlow("2")
	q := ot.authorize(t, "sub-alice", wrong)
	_, err = ot.o.Exchange(testContext(t), CodeExchange{
		Code: q.Get("code"), RedirectURI: oidcTestRedirect, Verifier: wrong.verifier, Nonce: "nonce-other",
	})
	if !errors.Is(err, oidc.ErrTokenNonce) || errors.Is(err, ErrNotAllowed) {
		t.Fatalf("wrong nonce: %v", err)
	}

	// A wrong verifier is refused at the issuer.
	bad := newCodeFlow("3")
	q = ot.authorize(t, "sub-alice", bad)
	_, err = ot.o.Exchange(testContext(t), CodeExchange{
		Code: q.Get("code"), RedirectURI: oidcTestRedirect, Verifier: "verifier-" + strings.Repeat("z", 40), Nonce: bad.req.Nonce,
	})
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("wrong verifier: %v", err)
	}

	// A code the policy refuses.
	if _, err := ot.exchange(t, "sub-carol", newCodeFlow("4")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("carol: %v", err)
	}
}

func TestOIDCClientAuthentication(t *testing.T) {
	secret := strings.Repeat("s3", 12)
	for _, tc := range []struct {
		name    string
		methods []string
		want    string
	}{
		{"basic by default", nil, "basic"},
		{"basic listed", []string{"client_secret_basic", "client_secret_post"}, "basic"},
		{"post only", []string{"client_secret_post"}, "post"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []oidcfake.Option{oidcfake.WithClientSecret(secret)}
			if tc.methods != nil {
				opts = append(opts, oidcfake.WithAuthMethods(tc.methods...))
			}
			ot := newOIDCTest(t, usersPolicy(), opts, nil)
			ot.mustLogin(t, "sub-alice")
			if got := ot.fake.LastClientAuth(); got != tc.want {
				t.Fatalf("client authentication %q, want %q", got, tc.want)
			}
		})
	}
	// A public client sends the client id in the form.
	pub := newOIDCTest(t, usersPolicy(), nil, nil)
	pub.mustLogin(t, "sub-alice")
	if pub.fake.LastClientAuth() != "none" {
		t.Fatalf("public client authentication %q", pub.fake.LastClientAuth())
	}
	// A wrong secret is refused at login without repeating it.
	wrong := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithClientSecret(secret)}, func(c *OIDCConfig) {
		c.ClientSecret = strings.Repeat("x", 24)
	})
	_, err := wrong.o.Start(testContext(t))
	if err == nil || strings.Contains(err.Error(), "xxxx") || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("a wrong secret: %v", err)
	}
}

// TestOIDCDeviceClientID: the device authorization request names the client in
// its form under every client authentication, because an issuer may not take
// the id from a Basic header there.
func TestOIDCDeviceClientID(t *testing.T) {
	secret := strings.Repeat("s3", 12)
	for _, tc := range []struct {
		name string
		opts []oidcfake.Option
		auth string
	}{
		{"public", nil, "none"},
		{"basic", []oidcfake.Option{oidcfake.WithClientSecret(secret)}, "basic"},
		{"post", []oidcfake.Option{
			oidcfake.WithClientSecret(secret),
			oidcfake.WithAuthMethods("client_secret_post"),
		}, "post"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ot := newOIDCTest(t, usersPolicy(), append(tc.opts, oidcfake.WithDeviceClientIDRequired()), nil)
			ot.mustLogin(t, "sub-alice")
			if got := ot.fake.LastClientAuth(); got != tc.auth {
				t.Fatalf("client authentication %q, want %q", got, tc.auth)
			}
		})
	}
}

func TestOIDCKeyRotation(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	ot.mustLogin(t, "sub-alice")
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 1 {
		t.Fatalf("the first key fetch: %d requests", n)
	}

	// An unknown kid inside a minute of the last fetch fetches nothing.
	ot.fake.RotateKeys(false)
	if _, err := ot.deviceLogin(t, "sub-alice"); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("an unknown kid inside the minute: %v", err)
	}
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 1 {
		t.Fatalf("a fetch inside the minute: %d requests", n)
	}

	// After the minute one refetch finds the new key.
	ot.clock.Advance(time.Minute + time.Second)
	if _, err := ot.deviceLogin(t, "sub-alice"); err != nil {
		t.Fatalf("a token of the new key: %v", err)
	}
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 2 {
		t.Fatalf("key fetches after the rotation: %d", n)
	}

	// A second rotation inside the minute fetches nothing again.
	ot.fake.RotateKeys(false)
	if _, err := ot.deviceLogin(t, "sub-alice"); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("the second unknown kid: %v", err)
	}
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 2 {
		t.Fatalf("a second fetch inside the minute: %d", n)
	}
}

// TestOIDCKeyFetchOfAGoneCallerDoesNotCount: a refetch cut short because its
// caller went away does not use up the once-a-minute refetch, so the next
// login after a key rotation finds the new key at once.
func TestOIDCKeyFetchOfAGoneCallerDoesNotCount(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	ot.clock.Advance(time.Minute + time.Second)
	ot.fake.RotateKeys(false)
	raw, _ := rawTokens(t, ot, "sub-alice")["id_token"].(string)
	if raw == "" {
		t.Fatal("no ID token")
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ot.o.verifyIDToken(gone, raw, oidc.Expect{}); err == nil {
		t.Fatal("verified on a cancelled context")
	}
	if _, err := ot.o.verifyIDToken(testContext(t), raw, oidc.Expect{}); err != nil {
		t.Fatalf("the next caller inside the minute: %v", err)
	}
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 2 {
		t.Fatalf("key fetches: %d, want the first one and the next caller's", n)
	}
}

func TestOIDCKeyRotationConcurrentCallersFetchOnce(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	ot.fake.RotateKeys(false)
	ot.clock.Advance(time.Minute + time.Second)
	raw, _ := rawTokens(t, ot, "sub-alice")["id_token"].(string)
	if raw == "" {
		t.Fatal("no ID token")
	}
	ctx := testContext(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ot.o.verifyIDToken(ctx, raw, oidc.Expect{})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if n := ot.fake.Requests(oidcfake.EndpointJWKS); n != 2 {
		t.Fatalf("key fetches: %d, want the first one and one refetch", n)
	}
}

// flakyKeys fails the requests for the key set while armed.
type flakyKeys struct {
	failing  atomic.Bool
	attempts atomic.Int32
}

func (f *flakyKeys) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/jwks") {
		f.attempts.Add(1)
		if f.failing.Load() {
			return nil, errors.New("simulated outage")
		}
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestOIDCKeySetSurvivesAnOutage(t *testing.T) {
	flaky := &flakyKeys{}
	ot := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) { c.HTTPClient = &http.Client{Transport: flaky} })
	flaky.failing.Store(true)
	// Past the freshness of the set: the fetch fails and the old set serves.
	ot.clock.Advance(2 * time.Hour)
	if _, err := ot.deviceLogin(t, "sub-alice"); err != nil {
		t.Fatalf("login with the old set: %v", err)
	}
	if !strings.Contains(ot.log.String(), "old one stays in use") {
		t.Fatalf("log: %s", ot.log)
	}
	// The failed attempt counts: no second fetch inside the minute.
	if flaky.attempts.Load() != 2 {
		t.Fatalf("key set attempts: %d, want the first and the failed refetch", flaky.attempts.Load())
	}
	if _, err := ot.deviceLogin(t, "sub-bob"); err != nil {
		t.Fatal(err)
	}
	if flaky.attempts.Load() != 2 {
		t.Fatal("the key set was asked for twice inside the minute")
	}
}

func TestJWKSFreshness(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"", time.Hour},
		{"public", time.Hour},
		{"public, max-age=600", 10 * time.Minute},
		{"max-age=1", 5 * time.Minute},
		{"max-age=999999999", 24 * time.Hour},
		{"MAX-AGE=7200, must-revalidate", 2 * time.Hour},
		{"max-age=abc", time.Hour},
		{"max-age=-5", time.Hour},
	} {
		if got := jwksFreshness(tc.header); got != tc.want {
			t.Errorf("jwksFreshness(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestOIDCAllowed(t *testing.T) {
	policy := OIDCPolicy{AllowedUsers: []string{"alice"}, DeniedUsers: []string{"bob"}, AllowedGroups: []string{"eng"}}
	ot := newOIDCTest(t, policy, nil, nil)
	own := func(login, via string) Identity {
		return Identity{Login: login, Provider: ProviderOIDC, Subject: ot.fake.URL() + "#x", Via: via}
	}
	if err := ot.o.Allowed(own("alice", ViaUser)); err != nil {
		t.Fatalf("alice: %v", err)
	}
	if err := ot.o.Allowed(own("dave", ViaGroup("eng"))); err != nil {
		t.Fatalf("a group member: %v", err)
	}
	for name, id := range map[string]Identity{
		"another issuer":   {Login: "alice", Provider: ProviderOIDC, Subject: "https://other.example#x", Via: ViaUser},
		"a prefix issuer":  {Login: "alice", Provider: ProviderOIDC, Subject: ot.fake.URL() + "x#y", Via: ViaUser},
		"another provider": {Login: "alice", Provider: ProviderGitHub, Subject: "1", Via: ViaUser},
		"no subject":       {Login: "alice", Provider: ProviderOIDC, Via: ViaUser},
	} {
		if err := ot.o.Allowed(id); !errors.Is(err, ErrForeign) || errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, id := range map[string]Identity{
		"denied":         own("bob", ViaUser),
		"a left group":   own("dave", ViaGroup("ops")),
		"an unknown via": own("dave", "nothing"),
	} {
		if err := ot.o.Allowed(id); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// refreshFixture is a logged-in user whose refresh token is ready to check.
func refreshFixture(t *testing.T, policy OIDCPolicy, opts ...oidcfake.Option) (oidcTest, Identity) {
	t.Helper()
	ot := newOIDCTest(t, policy, opts, nil)
	return ot, ot.mustLogin(t, "sub-alice")
}

func (ot oidcTest) check(t *testing.T, id Identity) RefreshResult {
	t.Helper()
	return ot.o.CheckRefresh(testContext(t), id, id.Upstream.RefreshToken)
}

func TestCheckRefreshVerdicts(t *testing.T) {
	groupPolicy := OIDCPolicy{AllowedGroups: []string{"eng"}}
	aliceClaims := func(extra oidcfake.Claims) oidcfake.Claims {
		c := oidcfake.Claims{"preferred_username": "alice", "email": "alice@example.org", "email_verified": true}
		for k, v := range extra {
			c[k] = v
		}
		return c
	}

	t.Run("confirmed with rotation", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithRefreshRotation())
		res := ot.check(t, id)
		if res.Verdict != Confirmed || res.Via != ViaUser || res.Rotated == nil || res.Rotated.RefreshToken == id.Upstream.RefreshToken {
			t.Fatalf("result %+v", res)
		}
		// The rotated token is the one that works next.
		if res := ot.o.CheckRefresh(testContext(t), id, res.Rotated.RefreshToken); res.Verdict != Confirmed {
			t.Fatalf("the rotated token: %+v", res)
		}
	})
	t.Run("confirmed without rotation carries no token", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		res := ot.check(t, id)
		if res.Verdict != Confirmed || res.Rotated != nil || !res.Answered {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("no ID token, with userinfo", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithoutIDTokenOnRefresh())
		if res := ot.check(t, id); res.Verdict != Confirmed || res.Via != ViaUser {
			t.Fatalf("result %+v", res)
		}
		// The userinfo claims decide: a changed login is a revocation.
		ot.fake.Rename("sub-alice", "alice2")
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonAccountChanged {
			t.Fatalf("renamed: %+v", res)
		}
	})
	t.Run("no ID token, userinfo of another sub decides nothing", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithoutIDTokenOnRefresh())
		ot.fake.SetUserinfoSub("sub-other")
		if res := ot.check(t, id); res.Verdict != Undecided || res.Err == nil {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("no ID token, no userinfo: confirmed on liveness", func(t *testing.T) {
		ot, id := refreshFixture(t, groupPolicy, oidcfake.WithoutIDTokenOnRefresh(), oidcfake.WithoutUserinfo())
		res := ot.check(t, id)
		if res.Verdict != Confirmed || res.Via != id.Via || id.Via != ViaGroup("eng") {
			t.Fatalf("result %+v (via %q)", res, id.Via)
		}
	})
	for _, status := range []int{503, 429} {
		t.Run(fmt.Sprintf("outage %d", status), func(t *testing.T) {
			ot, id := refreshFixture(t, usersPolicy())
			ot.fake.Outage(status)
			res := ot.check(t, id)
			if res.Verdict != Undecided || res.NoAnswer || res.Err == nil || res.Rotated != nil || res.Answered {
				t.Fatalf("result %+v", res)
			}
			ot.fake.Heal()
			if res := ot.check(t, id); res.Verdict != Confirmed {
				t.Fatalf("after the outage: %+v", res)
			}
		})
	}
	t.Run("invalid_client", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		ot.fake.NextTokenAnswer(401, `{"error":"invalid_client"}`)
		if res := ot.check(t, id); res.Verdict != Undecided || res.Err == nil || !strings.Contains(res.Err.Error(), "invalid_client") || res.Answered {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("an answer that is no JSON", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		ot.fake.NextTokenAnswer(200, `<html>maintenance</html>`)
		// A page in front of the issuer is not its answer.
		if res := ot.check(t, id); res.Verdict != Undecided || res.NoAnswer || res.Answered {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("invalid_grant", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		ot.fake.Disable("sub-alice")
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonIssuerRefused {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("another sub", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		ot.fake.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["sub"] = "sub-other" })
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonAccountChanged {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a renamed login", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		ot.fake.Rename("sub-alice", "alice2")
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonAccountChanged {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a group removed", func(t *testing.T) {
		ot, id := refreshFixture(t, groupPolicy)
		ot.fake.SetClaims("sub-alice", aliceClaims(oidcfake.Claims{"groups": []string{"sales"}}))
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonPolicyDenied {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a move between allowed groups", func(t *testing.T) {
		ot, id := refreshFixture(t, OIDCPolicy{AllowedGroups: []string{"eng", "ops"}})
		ot.fake.SetClaims("sub-alice", aliceClaims(oidcfake.Claims{"groups": []string{"ops"}}))
		if res := ot.check(t, id); res.Verdict != Confirmed || res.Via != ViaGroup("ops") {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a pin changed", func(t *testing.T) {
		policy := OIDCPolicy{AllowedUsers: []string{"alice"}, Required: map[string]string{"tid": "t1"}}
		ot := newOIDCTest(t, policy, nil, nil)
		ot.fake.SetClaims("sub-alice", aliceClaims(oidcfake.Claims{"tid": "t1"}))
		id := ot.mustLogin(t, "sub-alice")
		ot.fake.SetClaims("sub-alice", aliceClaims(oidcfake.Claims{"tid": "t2"}))
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonPolicyDenied {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("a group claim missing, with rotation", func(t *testing.T) {
		ot, id := refreshFixture(t, groupPolicy, oidcfake.WithRefreshRotation(), oidcfake.WithoutUserinfo())
		ot.fake.SetClaims("sub-alice", aliceClaims(nil))
		res := ot.check(t, id)
		if res.Verdict != Undecided || res.Err == nil || res.Rotated == nil {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("an absent claim without rotation is an answer that decides nothing", func(t *testing.T) {
		ot, id := refreshFixture(t, groupPolicy, oidcfake.WithoutUserinfo())
		ot.fake.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { delete(*c, "groups") })
		res := ot.check(t, id)
		if res.Verdict != Undecided || res.Err == nil || res.NoAnswer || res.Rotated != nil || !res.Answered {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("an ID token that fails validation still carries the rotated token", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithRefreshRotation())
		ot.fake.NextIDToken(func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["aud"] = "someone-else" })
		res := ot.check(t, id)
		if res.Verdict != Undecided || !errors.Is(res.Err, oidc.ErrTokenAudience) || res.Rotated == nil || !res.Answered {
			t.Fatalf("result %+v", res)
		}
	})
	// A 200 that ParseTokenAnswer refuses still hands over the rotated
	// token: the issuer has spent the old one already.
	for name, edit := range map[string]func(map[string]any){
		"another token type":     func(m map[string]any) { m["token_type"] = "mac" },
		"an ID token not a text": func(m map[string]any) { m["id_token"] = 5 },
		"no access token":        func(m map[string]any) { delete(m, "access_token") },
	} {
		t.Run("an unusable grant still carries the rotated token: "+name, func(t *testing.T) {
			ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithRefreshRotation())
			ot.fake.NextGrant(edit)
			res := ot.check(t, id)
			if res.Verdict != Undecided || res.NoAnswer || !errors.Is(res.Err, oidc.ErrTokenAnswer) ||
				res.Rotated == nil || res.Rotated.RefreshToken == id.Upstream.RefreshToken || !res.Answered {
				t.Fatalf("result %+v", res)
			}
			if res := ot.o.CheckRefresh(testContext(t), id, res.Rotated.RefreshToken); res.Verdict != Confirmed {
				t.Fatalf("the rotated token: %+v", res)
			}
			if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonIssuerRefused {
				t.Fatalf("the old token: %+v", res)
			}
		})
	}
	t.Run("a lost answer", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy(), oidcfake.WithRefreshRotation())
		ot.fake.DropNextAnswer()
		res := ot.check(t, id)
		if res.Verdict != Undecided || !res.NoAnswer || res.Err == nil || res.Answered {
			t.Fatalf("result %+v", res)
		}
		// The issuer rotated the token meanwhile: the old one is dead.
		if res := ot.check(t, id); res.Verdict != Revoke || res.Reason != ReasonIssuerRefused {
			t.Fatalf("the old token after the lost answer: %+v", res)
		}
	})
	t.Run("an identity of another issuer", func(t *testing.T) {
		ot, id := refreshFixture(t, usersPolicy())
		id.Subject = "https://other.example#sub-alice"
		if res := ot.check(t, id); res.Verdict != Undecided || res.Err == nil {
			t.Fatalf("result %+v", res)
		}
		if ot.fake.Requests(oidcfake.EndpointToken) != 1 {
			t.Fatal("the token went to the issuer for a foreign identity")
		}
	})
}

func TestOIDCNoRedirectAndBoundedReplies(t *testing.T) {
	var landed atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { landed.Add(1) }))
	t.Cleanup(target.Close)
	fake := oidcfake.New(t)
	srv := stubIssuer(t, fake, nil, map[string]http.HandlerFunc{
		"POST /token": func(w http.ResponseWriter, r *http.Request) {
			if r.PostForm == nil {
				_ = r.ParseForm()
			}
			switch r.PostForm.Get("refresh_token") {
			case "redirect":
				http.Redirect(w, r, target.URL, http.StatusFound)
			default:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("a", 100<<10) + `","token_type":"Bearer"}`))
			}
		},
	})
	o, err := NewOIDC(testContext(t), stubConfig(srv))
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Login: "alice", Provider: ProviderOIDC, Subject: srv.URL + "#s", Via: ViaUser}
	if res := o.CheckRefresh(testContext(t), id, "redirect"); res.Verdict != Undecided || res.NoAnswer {
		t.Fatalf("a redirect: %+v", res)
	}
	if landed.Load() != 0 {
		t.Fatal("the provider followed a redirect")
	}
	if res := o.CheckRefresh(testContext(t), id, "big"); res.Verdict != Undecided || res.NoAnswer || res.Err == nil {
		t.Fatalf("an oversized reply: %+v", res)
	}
}

func TestOIDCLogsHoldNoSecret(t *testing.T) {
	secret := strings.Repeat("sec", 10)
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithClientSecret(secret), oidcfake.WithRefreshRotation()}, nil)
	var errTexts []string
	note := func(err error) {
		if err != nil {
			errTexts = append(errTexts, err.Error())
		}
	}

	id := ot.mustLogin(t, "sub-alice")
	_, err := ot.deviceLogin(t, "sub-carol")
	note(err)
	cf := newCodeFlow("7")
	cfID, err := ot.exchange(t, "sub-bob", cf)
	note(err)
	wrong := newCodeFlow("8")
	q := ot.authorize(t, "sub-alice", wrong)
	_, err = ot.o.Exchange(testContext(t), CodeExchange{Code: q.Get("code"), RedirectURI: oidcTestRedirect, Verifier: wrong.verifier, Nonce: "nonce-bad"})
	note(err)
	res := ot.check(t, id)
	ot.fake.DropNextAnswer()
	lost := ot.o.CheckRefresh(testContext(t), id, res.Rotated.RefreshToken)
	note(lost.Err)
	ot.fake.NextTokenAnswer(400, `{"error":"BAD-`+secret+`"}`)
	note(ot.o.CheckRefresh(testContext(t), id, "whatever").Err)

	secrets := []string{
		secret, id.Upstream.RefreshToken, cfID.Upstream.RefreshToken, res.Rotated.RefreshToken,
		cf.verifier, wrong.verifier, cf.req.Nonce, cf.req.State, q.Get("code"),
	}
	logs := ot.log.String()
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("the log holds %q", s)
		}
		for _, e := range errTexts {
			if strings.Contains(e, s) {
				t.Errorf("an error holds %q: %s", s, e)
			}
		}
	}
	if strings.Contains(logs, "eyJ") {
		t.Error("the log holds a JWT")
	}
}

func TestOIDCContextIsHonoured(t *testing.T) {
	ot := newOIDCTest(t, usersPolicy(), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ot.o.Start(ctx); err == nil {
		t.Fatal("Start on a cancelled context")
	}
	// Nothing was sent, so the issuer cannot have rotated anything.
	var te *transportError
	if res := ot.o.CheckRefresh(ctx, Identity{Provider: ProviderOIDC, Subject: ot.fake.URL() + "#x"}, "t"); res.NoAnswer || !errors.As(res.Err, &te) || te.sent {
		t.Fatalf("a cancelled refresh: %+v", res)
	}
}

// TestCheckRefreshUnsentIsNoLostAnswer: a refresh that failed before the
// request was written (a refused connection, a name that does not resolve)
// decides nothing and is no lost answer, so it does not turn the next
// invalid_grant into a stall; one written in full whose answer was lost is.
func TestCheckRefreshUnsentIsNoLostAnswer(t *testing.T) {
	var refuse atomic.Bool
	ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithRefreshRotation()}, func(c *OIDCConfig) {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DisableKeepAlives = true
		dial := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if refuse.Load() {
				return nil, errors.New("connection refused")
			}
			return dial(ctx, network, addr)
		}
		c.HTTPClient = &http.Client{Transport: tr}
	})
	id := ot.mustLogin(t, "sub-alice")
	refuse.Store(true)
	res := ot.check(t, id)
	var te *transportError
	if res.Verdict != Undecided || res.NoAnswer || res.Answered || !errors.As(res.Err, &te) || te.sent {
		t.Fatalf("a refused connection: %+v", res)
	}
	refuse.Store(false)
	ot.fake.DropNextAnswer()
	if res := ot.check(t, id); res.Verdict != Undecided || !res.NoAnswer || !errors.As(res.Err, &te) || !te.sent {
		t.Fatalf("a lost answer: %+v", res)
	}
}

// The modes of userinfoStub.
const (
	uiPass int32 = iota
	uiUsable
	uiTransport
	ui429
	ui503
	ui4xx
	uiJWT
	uiOversized
	uiNotJSON
)

// usableUserinfo is a claim set of alice that admits her through the group
// eng: an answer the provider must ignore carries it, so using it shows.
const usableUserinfo = `{"sub":"sub-alice","preferred_username":"alice","groups":["eng"]}`

// userinfoStub answers the userinfo requests by its mode and passes every
// other request, and the userinfo requests of uiPass, to the network.
type userinfoStub struct {
	mode atomic.Int32
	hits atomic.Int32
}

func (s *userinfoStub) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Path, "/userinfo") {
		return http.DefaultTransport.RoundTrip(r)
	}
	s.hits.Add(1)
	status, ctype, body := http.StatusOK, "application/json; charset=utf-8", usableUserinfo
	switch s.mode.Load() {
	case uiPass:
		return http.DefaultTransport.RoundTrip(r)
	case uiTransport:
		return nil, errors.New("simulated userinfo outage")
	case ui429:
		status = http.StatusTooManyRequests
	case ui503:
		status = http.StatusServiceUnavailable
	case ui4xx:
		status = http.StatusForbidden
	case uiJWT:
		ctype = "application/jwt"
	case uiOversized:
		body = strings.TrimSuffix(usableUserinfo, "}") + `,"pad":"` + strings.Repeat("x", oidc.MaxTokenAnswerBytes) + `"}`
	case uiNotJSON:
		body = strings.TrimSuffix(usableUserinfo, "}")
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {ctype}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

// How a userinfo answer counts.
const (
	uiAdmits  = "admits"  // the answer is used
	uiIgnored = "ignored" // the answer is no claim set: ignored and logged
	uiFails   = "fails"   // the request failed: an error that decides nothing
)

var userinfoCases = []struct {
	name   string
	mode   int32
	want   string
	errHas string // a part of the error of a failed request
}{
	{"a usable answer", uiUsable, uiAdmits, ""},
	{"a transport error", uiTransport, uiFails, "simulated userinfo outage"},
	{"429", ui429, uiFails, "userinfo: status 429"},
	{"503", ui503, uiFails, "userinfo: status 503"},
	{"another 4xx", ui4xx, uiIgnored, ""},
	{"a JWT", uiJWT, uiIgnored, ""},
	{"an oversized answer", uiOversized, uiIgnored, ""},
	{"an answer that is no JSON", uiNotJSON, uiIgnored, ""},
}

// newUserinfoTest is a provider for the group eng whose ID tokens hold only
// the login, so the group is asked of userinfo, through stub.
func newUserinfoTest(t *testing.T, stub *userinfoStub) oidcTest {
	t.Helper()
	return newOIDCTest(t, OIDCPolicy{AllowedGroups: []string{"eng"}},
		[]oidcfake.Option{oidcfake.WithIDTokenClaims("preferred_username")},
		func(c *OIDCConfig) { c.HTTPClient = &http.Client{Transport: stub} })
}

func TestOIDCUserinfoAnswersAtLogin(t *testing.T) {
	for _, tc := range userinfoCases {
		t.Run(tc.name, func(t *testing.T) {
			stub := &userinfoStub{}
			stub.mode.Store(tc.mode)
			ot := newUserinfoTest(t, stub)
			id, err := ot.deviceLogin(t, "sub-alice")
			if n := stub.hits.Load(); n != 1 {
				t.Fatalf("userinfo requests: %d", n)
			}
			logs := ot.log.String()
			switch tc.want {
			case uiAdmits:
				if err != nil || id.Via != ViaGroup("eng") {
					t.Fatalf("login: %+v %v", id, err)
				}
			case uiIgnored:
				if !errors.Is(err, ErrNotAllowed) || id.Login != "" {
					t.Fatalf("login: %+v %v, want a refusal for the missing group", id, err)
				}
				if !strings.Contains(logs, "the userinfo answer is not usable and is ignored") {
					t.Fatalf("log: %s", logs)
				}
			case uiFails:
				if err == nil || errors.Is(err, ErrNotAllowed) || !strings.Contains(err.Error(), tc.errHas) || id.Login != "" {
					t.Fatalf("login: %+v %v, want an error that decides nothing", id, err)
				}
				if !strings.Contains(logs, "oidc login failed") || strings.Contains(logs, "not usable") {
					t.Fatalf("log: %s", logs)
				}
			}
			if tc.want != uiAdmits && strings.Contains(logs, "oidc login admitted") {
				t.Fatalf("admitted: %s", logs)
			}
		})
	}
}

func TestCheckRefreshUserinfoAnswers(t *testing.T) {
	for _, withIDToken := range []bool{true, false} {
		for _, tc := range userinfoCases {
			name := tc.name + ", with an ID token"
			if !withIDToken {
				name = tc.name + ", without an ID token"
			}
			t.Run(name, func(t *testing.T) {
				stub := &userinfoStub{}
				ot := newUserinfoTest(t, stub)
				id := ot.mustLogin(t, "sub-alice")
				stub.mode.Store(tc.mode)
				before := stub.hits.Load()
				if !withIDToken {
					ot.fake.NextGrant(func(m map[string]any) { delete(m, "id_token") })
				}
				res := ot.check(t, id)
				if n := stub.hits.Load() - before; n != 1 {
					t.Fatalf("userinfo requests of the re-check: %d", n)
				}
				if !res.Answered || res.NoAnswer {
					t.Fatalf("result %+v: the token endpoint answered", res)
				}
				switch tc.want {
				case uiAdmits:
					if res.Verdict != Confirmed || res.Via != ViaGroup("eng") {
						t.Fatalf("result %+v", res)
					}
					return
				case uiIgnored:
					want := "a claim the policy needs is absent"
					if !withIDToken {
						want = "the userinfo answer is not usable"
					}
					if res.Err == nil || !strings.Contains(res.Err.Error(), want) {
						t.Fatalf("result %+v, want an error with %q", res, want)
					}
					if withIDToken && !strings.Contains(ot.log.String(), "the userinfo answer is not usable and is ignored") {
						t.Fatalf("log: %s", ot.log)
					}
				case uiFails:
					if res.Err == nil || !strings.Contains(res.Err.Error(), tc.errHas) {
						t.Fatalf("result %+v, want an error with %q", res, tc.errHas)
					}
				}
				if res.Verdict != Undecided || res.Reason != "" {
					t.Fatalf("result %+v, want Undecided", res)
				}
			})
		}
	}
}

func TestOIDCLoginWithoutIDToken(t *testing.T) {
	noIDToken := func(m map[string]any) { delete(m, "id_token") }
	check := func(t *testing.T, ot oidcTest, id Identity, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrNotAllowed) || !strings.Contains(err.Error(), "holds no ID token") {
			t.Fatalf("login: %v, want the missing ID token", err)
		}
		if id.Login != "" || id.Subject != "" || id.Upstream != nil {
			t.Fatalf("identity %+v", id)
		}
		if logs := ot.log.String(); strings.Contains(logs, "oidc login admitted") || !strings.Contains(logs, "oidc login failed") {
			t.Fatalf("log: %s", logs)
		}
	}
	t.Run("device", func(t *testing.T) {
		ot := newOIDCTest(t, usersPolicy(), nil, nil)
		ot.fake.NextGrant(noIDToken)
		id, err := ot.deviceLogin(t, "sub-alice")
		check(t, ot, id, err)
	})
	t.Run("code", func(t *testing.T) {
		ot := newOIDCTest(t, usersPolicy(), nil, nil)
		ot.fake.NextGrant(noIDToken)
		id, err := ot.exchange(t, "sub-alice", newCodeFlow("1"))
		check(t, ot, id, err)
	})
}

// The modes of jwksStub.
const (
	jwksPass int32 = iota
	jwks404
	jwksGarbage
	jwksNoUsableKey
	jwksExtraKeys
)

// jwksStub answers the requests for the key set by its mode and passes every
// other request to the network.
type jwksStub struct {
	mode atomic.Int32
	hits atomic.Int32
}

// unusableKeys are two keys ParseJWKS skips: an RSA key for encryption and a
// symmetric key.
var unusableKeys = []any{
	map[string]any{"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"},
	map[string]any{"kty": "oct", "k": "c2VjcmV0"},
}

func (s *jwksStub) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Path, "/jwks") {
		return http.DefaultTransport.RoundTrip(r)
	}
	s.hits.Add(1)
	answer := func(status int, header http.Header, body []byte) *http.Response {
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(body))), Request: r}
	}
	jsonHeader := http.Header{"Content-Type": {"application/json"}}
	switch s.mode.Load() {
	case jwks404:
		// The issuer's own set under a 404: only the status refuses it.
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		return answer(http.StatusNotFound, resp.Header.Clone(), body), nil
	case jwksGarbage:
		return answer(http.StatusOK, jsonHeader, []byte("<html>maintenance</html>")), nil
	case jwksNoUsableKey:
		body, err := json.Marshal(map[string]any{"keys": unusableKeys})
		if err != nil {
			return nil, err
		}
		return answer(http.StatusOK, jsonHeader, body), nil
	case jwksExtraKeys:
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		var set map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
			return nil, err
		}
		keys, _ := set["keys"].([]any)
		set["keys"] = append(keys, unusableKeys...)
		body, err := json.Marshal(set)
		if err != nil {
			return nil, err
		}
		return answer(resp.StatusCode, resp.Header.Clone(), body), nil
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestNewOIDCKeySetUnusableAtStart(t *testing.T) {
	for name, mode := range map[string]int32{
		"404":              jwks404,
		"no JSON":          jwksGarbage,
		"no usable key":    jwksNoUsableKey,
		"a usable set too": jwksPass,
	} {
		t.Run(name, func(t *testing.T) {
			fake := oidcfake.New(t)
			stub := &jwksStub{}
			stub.mode.Store(mode)
			_, err := NewOIDC(testContext(t), OIDCConfig{
				Issuer:     fake.URL(),
				ClientID:   fake.ClientID(),
				Policy:     usersPolicy(),
				HTTPClient: &http.Client{Transport: stub},
			})
			if stub.hits.Load() != 1 {
				t.Fatalf("key set requests: %d", stub.hits.Load())
			}
			if mode == jwksPass {
				if err != nil {
					t.Fatalf("NewOIDC: %v", err)
				}
				return
			}
			var ce *ConfigError
			if err == nil || errors.As(err, &ce) {
				t.Fatalf("NewOIDC: %v, want a plain error", err)
			}
			if strings.Contains(err.Error(), "maintenance") {
				t.Fatalf("the error repeats the reply: %v", err)
			}
		})
	}
}

func TestOIDCKeySetRefetchFailureKeepsTheOldSet(t *testing.T) {
	for name, mode := range map[string]int32{"404": jwks404, "no JSON": jwksGarbage, "no usable key": jwksNoUsableKey} {
		t.Run(name, func(t *testing.T) {
			stub := &jwksStub{}
			ot := newOIDCTest(t, usersPolicy(), []oidcfake.Option{oidcfake.WithJWKSCacheControl("max-age=300")},
				func(c *OIDCConfig) { c.HTTPClient = &http.Client{Transport: stub} })
			// Inside the five minutes of max-age the set is fresh.
			ot.clock.Advance(4 * time.Minute)
			ot.mustLogin(t, "sub-alice")
			if n := stub.hits.Load(); n != 1 {
				t.Fatalf("key set requests inside the freshness: %d", n)
			}
			// Past them the set is fetched again; the failure keeps the old set.
			stub.mode.Store(mode)
			ot.clock.Advance(time.Minute + time.Second)
			if id := ot.mustLogin(t, "sub-bob"); id.Login != "bob" {
				t.Fatalf("identity %+v", id)
			}
			if n := stub.hits.Load(); n != 2 {
				t.Fatalf("key set requests after the freshness: %d", n)
			}
			const warning = "the key set could not be fetched, the old one stays in use"
			if strings.Count(ot.log.String(), warning) != 1 {
				t.Fatalf("log: %s", ot.log)
			}
			// The failed attempt counts: nothing is asked inside the minute.
			ot.mustLogin(t, "sub-alice")
			if n := stub.hits.Load(); n != 2 {
				t.Fatalf("key set requests inside the minute: %d", n)
			}
			// A minute on, the issuer is asked again and its set is taken.
			stub.mode.Store(jwksPass)
			ot.clock.Advance(time.Minute + time.Second)
			ot.mustLogin(t, "sub-alice")
			if n := stub.hits.Load(); n != 3 || strings.Count(ot.log.String(), warning) != 1 {
				t.Fatalf("key set requests %d, log: %s", n, ot.log)
			}
		})
	}
}

func TestOIDCKeySetSkippedKeysAreLogged(t *testing.T) {
	const warning = "keys of the issuer's key set were not usable and are skipped"
	stub := &jwksStub{}
	stub.mode.Store(jwksExtraKeys)
	ot := newOIDCTest(t, usersPolicy(), nil, func(c *OIDCConfig) { c.HTTPClient = &http.Client{Transport: stub} })
	if logs := ot.log.String(); !strings.Contains(logs, warning) || !strings.Contains(logs, "skipped=2") {
		t.Fatalf("log: %s", logs)
	}
	// The usable key of the set still verifies.
	if id := ot.mustLogin(t, "sub-alice"); id.Login != "alice" {
		t.Fatalf("identity %+v", id)
	}

	clean := newOIDCTest(t, usersPolicy(), nil, nil)
	if strings.Contains(clean.log.String(), warning) {
		t.Fatalf("a set with no unusable key: %s", clean.log)
	}
}
