package oidcfake_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/oidc"
)

const deviceGrant = "urn:ietf:params:oauth:grant-type:device_code"

var noRedirect = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// reply is a decoded answer.
type reply struct {
	status int
	body   map[string]any
	raw    string
}

func (r reply) str(name string) string {
	s, _ := r.body[name].(string)
	return s
}

func do(t *testing.T, req *http.Request) reply {
	t.Helper()
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := reply{status: resp.StatusCode, raw: string(b)}
	_ = json.Unmarshal(b, &out.body)
	return out
}

func get(t *testing.T, target, bearer string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return do(t, req)
}

func post(t *testing.T, target string, form url.Values) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(t, req)
}

// endpoints reads the discovery document the way the provider will.
func endpoints(t *testing.T, s *oidcfake.Server) *oidc.Discovery {
	t.Helper()
	issuer := s.URL()
	r := get(t, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", "")
	d, err := oidc.ParseDiscovery([]byte(r.raw), issuer)
	if err != nil {
		t.Fatalf("ParseDiscovery: %v\n%s", err, r.raw)
	}
	return d
}

func keySet(t *testing.T, d *oidc.Discovery) *oidc.KeySet {
	t.Helper()
	r := get(t, d.JWKSURI, "")
	ks, err := oidc.ParseJWKS([]byte(r.raw))
	if err != nil {
		t.Fatalf("ParseJWKS: %v\n%s", err, r.raw)
	}
	return ks
}

func verify(t *testing.T, s *oidcfake.Server, ks *oidc.KeySet, raw string) (oidc.Claims, error) {
	t.Helper()
	return oidc.VerifyIDToken(raw, ks, oidc.Expect{Issuer: s.URL(), ClientID: oidcfake.ClientID})
}

func mustVerify(t *testing.T, s *oidcfake.Server, ks *oidc.KeySet, raw string) oidc.Claims {
	t.Helper()
	c, err := verify(t, s, ks, raw)
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	return c
}

func publicForm() url.Values { return url.Values{"client_id": {oidcfake.ClientID}} }

// deviceLogin runs the device flow as sub and returns the token answer.
func deviceLogin(t *testing.T, s *oidcfake.Server, d *oidc.Discovery, sub string) reply {
	t.Helper()
	form := publicForm()
	form.Set("scope", "openid profile offline_access")
	start := post(t, d.DeviceAuthorizationEndpoint, form)
	if start.status != http.StatusOK {
		t.Fatalf("device start: %d %s", start.status, start.raw)
	}
	poll := publicForm()
	poll.Set("grant_type", deviceGrant)
	poll.Set("device_code", start.str("device_code"))
	if r := post(t, d.TokenEndpoint, poll); r.status != http.StatusBadRequest || r.str("error") != "authorization_pending" {
		t.Fatalf("pending poll: %d %s", r.status, r.raw)
	}
	s.ApproveDevice(start.str("user_code"), sub)
	r := post(t, d.TokenEndpoint, poll)
	if r.status != http.StatusOK {
		t.Fatalf("approved poll: %d %s", r.status, r.raw)
	}
	return r
}

func TestDiscoveryParses(t *testing.T) {
	for _, tc := range []struct{ name, path string }{
		{"root", ""},
		{"path", "/tenant/x"},
		{"trailing slash", "/tenant/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := oidcfake.New(t, oidcfake.WithPath(tc.path))
			if !strings.HasSuffix(s.URL(), tc.path) {
				t.Fatalf("URL() = %q, want suffix %q", s.URL(), tc.path)
			}
			d := endpoints(t, s)
			if !d.DeviceFlow() || !d.CodeFlowS256() {
				t.Fatalf("device %v, S256 %v", d.DeviceFlow(), d.CodeFlowS256())
			}
			if n := keySet(t, d).Len(); n != 1 {
				t.Fatalf("keys = %d", n)
			}
		})
	}
}

func TestDiscoveryKnobs(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithoutDevice(), oidcfake.WithoutUserinfo(), oidcfake.WithS256Missing(), oidcfake.WithIssParameter())
	d := endpoints(t, s)
	if d.DeviceFlow() || d.UserinfoEndpoint != "" || d.CodeFlowS256() || !d.IssParameter() {
		t.Fatalf("device %v userinfo %q S256 %v iss %v", d.DeviceFlow(), d.UserinfoEndpoint, d.CodeFlowS256(), d.IssParameter())
	}
	if r := get(t, s.URL()+"/userinfo", "x"); r.status != http.StatusNotFound {
		t.Fatalf("userinfo status = %d", r.status)
	}
	if r := post(t, s.URL()+"/device", publicForm()); r.status != http.StatusNotFound {
		t.Fatalf("device status = %d", r.status)
	}

	m := oidcfake.New(t, oidcfake.WithDiscoveryIssuer("https://other.example"))
	r := get(t, m.URL()+"/.well-known/openid-configuration", "")
	if _, err := oidc.ParseDiscovery([]byte(r.raw), m.URL()); err == nil {
		t.Fatal("a mismatching issuer parsed")
	}
}

func TestDeviceFlowEachAlgorithm(t *testing.T) {
	for _, alg := range []string{oidcfake.RS256, oidcfake.ES256, oidcfake.EdDSA} {
		t.Run(alg, func(t *testing.T) {
			s := oidcfake.New(t, oidcfake.WithAlg(alg))
			s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice", "groups": []string{"dev"}})
			d := endpoints(t, s)
			r := deviceLogin(t, s, d, "sub-1")
			c := mustVerify(t, s, keySet(t, d), r.str("id_token"))
			if v, _, _ := c.String("preferred_username"); v != "alice" {
				t.Fatalf("preferred_username = %q", v)
			}
			if r.str("refresh_token") == "" || r.str("access_token") == "" {
				t.Fatalf("answer lacks a token: %v", r.body)
			}
			// the device code is spent
			again := publicForm()
			again.Set("grant_type", deviceGrant)
			again.Set("device_code", "gone")
			if e := post(t, d.TokenEndpoint, again); e.status != http.StatusBadRequest || e.str("error") != "invalid_grant" {
				t.Fatalf("unknown device code: %d %s", e.status, e.raw)
			}
		})
	}
}

func TestDeviceErrorsAreOAuthErrors(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithClock(func() time.Time { return time.Unix(1_800_000_000, 0) }))
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice"})
	d := endpoints(t, s)
	start := func() (device, user string) {
		r := post(t, d.DeviceAuthorizationEndpoint, publicForm())
		return r.str("device_code"), r.str("user_code")
	}
	poll := func(code string) reply {
		f := publicForm()
		f.Set("grant_type", deviceGrant)
		f.Set("device_code", code)
		return post(t, d.TokenEndpoint, f)
	}
	code, user := start()
	s.DenyDevice(user)
	if r := poll(code); r.status != 400 || r.str("error") != "access_denied" {
		t.Fatalf("denied: %d %s", r.status, r.raw)
	}
	code, user = start()
	s.ExpireDevice(user)
	if r := poll(code); r.status != 400 || r.str("error") != "expired_token" {
		t.Fatalf("expired: %d %s", r.status, r.raw)
	}
	code, _ = start()
	s.SetSlowDown()
	if r := poll(code); r.status != 400 || r.str("error") != "slow_down" {
		t.Fatalf("slow down: %d %s", r.status, r.raw)
	}
	if r := poll(code); r.str("error") != "authorization_pending" {
		t.Fatalf("after slow down: %d %s", r.status, r.raw)
	}
	// the fake's answers parse as the provider reads them
	if _, err := oidc.ParseTokenAnswer(400, []byte(`{"error":"slow_down"}`)); oidc.ErrorCode(err) != oidc.CodeSlowDown {
		t.Fatalf("ParseTokenAnswer: %v", err)
	}
	s.SetInterval(9)
	if r := post(t, d.DeviceAuthorizationEndpoint, publicForm()); r.body["interval"] != float64(9) {
		t.Fatalf("interval = %v", r.body["interval"])
	}
}

func TestClientAuthentication(t *testing.T) {
	secret := strings.Repeat("s", 40)
	s := oidcfake.New(t, oidcfake.WithClientSecret(secret))
	d := endpoints(t, s)

	if r := post(t, d.DeviceAuthorizationEndpoint, publicForm()); r.status != http.StatusUnauthorized || r.str("error") != "invalid_client" {
		t.Fatalf("no secret: %d %s", r.status, r.raw)
	}
	form := publicForm()
	form.Set("client_secret", secret)
	if r := post(t, d.DeviceAuthorizationEndpoint, form); r.status != http.StatusOK || s.LastClientAuth() != "post" {
		t.Fatalf("post: %d %s (%s)", r.status, r.raw, s.LastClientAuth())
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, d.DeviceAuthorizationEndpoint, strings.NewReader("scope=openid"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(oidcfake.ClientID), url.QueryEscape(secret))
	if r := do(t, req); r.status != http.StatusOK || s.LastClientAuth() != "basic" {
		t.Fatalf("basic: %d %s (%s)", r.status, r.raw, s.LastClientAuth())
	}
	req, err = http.NewRequestWithContext(context.Background(), http.MethodPost, d.TokenEndpoint, strings.NewReader("grant_type=refresh_token"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(oidcfake.ClientID, "wrong")
	if r := do(t, req); r.status != http.StatusUnauthorized || r.str("error") != "invalid_client" {
		t.Fatalf("wrong secret: %d %s", r.status, r.raw)
	}
}

// codeLogin runs the authorization code flow and returns the token endpoint's
// form for the exchange.
func codeLogin(t *testing.T, d *oidc.Discovery, redirect, verifier, nonce string) (redirected *url.URL, form url.Values) {
	t.Helper()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {oidcfake.ClientID},
		"redirect_uri":          {redirect},
		"scope":                 {"openid"},
		"state":                 {"st-1"},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, d.AuthorizationEndpoint+"?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize status = %d", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	form = publicForm()
	form.Set("grant_type", "authorization_code")
	form.Set("code", loc.Query().Get("code"))
	form.Set("redirect_uri", redirect)
	form.Set("code_verifier", verifier)
	return loc, form
}

func TestCodeFlowWithPKCE(t *testing.T) {
	const redirect = "http://127.0.0.1:1/oidc/callback"
	s := oidcfake.New(t, oidcfake.WithRedirectURI(redirect), oidcfake.WithIssParameter())
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice"})
	d := endpoints(t, s)
	verifier := strings.Repeat("v", 43)

	s.AuthorizeAs("sub-1")
	loc, form := codeLogin(t, d, redirect, verifier, "nonce-1")
	if loc.Query().Get("state") != "st-1" || loc.Query().Get("iss") != s.URL() {
		t.Fatalf("redirect = %s", loc)
	}
	if s.LastAuthorize().Get("nonce") != "nonce-1" {
		t.Fatalf("last authorize = %v", s.LastAuthorize())
	}

	wrong := url.Values{}
	for k, v := range form {
		wrong[k] = v
	}
	wrong.Set("code_verifier", strings.Repeat("w", 43))
	if r := post(t, d.TokenEndpoint, wrong); r.status != http.StatusBadRequest || r.str("error") != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %s", r.status, r.raw)
	}
	// a refused code is spent
	if r := post(t, d.TokenEndpoint, form); r.str("error") != "invalid_grant" {
		t.Fatalf("spent code: %d %s", r.status, r.raw)
	}

	s.AuthorizeAs("sub-1")
	_, form = codeLogin(t, d, redirect, verifier, "nonce-2")
	other := url.Values{}
	for k, v := range form {
		other[k] = v
	}
	other.Set("redirect_uri", "http://127.0.0.1:2/oidc/callback")
	if r := post(t, d.TokenEndpoint, other); r.str("error") != "invalid_grant" {
		t.Fatalf("wrong redirect_uri: %d %s", r.status, r.raw)
	}

	s.AuthorizeAs("sub-1")
	_, form = codeLogin(t, d, redirect, verifier, "nonce-3")
	r := post(t, d.TokenEndpoint, form)
	if r.status != http.StatusOK {
		t.Fatalf("exchange: %d %s", r.status, r.raw)
	}
	_, err := oidc.VerifyIDToken(r.str("id_token"), keySet(t, d), oidc.Expect{
		Issuer: s.URL(), ClientID: oidcfake.ClientID, CheckNonce: true, Nonce: "nonce-3",
	})
	if err != nil {
		t.Fatalf("VerifyIDToken with the nonce: %v", err)
	}
}

func TestAuthorizeSteps(t *testing.T) {
	const redirect = "http://127.0.0.1:1/oidc/callback"
	s := oidcfake.New(t, oidcfake.WithRedirectURI(redirect))
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)

	s.DenyAuthorize()
	loc, _ := codeLogin(t, d, redirect, strings.Repeat("v", 43), "n")
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" || loc.Query().Get("state") != "st-1" {
		t.Fatalf("denied redirect = %s", loc)
	}

	s.AuthorizeAs("sub-1")
	s.NextIss("https://evil.example")
	loc, _ = codeLogin(t, d, redirect, strings.Repeat("v", 43), "n")
	if loc.Query().Get("iss") != "https://evil.example" {
		t.Fatalf("iss = %q", loc.Query().Get("iss"))
	}

	// an unregistered redirect_uri is a plain error, never a redirect
	q := url.Values{"client_id": {oidcfake.ClientID}, "redirect_uri": {"http://127.0.0.1:9/x"}, "response_type": {"code"}}
	if r := get(t, d.AuthorizationEndpoint+"?"+q.Encode(), ""); r.status != http.StatusBadRequest {
		t.Fatalf("unregistered redirect: %d", r.status)
	}
}

func TestRefreshRotation(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithRefreshRotation())
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice"})
	d := endpoints(t, s)
	first := deviceLogin(t, s, d, "sub-1")
	old := first.str("refresh_token")

	form := publicForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", old)
	r := post(t, d.TokenEndpoint, form)
	if r.status != http.StatusOK || r.str("refresh_token") == "" || r.str("refresh_token") == old || r.str("id_token") == "" {
		t.Fatalf("rotation: %d %s", r.status, r.raw)
	}
	if again := post(t, d.TokenEndpoint, form); again.status != http.StatusBadRequest || again.str("error") != "invalid_grant" {
		t.Fatalf("old token: %d %s", again.status, again.raw)
	}
	form.Set("refresh_token", r.str("refresh_token"))
	if ok := post(t, d.TokenEndpoint, form); ok.status != http.StatusOK {
		t.Fatalf("new token: %d %s", ok.status, ok.raw)
	}
}

func TestRefreshWithoutRotationOrIDToken(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithoutIDTokenOnRefresh())
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	rt := deviceLogin(t, s, d, "sub-1").str("refresh_token")
	form := publicForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)
	for i := 0; i < 2; i++ {
		r := post(t, d.TokenEndpoint, form)
		if r.status != http.StatusOK || r.str("id_token") != "" || r.str("refresh_token") != "" {
			t.Fatalf("refresh %d: %d %s", i, r.status, r.raw)
		}
	}
}

func TestWithoutRefreshTokens(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithoutRefreshTokens())
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	if r := deviceLogin(t, s, d, "sub-1"); r.str("refresh_token") != "" {
		t.Fatalf("a refresh token was issued: %s", r.raw)
	}
}

func TestDisableAndRename(t *testing.T) {
	s := oidcfake.New(t)
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice"})
	d := endpoints(t, s)
	first := deviceLogin(t, s, d, "sub-1")
	form := publicForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", first.str("refresh_token"))

	s.Rename("sub-1", "alicia")
	r := post(t, d.TokenEndpoint, form)
	c := mustVerify(t, s, keySet(t, d), r.str("id_token"))
	if v, _, _ := c.String("preferred_username"); v != "alicia" {
		t.Fatalf("renamed to %q", v)
	}
	s.SetClaims("sub-1", oidcfake.Claims{"preferred_username": "al"})
	c = mustVerify(t, s, keySet(t, d), post(t, d.TokenEndpoint, form).str("id_token"))
	if v, _, _ := c.String("preferred_username"); v != "al" {
		t.Fatalf("claims replaced: %q", v)
	}

	s.Disable("sub-1")
	if r := post(t, d.TokenEndpoint, form); r.status != http.StatusBadRequest || r.str("error") != "invalid_grant" {
		t.Fatalf("disabled: %d %s", r.status, r.raw)
	}
}

func TestRotateKeys(t *testing.T) {
	s := oidcfake.New(t)
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	oldSet := keySet(t, d)
	oldToken := deviceLogin(t, s, d, "sub-1").str("id_token")

	s.RotateKeys(true)
	both := keySet(t, d)
	if both.Len() != 2 {
		t.Fatalf("keys after a rotation that keeps the old one = %d", both.Len())
	}
	newToken := deviceLogin(t, s, d, "sub-1").str("id_token")
	mustVerify(t, s, both, oldToken)
	mustVerify(t, s, both, newToken)
	if _, err := verify(t, s, oldSet, newToken); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("new token against the old set: %v", err)
	}

	s.RotateKeys(false)
	only := keySet(t, d)
	if only.Len() != 1 {
		t.Fatalf("keys after a rotation that drops the old ones = %d", only.Len())
	}
	if _, err := verify(t, s, only, oldToken); !errors.Is(err, oidc.ErrKeyNotFound) {
		t.Fatalf("old token against the new set: %v", err)
	}
	if got := s.Requests(oidcfake.EndpointJWKS); got != 3 {
		t.Fatalf("JWKS requests = %d, want 3", got)
	}
}

func TestNextIDTokenAffectsOneToken(t *testing.T) {
	s := oidcfake.New(t)
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice"})
	d := endpoints(t, s)
	ks := keySet(t, d)

	for name, edit := range map[string]func(*oidcfake.Claims, *oidcfake.Header){
		"aud":     func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["aud"] = "other-client" },
		"expired": func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["exp"] = time.Now().Add(-time.Hour).Unix() },
		"none":    func(_ *oidcfake.Claims, h *oidcfake.Header) { (*h)["alg"] = "none" },
		"HS256":   func(_ *oidcfake.Claims, h *oidcfake.Header) { (*h)["alg"] = "HS256" },
		"kid":     func(_ *oidcfake.Claims, h *oidcfake.Header) { (*h)["kid"] = "unknown" },
		"sub":     func(c *oidcfake.Claims, _ *oidcfake.Header) { (*c)["sub"] = "sub-2" },
	} {
		s.NextIDToken(edit)
		bad := deviceLogin(t, s, d, "sub-1").str("id_token")
		c, err := verify(t, s, ks, bad)
		switch name {
		case "sub":
			if err != nil || c.Subject() != "sub-2" {
				t.Fatalf("%s: err %v, sub %q", name, err, c.Subject())
			}
		default:
			if err == nil {
				t.Fatalf("%s: the changed token verified", name)
			}
		}
		// the next token is whole again
		mustVerify(t, s, ks, deviceLogin(t, s, d, "sub-1").str("id_token"))
	}
}

func TestOutageAndNextAnswer(t *testing.T) {
	s := oidcfake.New(t)
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	form := publicForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", "x")

	for _, status := range []int{503, 429} {
		s.Outage(status)
		if r := post(t, d.TokenEndpoint, form); r.status != status {
			t.Fatalf("outage %d: got %d", status, r.status)
		}
	}
	s.Heal()
	if r := post(t, d.TokenEndpoint, form); r.str("error") != "invalid_grant" {
		t.Fatalf("healed: %d %s", r.status, r.raw)
	}

	s.NextTokenAnswer(200, "not json")
	if r := post(t, d.TokenEndpoint, form); r.status != 200 || r.raw != "not json" {
		t.Fatalf("next answer: %d %q", r.status, r.raw)
	}
	if r := post(t, d.TokenEndpoint, form); r.str("error") != "invalid_grant" {
		t.Fatalf("after the next answer: %d %s", r.status, r.raw)
	}
}

func TestDropNextAnswer(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithRefreshRotation())
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	rt := deviceLogin(t, s, d, "sub-1").str("refresh_token")
	form := publicForm()
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)

	s.DropNextAnswer()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := noRedirect.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("the dropped answer arrived")
	}
	// the refresh was carried out: the token is spent
	if r := post(t, d.TokenEndpoint, form); r.str("error") != "invalid_grant" {
		t.Fatalf("after the dropped answer: %d %s", r.status, r.raw)
	}
}

func TestUserinfo(t *testing.T) {
	s := oidcfake.New(t, oidcfake.WithIDTokenClaims("preferred_username"))
	s.AddUser("sub-1", oidcfake.Claims{"preferred_username": "alice", "email": "alice@example.org", "email_verified": true})
	d := endpoints(t, s)
	r := deviceLogin(t, s, d, "sub-1")
	c := mustVerify(t, s, keySet(t, d), r.str("id_token"))
	if _, present, _ := c.String("email"); present {
		t.Fatal("the ID token carries a claim WithIDTokenClaims left out")
	}

	if u := get(t, d.UserinfoEndpoint, "bad"); u.status != http.StatusUnauthorized {
		t.Fatalf("userinfo with a bad token: %d", u.status)
	}
	u := get(t, d.UserinfoEndpoint, r.str("access_token"))
	if u.status != 200 || u.str("sub") != "sub-1" || u.str("email") != "alice@example.org" || u.body["email_verified"] != true {
		t.Fatalf("userinfo: %d %s", u.status, u.raw)
	}
	s.SetUserinfoSub("sub-9")
	if u := get(t, d.UserinfoEndpoint, r.str("access_token")); u.str("sub") != "sub-9" {
		t.Fatalf("userinfo sub = %q", u.str("sub"))
	}
	if got := s.Requests(oidcfake.EndpointUserinfo); got != 3 {
		t.Fatalf("userinfo requests = %d", got)
	}
}

func TestClockOption(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := oidcfake.New(t, oidcfake.WithClock(func() time.Time { return now }), oidcfake.WithTokenLifetime(10*time.Minute))
	s.AddUser("sub-1", oidcfake.Claims{})
	d := endpoints(t, s)
	tok := deviceLogin(t, s, d, "sub-1").str("id_token")
	c, err := oidc.VerifyIDToken(tok, keySet(t, d), oidc.Expect{Issuer: s.URL(), ClientID: oidcfake.ClientID, Now: now.Add(time.Minute)})
	if err != nil || c.Subject() != "sub-1" {
		t.Fatalf("verify at the fake's time: %v", err)
	}
	if _, err := oidc.VerifyIDToken(tok, keySet(t, d), oidc.Expect{Issuer: s.URL(), ClientID: oidcfake.ClientID, Now: now.Add(time.Hour)}); !errors.Is(err, oidc.ErrTokenExpired) {
		t.Fatalf("verify an hour later: %v", err)
	}
}
