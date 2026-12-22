package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oidc"
)

// The bounds of the OIDC provider's requests and key cache.
const (
	// defaultOIDCTimeout bounds one request to the issuer.
	defaultOIDCTimeout = 15 * time.Second
	// oidcDiscoveryBound bounds the discovery at start, retries included.
	oidcDiscoveryBound = 30 * time.Second
	// oidcDiscoveryPause is the first pause between two discovery attempts;
	// it doubles.
	oidcDiscoveryPause = time.Second
	// oidcIdentifyBound bounds the identification of a granted login: the
	// key refetch and the userinfo call.
	oidcIdentifyBound = 30 * time.Second
	// maxDeviceReply bounds the answer of the device authorization endpoint.
	maxDeviceReply = oidc.MaxTokenAnswerBytes
	// maxDeviceExpiry caps the life of a device code.
	maxDeviceExpiry = time.Hour
	// maxDeviceCodeLen bounds the device code and the user code.
	maxDeviceCodeLen = 2048

	// The freshness of a key set: the Cache-Control max-age clamped to this
	// range, or the default without one.
	jwksMinAge     = 5 * time.Minute
	jwksMaxAge     = 24 * time.Hour
	jwksDefaultAge = time.Hour
	// jwksRefetchGap is the shortest time between two fetches of the key set
	// (an unknown kid refetches at most this often).
	jwksRefetchGap = time.Minute
)

// ConfigError is a configuration of the OIDC provider that cannot be used: a
// setting that is wrong, or a discovery document the broker cannot work with.
// The broker maps it to a configuration exit. It never quotes a value.
type ConfigError struct {
	Err error
}

// Error implements error.
func (e *ConfigError) Error() string { return "identity: oidc: configuration: " + e.Err.Error() }

// Unwrap returns the cause.
func (e *ConfigError) Unwrap() error { return e.Err }

func configErr(format string, args ...any) error {
	return &ConfigError{Err: fmt.Errorf(format, args...)}
}

// errTooLarge marks a reply longer than its bound.
var errTooLarge = errors.New("identity: oidc: the reply is too large")

// transportError is a request that got no usable answer: a network error, a
// timeout or a reply that broke off. sent is set when the request was written
// in full before that: only then may the issuer have acted on it. A failure
// before (a name that does not resolve, a refused connection) is not.
type transportError struct {
	err  error
	sent bool
}

func (e *transportError) Error() string { return e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// OIDCConfig configures the OIDC provider.
type OIDCConfig struct {
	// Issuer is the issuer identifier, used verbatim (oidc.ValidIssuer).
	Issuer string
	// ClientID is the broker's client id at the issuer.
	ClientID string
	// ClientSecret is the secret of a confidential client, "" for a public
	// one. It is never logged and never put into an error.
	ClientSecret string
	// Scopes are the scopes asked for after openid.
	Scopes []string
	// AuthParams are extra parameters of the authorization request.
	AuthParams url.Values
	// Policy says who may sign in.
	Policy OIDCPolicy
	// RedirectURL is the broker's callback. Empty means no code flow.
	RedirectURL string
	// Recheck says the re-check is on: offline access is asked for, and a
	// login without a refresh token is refused.
	Recheck bool
	// HTTPClient is the client the provider talks to the issuer with. The
	// provider uses a copy of it that follows no redirect. Nil means a
	// client with a 15 second timeout.
	HTTPClient *http.Client
	// Clock is the provider's source of time. Nil means time.Now.
	Clock func() time.Time
	// Logger receives the provider's log lines. Nil means none are written.
	Logger *slog.Logger

	// Unexported knobs of the tests: the bound and the first pause of the
	// discovery at start.
	discoveryBound time.Duration
	discoveryPause time.Duration
}

// OIDC is the provider that signs users in at an OpenID Connect issuer and
// admits them by OIDCPolicy.
//
// It reads the issuer's discovery document at start, keeps the issuer's
// signing keys with rotation, and runs the device flow and the authorization
// code flow itself. The tokens of the issuer never go into a log or an error:
// the access token and the ID token are dropped once the login is
// identified, and the refresh token travels in Identity.Upstream.
type OIDC struct {
	issuer       string
	clientID     string
	clientSecret string
	disco        *oidc.Discovery
	auth         oidc.ClientAuth
	policy       OIDCPolicy
	scopes       []string
	offline      bool
	authParams   url.Values
	redirectURL  string
	recheck      bool
	needed       []string

	client *http.Client
	now    func() time.Time
	log    *slog.Logger

	logins *deviceLogins[*oidc.TokenAnswer]

	keys struct {
		mu      sync.Mutex
		set     *oidc.KeySet
		expires time.Time
		lastTry time.Time
		tried   bool
	}
}

var (
	_ Provider       = (*OIDC)(nil)
	_ DeviceFlow     = (*OIDC)(nil)
	_ CodeFlow       = (*OIDC)(nil)
	_ RefreshChecker = (*OIDC)(nil)
)

// NewOIDC returns the OIDC provider for cfg. It reads and checks the
// issuer's discovery document (retrying an issuer that cannot be reached for
// up to 30 seconds) and fetches the first key set. A setting or a document
// that cannot be used is a *ConfigError; an issuer that cannot be reached, or
// a key set that cannot be fetched, is a plain error.
func NewOIDC(ctx context.Context, cfg OIDCConfig) (*OIDC, error) {
	if err := oidc.ValidIssuer(cfg.Issuer); err != nil {
		return nil, &ConfigError{Err: err}
	}
	if cfg.ClientID == "" {
		return nil, configErr("the client id is empty")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, &ConfigError{Err: err}
	}
	for _, s := range cfg.Scopes {
		if !oidc.ValidScopeToken(s) {
			return nil, configErr("a scope is no scope token")
		}
	}
	if _, err := oidc.ParseAuthParams(cfg.AuthParams.Encode()); err != nil {
		return nil, &ConfigError{Err: err}
	}
	if cfg.RedirectURL != "" {
		u, err := url.Parse(cfg.RedirectURL)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			return nil, configErr("the redirect URL is no absolute http or https URL")
		}
	}

	client := http.Client{Timeout: defaultOIDCTimeout}
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	// No request follows a redirect: a token endpoint that answers with one
	// is misconfigured, and following it would send the client secret or a
	// token to another address.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	o := &OIDC{
		issuer:       cfg.Issuer,
		clientID:     cfg.ClientID,
		clientSecret: cfg.ClientSecret,
		policy:       cfg.Policy,
		authParams:   cfg.AuthParams,
		redirectURL:  cfg.RedirectURL,
		recheck:      cfg.Recheck,
		needed:       policyClaims(cfg.Policy),
		client:       &client,
		now:          now,
		log:          log,
		logins:       newDeviceLogins[*oidc.TokenAnswer](now),
	}

	bound, pause := cfg.discoveryBound, cfg.discoveryPause
	if bound <= 0 {
		bound = oidcDiscoveryBound
	}
	if pause <= 0 {
		pause = oidcDiscoveryPause
	}
	disco, err := o.discover(ctx, bound, pause)
	if err != nil {
		return nil, err
	}
	o.disco = disco
	o.auth = disco.AuthMethod(cfg.ClientSecret != "")
	o.offline = cfg.Recheck && disco.OfflineAccess()
	o.scopes = oidc.Scopes(cfg.Scopes, o.offline)

	o.keys.mu.Lock()
	err = o.fetchKeysLocked(ctx)
	o.keys.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return o, nil
}

// policyClaims lists the claims a decision of the policy reads.
func policyClaims(p OIDCPolicy) []string {
	var names []string
	if p.LoginClaim == LoginClaimEmailLocal {
		names = append(names, oidc.ClaimEmail, oidc.ClaimEmailVerified)
	} else {
		names = append(names, p.loginClaim())
	}
	if len(p.AllowedGroups) > 0 {
		names = append(names, p.groupsClaim())
	}
	if len(p.AllowedDomains) > 0 {
		names = append(names, oidc.ClaimEmail, oidc.ClaimEmailVerified)
	}
	for claim := range p.Required {
		names = append(names, claim)
	}
	return names
}

// discover reads the discovery document, retrying a transport error, a 5xx, a
// 408 and a 429 (an issuer that is busy or limiting, not misconfigured) with a
// doubling pause until bound has passed.
func (o *OIDC) discover(ctx context.Context, bound, pause time.Duration) (*oidc.Discovery, error) {
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	target := oidc.DiscoveryURL(o.issuer)
	var last error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, configErr("the discovery address is not usable")
		}
		req.Header.Set("Accept", "application/json")
		status, _, body, err := o.do(req, oidc.MaxDiscoveryBytes)
		switch {
		case errors.Is(err, errTooLarge):
			return nil, &ConfigError{Err: &oidc.DiscoveryError{Reason: "too large"}}
		case err != nil:
			last = err
		case status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests:
			last = fmt.Errorf("identity: oidc: discovery: status %d", status)
		case status != http.StatusOK:
			return nil, configErr("the discovery document is not served (status %d)", status)
		default:
			d, err := oidc.ParseDiscovery(body, o.issuer)
			if err != nil {
				return nil, &ConfigError{Err: err}
			}
			return d, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("identity: oidc: the issuer is not reachable: %w", last)
		case <-time.After(pause):
			pause *= 2
		}
	}
}

// Name returns ProviderOIDC.
func (o *OIDC) Name() string { return ProviderOIDC }

// Issuer returns the configured issuer.
func (o *OIDC) Issuer() string { return o.issuer }

// Discovery returns the checked discovery document of the issuer.
func (o *OIDC) Discovery() *oidc.Discovery { return o.disco }

// Scopes returns the scopes of an authorization or device request.
func (o *OIDC) Scopes() []string { return append([]string(nil), o.scopes...) }

// DeviceEnabled reports whether the issuer has a device authorization
// endpoint.
func (o *OIDC) DeviceEnabled() bool { return o.disco.DeviceFlow() }

// CodeEnabled reports whether the authorization code flow is on: the broker
// has a callback and the issuer does not rule out PKCE S256.
func (o *OIDC) CodeEnabled() bool { return o.redirectURL != "" && o.disco.CodeFlowS256() }

// Allowed reports whether an identity this provider admitted is still
// served. An identity of another provider or of another issuer is ErrForeign
// (nothing is revoked: switching back makes it work again); any other
// refusal wraps ErrNotAllowed. It asks nobody.
func (o *OIDC) Allowed(id Identity) error {
	if id.Provider != ProviderOIDC || !o.owns(id.Subject) {
		return ErrForeign
	}
	return o.policy.Check(id)
}

// OIDCSubject returns the Subject of the identity of the account sub of
// issuer: the pair, so no two issuers share an account.
func OIDCSubject(issuer, sub string) string { return OIDCSubjectPrefix(issuer) + sub }

// OIDCSubjectPrefix returns the start of every Subject of an account of
// issuer.
func OIDCSubjectPrefix(issuer string) string { return issuer + "#" }

// OwnsOIDCSubject reports whether subject is the Subject of an account of
// issuer.
func OwnsOIDCSubject(issuer, subject string) bool {
	return strings.HasPrefix(subject, OIDCSubjectPrefix(issuer))
}

// subjectOf returns the Subject of an identity of this issuer.
func (o *OIDC) subjectOf(sub string) string { return OIDCSubject(o.issuer, sub) }

// owns reports whether subject is the Subject of an identity of this issuer.
func (o *OIDC) owns(subject string) bool { return OwnsOIDCSubject(o.issuer, subject) }

// do sends req and returns the status, the headers and the body, read up to
// limit bytes (a longer reply is errTooLarge). A request that got no usable
// answer is a *transportError. No error repeats a part of a reply or of a
// request: a reply can hold a token.
func (o *OIDC) do(req *http.Request, limit int64) (int, http.Header, []byte, error) {
	req.Header.Set("User-Agent", "peerbus")
	var wrote atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				wrote.Store(true)
			}
		},
	}))
	resp, err := o.client.Do(req)
	if err != nil {
		return 0, nil, nil, &transportError{
			err:  fmt.Errorf("identity: oidc: %s %s: %w", req.Method, req.URL.Path, err),
			sent: wrote.Load(),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, nil, &transportError{
			err:  fmt.Errorf("identity: oidc: %s %s: reading the reply: %w", req.Method, req.URL.Path, err),
			sent: true,
		}
	}
	if int64(len(body)) > limit {
		return resp.StatusCode, resp.Header, nil, errTooLarge
	}
	return resp.StatusCode, resp.Header, body, nil
}

// postForm posts form to endpoint with the client authentication of the
// issuer's document.
func (o *OIDC) postForm(ctx context.Context, endpoint string, form url.Values, limit int64) (int, []byte, error) {
	form = cloneValues(form)
	basic := false
	switch o.auth {
	case oidc.AuthBasic:
		basic = true
	case oidc.AuthPost:
		form.Set("client_id", o.clientID)
		form.Set("client_secret", o.clientSecret)
	default:
		form.Set("client_id", o.clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, fmt.Errorf("identity: oidc: POST %s: not a usable address", endpoint)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic {
		// RFC 6749 section 2.3.1: both values are form-urlencoded first.
		req.SetBasicAuth(url.QueryEscape(o.clientID), url.QueryEscape(o.clientSecret))
	}
	status, _, body, err := o.do(req, limit)
	return status, body, err
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v)+2)
	for k, vs := range v {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// tokenRequest posts a grant to the token endpoint and reads the answer: a
// grant, a *oidc.TokenError for a refusal, oidc.ErrTokenAnswer for an answer
// that is neither, or a *transportError for no answer at all.
func (o *OIDC) tokenRequest(ctx context.Context, form url.Values) (*oidc.TokenAnswer, error) {
	status, body, err := o.tokenPost(ctx, form)
	if err != nil {
		return nil, err
	}
	return oidc.ParseTokenAnswer(status, body)
}

// tokenPost posts a grant to the token endpoint and returns the answer as it
// came. A reply over the bound is oidc.ErrTokenAnswer, no answer read.
func (o *OIDC) tokenPost(ctx context.Context, form url.Values) (int, []byte, error) {
	status, body, err := o.postForm(ctx, o.disco.TokenEndpoint, form, oidc.MaxTokenAnswerBytes)
	if errors.Is(err, errTooLarge) {
		return 0, nil, oidc.ErrTokenAnswer
	}
	return status, body, err
}

// Start asks the issuer for a device code and returns the code the user has
// to enter, under a fresh random handle. It is ErrUnsupported when the issuer
// has no device authorization endpoint.
func (o *OIDC) Start(ctx context.Context) (DeviceStart, error) {
	if !o.DeviceEnabled() {
		return DeviceStart{}, ErrUnsupported
	}
	// client_id is in the form next to a Basic header too: RFC 8628 section 3.1
	// defines it as a parameter of this request, and an issuer may refuse the
	// request without it (invalid_request). It is no second authentication.
	form := url.Values{
		"client_id": {o.clientID},
		"scope":     {strings.Join(o.scopes, " ")},
	}
	status, body, err := o.postForm(ctx, o.disco.DeviceAuthorizationEndpoint, form, maxDeviceReply)
	if errors.Is(err, errTooLarge) {
		return DeviceStart{}, errors.New("identity: oidc: device authorization: the reply is too large")
	}
	if err != nil {
		return DeviceStart{}, err
	}
	if status != http.StatusOK {
		if _, err := oidc.ParseTokenAnswer(status, body); err != nil {
			var refusal *oidc.TokenError
			if errors.As(err, &refusal) && refusal.Code != "" {
				return DeviceStart{}, fmt.Errorf("identity: oidc: device authorization refused: %s", refusal.Code)
			}
		}
		return DeviceStart{}, fmt.Errorf("identity: oidc: device authorization: status %d", status)
	}
	var reply struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		// VerificationURL is the name an issuer that predates RFC 8628
		// gives the member; it is read only without verification_uri.
		VerificationURL string `json:"verification_url"`
		ExpiresIn       int64  `json:"expires_in"`
		Interval        *int64 `json:"interval"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return DeviceStart{}, errors.New("identity: oidc: device authorization: the reply is not the expected JSON")
	}
	if reply.VerificationURI == "" {
		reply.VerificationURI = reply.VerificationURL
	}
	if reply.DeviceCode == "" || len(reply.DeviceCode) > maxDeviceCodeLen ||
		reply.UserCode == "" || len(reply.UserCode) > maxDeviceCodeLen ||
		reply.ExpiresIn <= 0 || oidc.ValidEndpoint(reply.VerificationURI, o.issuer) != nil {
		return DeviceStart{}, errors.New("identity: oidc: device authorization: incomplete reply")
	}
	interval := defaultPollInterval
	if reply.Interval != nil && *reply.Interval > 0 && *reply.Interval <= int64(time.Hour/time.Second) {
		interval = time.Duration(*reply.Interval) * time.Second
	}
	expiresIn := time.Duration(min(reply.ExpiresIn, int64(maxDeviceExpiry/time.Second))) * time.Second

	handle := o.logins.add(reply.DeviceCode, interval, expiresIn)
	o.log.Debug("oidc device login started", "expires_in", expiresIn)
	return DeviceStart{
		Handle:          handle,
		UserCode:        reply.UserCode,
		VerificationURI: reply.VerificationURI,
		Interval:        interval,
		ExpiresIn:       expiresIn,
	}, nil
}

// Poll asks the issuer whether the user has approved the login behind handle.
// The issuer is asked no more often than the interval it set (see
// deviceLogins.poll). Once it grants the login the handle is spent, whatever
// happens next: the provider identifies the user, drops the issuer's access
// and ID tokens, and returns the identity (with the refresh token in its
// Upstream), ErrNotAllowed when the access rules refuse the login, or the
// error that kept it from finding out.
func (o *OIDC) Poll(ctx context.Context, handle string) (Identity, bool, error) {
	answer, pending, err := o.logins.poll(ctx, handle, o.exchange)
	if err != nil || pending {
		return Identity{}, pending, err
	}
	id, err := o.identify(ctx, answer, "", false)
	return id, false, err
}

// exchange sends one token poll for deviceCode (the shape deviceLogins.poll
// takes).
func (o *OIDC) exchange(ctx context.Context, deviceCode string) (pollOutcome, *oidc.TokenAnswer, time.Duration, error) {
	answer, err := o.tokenRequest(ctx, url.Values{
		"grant_type":  {deviceGrantType},
		"device_code": {deviceCode},
	})
	if err == nil {
		return pollGranted, answer, 0, nil
	}
	var refusal *oidc.TokenError
	if errors.As(err, &refusal) {
		switch refusal.Code {
		case oidc.CodeAuthorizationPending:
			return pollPending, nil, 0, nil
		case oidc.CodeSlowDown:
			return pollSlowDown, nil, 0, nil
		case oidc.CodeExpiredToken:
			return pollGone, nil, 0, fmt.Errorf("%w: the device code expired", ErrUnknownHandle)
		case oidc.CodeAccessDenied:
			return pollGone, nil, 0, fmt.Errorf("%w: the user refused the login", ErrUnknownHandle)
		}
	}
	return pollFailed, nil, 0, err
}

// AuthURL returns the address of the issuer's authorization endpoint with the
// request of the authorization code flow with PKCE S256: the endpoint's own
// query, then the parameters of the sign-in and the operator's extra ones.
// The address holds the state and the nonce, so a caller never logs it. It is
// "" when the code flow is off.
func (o *OIDC) AuthURL(r CodeRequest) string {
	if !o.CodeEnabled() {
		return ""
	}
	u, err := url.Parse(o.disco.AuthorizationEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", o.clientID)
	q.Set("redirect_uri", r.RedirectURI)
	q.Set("scope", strings.Join(o.scopes, " "))
	q.Set("state", r.State)
	q.Set("nonce", r.Nonce)
	q.Set("code_challenge", r.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	for name, values := range o.authParams {
		for _, v := range values {
			q.Add(name, v)
		}
	}
	if oidc.ConsentPrompt(o.offline, o.authParams) {
		q.Set("prompt", "consent")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// Exchange redeems the code of the callback and identifies the user. The ID
// token must carry the nonce of the sign-in. A login the access rules refuse
// fails with ErrNotAllowed; any other error decided nothing.
func (o *OIDC) Exchange(ctx context.Context, x CodeExchange) (Identity, error) {
	if !o.CodeEnabled() {
		return Identity{}, ErrUnsupported
	}
	answer, err := o.tokenRequest(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {x.Code},
		"redirect_uri":  {x.RedirectURI},
		"code_verifier": {x.Verifier},
	})
	if err != nil {
		return Identity{}, o.tokenRefusal("code exchange", err)
	}
	return o.identify(ctx, answer, x.Nonce, true)
}

// tokenRefusal turns the failure of a token request into an error that never
// repeats a reply: a refusal names its recognised code, anything else a fixed
// text. A *transportError is returned as it is.
func (o *OIDC) tokenRefusal(what string, err error) error {
	var te *transportError
	if errors.As(err, &te) {
		return err
	}
	if code := oidc.ErrorCode(err); code != "" {
		return fmt.Errorf("identity: oidc: %s refused: %s", what, code)
	}
	return fmt.Errorf("identity: oidc: %s: %w", what, oidc.ErrTokenAnswer)
}

// identify turns a granted token answer into an identity: it validates the ID
// token, fills the claims the decision needs from userinfo, reads the login,
// lets the policy decide and builds the identity with the refresh token as
// its Upstream. The access token and the ID token go no further than this
// call.
func (o *OIDC) identify(ctx context.Context, answer *oidc.TokenAnswer, nonce string, checkNonce bool) (Identity, error) {
	ctx, cancel := context.WithTimeout(ctx, oidcIdentifyBound)
	defer cancel()
	if answer.IDToken == "" {
		err := errors.New("identity: oidc: the token answer holds no ID token")
		o.log.Warn("oidc login failed", "err", err)
		return Identity{}, err
	}
	claims, err := o.verifyIDToken(ctx, answer.IDToken, oidc.Expect{
		CheckNonce: checkNonce,
		Nonce:      nonce,
		Login:      true,
	})
	if err != nil {
		o.log.Warn("oidc login failed", "err", err)
		return Identity{}, err
	}
	claims, _, err = o.fill(ctx, claims, answer.AccessToken)
	if err != nil {
		o.log.Warn("oidc login failed", "err", err)
		return Identity{}, err
	}
	login, err := o.policy.Login(claims)
	if err != nil {
		// A *LoginClaimError: the broker logs it, with the claim and its value.
		return Identity{}, err
	}
	via, err := o.policy.Admit(login, claims)
	if err != nil {
		o.log.Info("oidc login refused", "login", login, "err", err)
		return Identity{}, err
	}
	id := Identity{
		Login:    login,
		Provider: ProviderOIDC,
		Subject:  o.subjectOf(claims.Subject()),
		Via:      via,
	}
	if o.recheck {
		if answer.RefreshToken == "" {
			o.log.Warn("oidc login refused: the issuer sent no refresh token, so the account could not be re-checked:"+
				" request the offline_access scope or the issuer's own authorization parameter for offline access,"+
				" or turn the re-check off",
				"login", login)
			return Identity{}, ErrNoRefreshToken
		}
		id.Upstream = &Upstream{RefreshToken: answer.RefreshToken}
	}
	o.log.Info("oidc login admitted", "login", login, "via", via)
	return id, nil
}

// verifyIDToken validates an ID token against the issuer's keys. A token whose
// kid is unknown fetches the key set again once, at most once a minute.
func (o *OIDC) verifyIDToken(ctx context.Context, raw string, want oidc.Expect) (oidc.Claims, error) {
	want.Issuer, want.ClientID, want.Now = o.issuer, o.clientID, o.now()
	set := o.keySet(ctx)
	claims, err := oidc.VerifyIDToken(raw, set, want)
	if errors.Is(err, oidc.ErrKeyNotFound) {
		if next := o.refetchKeys(ctx); next != set {
			claims, err = oidc.VerifyIDToken(raw, next, want)
		}
	}
	return claims, err
}

// keySet returns the issuer's key set, fetching it again first when it is
// stale and the last attempt is over a minute old. A failed fetch keeps the
// old set.
func (o *OIDC) keySet(ctx context.Context) *oidc.KeySet {
	o.keys.mu.Lock()
	defer o.keys.mu.Unlock()
	now := o.now()
	if !now.Before(o.keys.expires) && o.fetchAllowedLocked(now) {
		o.refreshKeysLocked(ctx)
	}
	return o.keys.set
}

// refetchKeys answers an unknown kid: the set is fetched, unless the last
// attempt is under a minute old, and the set now held is returned. A caller
// that waited on the mutex while another one fetched finds the attempt fresh
// and gets the new set without a request of its own.
func (o *OIDC) refetchKeys(ctx context.Context) *oidc.KeySet {
	o.keys.mu.Lock()
	defer o.keys.mu.Unlock()
	if o.fetchAllowedLocked(o.now()) {
		o.refreshKeysLocked(ctx)
	}
	return o.keys.set
}

func (o *OIDC) fetchAllowedLocked(now time.Time) bool {
	return !o.keys.tried || now.Sub(o.keys.lastTry) >= jwksRefetchGap
}

// refreshKeysLocked fetches the key set and logs a failure, which leaves the
// old set in place.
func (o *OIDC) refreshKeysLocked(ctx context.Context) {
	if err := o.fetchKeysLocked(ctx); err != nil {
		o.log.Warn("oidc: the key set could not be fetched, the old one stays in use", "err", err)
	}
}

// fetchKeysLocked fetches and parses the key set. The attempt is noted
// whether it works or not, so a failing issuer is asked once a minute. A
// fetch cut short because the caller went away is not the issuer's failure
// and does not count: the next caller may fetch at once, or a login after a
// key rotation would fail for a minute.
func (o *OIDC) fetchKeysLocked(ctx context.Context) error {
	now := o.now()
	tried, lastTry := o.keys.tried, o.keys.lastTry
	o.keys.tried, o.keys.lastTry = true, now
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.disco.JWKSURI, nil)
	if err != nil {
		return errors.New("identity: oidc: the key set address is not usable")
	}
	req.Header.Set("Accept", "application/json")
	status, header, body, err := o.do(req, oidc.MaxJWKSBytes)
	if err != nil {
		if ctx.Err() != nil {
			o.keys.tried, o.keys.lastTry = tried, lastTry
		}
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("identity: oidc: GET the key set: status %d", status)
	}
	set, err := oidc.ParseJWKS(body)
	if err != nil {
		return err
	}
	if n := set.Skipped(); n > 0 {
		o.log.Warn("oidc: keys of the issuer's key set were not usable and are skipped", "skipped", n)
	}
	o.keys.set = set
	o.keys.expires = now.Add(jwksFreshness(header.Get("Cache-Control")))
	return nil
}

// jwksFreshness is how long a key set is fresh: the max-age of its
// Cache-Control header clamped to 5 minutes to 24 hours, an hour without one.
func jwksFreshness(cacheControl string) time.Duration {
	age := jwksDefaultAge
	for _, directive := range strings.Split(cacheControl, ",") {
		v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(directive)), "max-age=")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(strings.Trim(v, `"`), 10, 64); err == nil && n >= 0 {
			age = time.Duration(min(n, int64(jwksMaxAge/time.Second))) * time.Second
		}
	}
	return min(max(age, jwksMinAge), jwksMaxAge)
}

// missing reports whether a claim the policy needs is not in claims.
func (o *OIDC) missing(claims oidc.Claims) bool {
	for _, name := range o.needed {
		if !claims.Has(name) {
			return true
		}
	}
	return false
}

// userinfo reads the userinfo answer for an access token. ok is false for an
// answer that is no usable claim set (a JWT, not JSON, another status); err is
// set when the request did not get an answer or the issuer failed, which
// decides nothing.
func (o *OIDC) userinfo(ctx context.Context, accessToken string) (claims oidc.Claims, ok bool, err error) {
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, o.disco.UserinfoEndpoint, nil)
	if rerr != nil {
		return oidc.Claims{}, false, errors.New("identity: oidc: the userinfo address is not usable")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	status, header, body, derr := o.do(req, oidc.MaxTokenAnswerBytes)
	switch {
	case errors.Is(derr, errTooLarge):
		return oidc.Claims{}, false, nil
	case derr != nil:
		return oidc.Claims{}, false, derr
	case status >= 500 || status == http.StatusTooManyRequests:
		return oidc.Claims{}, false, fmt.Errorf("identity: oidc: userinfo: status %d", status)
	case status != http.StatusOK:
		return oidc.Claims{}, false, nil
	}
	if mt, _, _ := strings.Cut(header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(mt), "application/json") {
		return oidc.Claims{}, false, nil
	}
	claims, perr := oidc.ParseClaims(body)
	if perr != nil {
		return oidc.Claims{}, false, nil
	}
	return claims, true, nil
}

// fill takes the claims the policy needs and the ID token lacks from the
// userinfo answer, when the issuer has the endpoint. The answer is used only
// when its sub is the token's (OpenID Connect Core section 5.3.2). An answer
// that is no usable claim set is ignored and logged; a request that failed is
// an error, because the claims that are missing may be the reason for a
// refusal that would then be false. full is false when a userinfo answer was
// asked for and ignored, or gives a claim as a reference only: a claim that is
// still missing may then exist at the issuer.
func (o *OIDC) fill(ctx context.Context, claims oidc.Claims, accessToken string) (filled oidc.Claims, full bool, err error) {
	if !o.missing(claims) || o.disco.UserinfoEndpoint == "" {
		return claims, true, nil
	}
	info, ok, err := o.userinfo(ctx, accessToken)
	if err != nil {
		return claims, false, err
	}
	if !ok {
		o.log.Warn("oidc: the userinfo answer is not usable and is ignored")
		return claims, false, nil
	}
	if info.Subject() != claims.Subject() {
		o.log.Warn("oidc: the userinfo answer is of another subject and is ignored")
		return claims, false, nil
	}
	return claims.Fill(info, o.needed), !slices.ContainsFunc(o.needed, info.References), nil
}

// CheckRefresh refreshes at the issuer with the stored refresh token and
// decides whether the account still holds (see RefreshChecker). The answer
// is matched against the verdict table of the re-check:
//
//   - invalid_grant: Revoke, ReasonIssuerRefused (the caller turns it into a
//     stall when its previous request got no answer);
//   - a request that was sent and got no answer: Undecided with NoAnswer,
//     because the issuer may have rotated the token; one that failed before
//     it was sent (a name that does not resolve, a refused connection) is
//     Undecided without it;
//   - any other refusal, a status that is no answer, an ID token that fails
//     validation, a claim the decision needs that is absent: Undecided
//     (with LacksGroups when the groups claim is all that is missing);
//   - a valid answer: the policy decides (OIDCPolicy.Recheck), another sub is
//     Revoke, ReasonAccountChanged.
//
// The refresh token of any 200 answer is in Rotated, whatever the verdict,
// also when the answer is no usable grant (oidc.RotatedRefreshToken), and
// Answered is set for any 200 that is a JSON object.
func (o *OIDC) CheckRefresh(ctx context.Context, id Identity, refreshToken string) RefreshResult {
	if id.Provider != ProviderOIDC || !o.owns(id.Subject) {
		return RefreshResult{Err: ErrForeign}
	}
	status, body, err := o.tokenPost(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	})
	var answer *oidc.TokenAnswer
	if err == nil {
		answer, err = oidc.ParseTokenAnswer(status, body)
	}
	// The issuer may have rotated the token presented even in a 200 that is
	// no usable grant, and the old one is then spent.
	token, answered := oidc.RotatedRefreshToken(status, body)
	var rotated *Upstream
	if token != "" {
		rotated = &Upstream{RefreshToken: token}
	}
	if err != nil {
		var te *transportError
		if errors.As(err, &te) {
			return RefreshResult{NoAnswer: te.sent, Err: err}
		}
		var refusal *oidc.TokenError
		if errors.As(err, &refusal) && refusal.Code == oidc.CodeInvalidGrant &&
			(refusal.Status == http.StatusBadRequest || refusal.Status == http.StatusUnauthorized) {
			return RefreshResult{Verdict: Revoke, Reason: ReasonIssuerRefused}
		}
		// A 200 that is no usable grant still carries the rotated token.
		return RefreshResult{Err: o.tokenRefusal("refresh", err), Rotated: rotated, Answered: answered}
	}
	result := o.judgeRefresh(ctx, id, answer)
	result.Rotated = rotated
	result.Answered = true
	return result
}

// judgeRefresh decides what a 200 answer of a refresh grant says about the
// account.
func (o *OIDC) judgeRefresh(ctx context.Context, id Identity, answer *oidc.TokenAnswer) RefreshResult {
	if answer.IDToken == "" {
		return o.judgeWithoutIDToken(ctx, id, answer)
	}
	claims, err := o.verifyIDToken(ctx, answer.IDToken, oidc.Expect{})
	if err != nil {
		return RefreshResult{Err: err}
	}
	if o.subjectOf(claims.Subject()) != id.Subject {
		return RefreshResult{Verdict: Revoke, Reason: ReasonAccountChanged}
	}
	claims, full, err := o.fill(ctx, claims, answer.AccessToken)
	if err != nil {
		return RefreshResult{Err: err}
	}
	result := o.policy.Recheck(id, claims)
	if !full {
		result.LacksGroups = ""
	}
	return result
}

// judgeWithoutIDToken decides on a refresh answer that carries no ID token
// (OpenID Connect Core section 12.2 allows that). With no userinfo endpoint
// the issuer honouring the token is all there is to go by: the account is
// confirmed with the stored Via, which Check still applies on every request.
// With one, its claims decide, when they are of the stored subject.
func (o *OIDC) judgeWithoutIDToken(ctx context.Context, id Identity, answer *oidc.TokenAnswer) RefreshResult {
	if o.disco.UserinfoEndpoint == "" {
		return RefreshResult{Verdict: Confirmed, Via: id.Via}
	}
	info, ok, err := o.userinfo(ctx, answer.AccessToken)
	if err != nil {
		return RefreshResult{Err: err}
	}
	if !ok || o.subjectOf(info.Subject()) != id.Subject {
		return RefreshResult{Err: errors.New("identity: oidc re-check: the userinfo answer is not usable")}
	}
	return o.policy.Recheck(id, info)
}
