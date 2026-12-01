package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ProviderGitHub is the name of the GitHub provider.
const ProviderGitHub = "github"

// The addresses of github.com, used when GitHubConfig names none.
const (
	defaultGitHubURL    = "https://github.com"
	defaultGitHubAPIURL = "https://api.github.com"
)

const (
	// defaultPollInterval is the time between two token polls when GitHub
	// names none (RFC 8628, section 3.2).
	defaultPollInterval = 5 * time.Second
	// slowDownStep is what a slow_down answer adds to the poll interval when
	// it names no new one (RFC 8628, section 3.5).
	slowDownStep = 5 * time.Second
	// defaultGitHubTimeout bounds one request of the client that NewGitHub
	// builds when GitHubConfig holds none.
	defaultGitHubTimeout = 15 * time.Second
	// maxGitHubReply bounds how much of a reply is read.
	maxGitHubReply = 1 << 20
)

const (
	// scopeReadOrg lets the user's token read the user's org memberships.
	scopeReadOrg = "read:org"
	// deviceGrantType is the grant type of a device-flow token request.
	deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
	// gitHubAPIVersion is the version of GitHub's REST API the provider asks
	// for.
	gitHubAPIVersion = "2022-11-28"
	// membershipActive is the state of an org membership the user has
	// accepted.
	membershipActive = "active"
)

// The error codes of a device-flow token poll that are not a failure of the
// request (RFC 8628, section 3.5).
const (
	oauthAuthorizationPending = "authorization_pending"
	oauthSlowDown             = "slow_down"
	oauthExpiredToken         = "expired_token"
	oauthAccessDenied         = "access_denied"
)

// GitHubConfig configures the GitHub provider.
type GitHubConfig struct {
	// ClientID is the client id of the OAuth app. The app must have the
	// device flow enabled.
	ClientID string
	// BaseURL is the address of GitHub's web routes (the device flow). Empty
	// means https://github.com.
	BaseURL string
	// APIURL is the address of GitHub's API. Empty means
	// https://api.github.com.
	APIURL string
	// Policy says who may sign in. It must allow at least one user or org.
	Policy Policy
	// OrgToken is a token that can read the member lists of the allowed
	// orgs. It is used by Recheck only; without it Recheck is unsupported.
	OrgToken string
	// HTTPClient is the client the provider talks to GitHub with. The
	// provider uses a copy of it that follows no redirect. Nil means a
	// client with a 15 second timeout.
	HTTPClient *http.Client
	// Clock is the provider's source of time. Nil means time.Now.
	Clock func() time.Time
	// Logger receives the provider's log lines. Nil means none are written.
	Logger *slog.Logger
}

// GitHub is the provider that signs users in through GitHub's OAuth device
// flow and admits them by Policy.
//
// The provider runs the whole flow itself: it asks GitHub for a device code,
// polls for the user's approval, reads the user's login, numeric id and org
// memberships with the token GitHub hands out, and then drops that token. A
// GitHub token is never stored, logged or put into an error.
type GitHub struct {
	clientID string
	baseURL  string
	apiURL   string
	policy   Policy
	orgToken string
	client   *http.Client
	now      func() time.Time
	log      *slog.Logger

	mu      sync.Mutex
	pending map[string]*pendingLogin // by handle
}

var (
	_ Provider   = (*GitHub)(nil)
	_ DeviceFlow = (*GitHub)(nil)
)

// pendingLogin is a started device-flow login the user has not completed
// yet.
type pendingLogin struct {
	deviceCode string
	// interval is the shortest time GitHub allows between two polls.
	interval time.Duration
	// nextPoll is the earliest time GitHub may be asked again.
	nextPoll time.Time
	expires  time.Time
	// polling is set while a poll is on its way to GitHub, so a second
	// caller does not send another one.
	polling bool
}

// NewGitHub returns the GitHub provider for cfg. It fails on a missing
// client id, a policy that Policy.Validate refuses and a URL that is not an
// absolute http or https one.
func NewGitHub(cfg GitHubConfig) (*GitHub, error) {
	if cfg.ClientID == "" {
		return nil, errors.New("identity: github: the client id is empty")
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, err
	}
	baseURL, err := cleanURL(cfg.BaseURL, defaultGitHubURL)
	if err != nil {
		return nil, fmt.Errorf("identity: github: base url: %w", err)
	}
	apiURL, err := cleanURL(cfg.APIURL, defaultGitHubAPIURL)
	if err != nil {
		return nil, fmt.Errorf("identity: github: api url: %w", err)
	}

	client := http.Client{Timeout: defaultGitHubTimeout}
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	// No request follows a redirect. The org member check answers 302 when
	// the org token's owner is not a member of the org, and following it
	// would turn every private member into a 404, which reads as "left the
	// org". A redirect could also carry a token to another host.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &GitHub{
		clientID: cfg.ClientID,
		baseURL:  baseURL,
		apiURL:   apiURL,
		policy:   cfg.Policy,
		orgToken: cfg.OrgToken,
		client:   &client,
		now:      now,
		log:      log,
		pending:  make(map[string]*pendingLogin),
	}, nil
}

// cleanURL returns raw, or fallback when raw is empty, without a trailing
// slash. It refuses anything but an absolute http or https URL.
func cleanURL(raw, fallback string) (string, error) {
	if raw == "" {
		raw = fallback
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("not a URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("want an absolute http or https URL")
	}
	return strings.TrimRight(raw, "/"), nil
}

// Name returns ProviderGitHub.
func (g *GitHub) Name() string { return ProviderGitHub }

// Allowed is Policy.Check: it asks nobody and goes by the allow and deny
// lists and by the org the identity was admitted through.
func (g *GitHub) Allowed(id Identity) error { return g.policy.Check(id) }

// Start asks GitHub for a device code and returns the code the user has to
// enter, under a fresh random handle. It asks for the read:org scope only
// when the policy allows an org. Logins that expired without being completed
// are forgotten here.
func (g *GitHub) Start(ctx context.Context) (DeviceStart, error) {
	form := url.Values{"client_id": {g.clientID}}
	if len(g.policy.AllowedOrgs) > 0 {
		form.Set("scope", scopeReadOrg)
	}
	var reply struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        *int   `json:"interval"`
		Error           string `json:"error"`
	}
	if err := g.postForm(ctx, "/login/device/code", form, &reply); err != nil {
		return DeviceStart{}, err
	}
	if reply.Error != "" {
		return DeviceStart{}, fmt.Errorf("github: device code refused: %s", oauthCode(reply.Error))
	}
	if reply.DeviceCode == "" || reply.UserCode == "" || reply.VerificationURI == "" || reply.ExpiresIn <= 0 {
		return DeviceStart{}, errors.New("github: device code: incomplete reply")
	}
	interval := defaultPollInterval
	if reply.Interval != nil && *reply.Interval >= 0 {
		interval = time.Duration(*reply.Interval) * time.Second
	}
	expiresIn := time.Duration(reply.ExpiresIn) * time.Second

	handle := rand.Text()
	now := g.now()
	g.mu.Lock()
	for h, p := range g.pending {
		if !now.Before(p.expires) {
			delete(g.pending, h)
		}
	}
	g.pending[handle] = &pendingLogin{
		deviceCode: reply.DeviceCode,
		interval:   interval,
		nextPoll:   now,
		expires:    now.Add(expiresIn),
	}
	g.mu.Unlock()

	g.log.Debug("github device login started", "expires_in", expiresIn)
	return DeviceStart{
		Handle:          handle,
		UserCode:        reply.UserCode,
		VerificationURI: reply.VerificationURI,
		Interval:        interval,
		ExpiresIn:       expiresIn,
	}, nil
}

// pollOutcome is what one token poll found out.
type pollOutcome int

// The outcomes of one token poll.
const (
	pollPending pollOutcome = iota
	pollSlowDown
	pollGone
	pollGranted
	pollFailed
)

// Poll asks GitHub whether the user has approved the login behind handle.
//
// GitHub is asked no more often than the interval it set: a poll that comes
// early, or while another poll for the same handle is on its way, answers
// pending without a request. A slow_down answer lengthens the interval.
//
// Once GitHub hands out a token the handle is spent, whatever happens next:
// the provider reads the user and the memberships the policy needs, drops
// the token and returns the identity, ErrNotAllowed when the policy refuses
// the login, or the error that kept it from finding out. A code the user
// refused or let expire answers ErrUnknownHandle, like a handle that was
// never issued.
func (g *GitHub) Poll(ctx context.Context, handle string) (Identity, bool, error) {
	now := g.now()
	g.mu.Lock()
	p, ok := g.pending[handle]
	if !ok {
		g.mu.Unlock()
		return Identity{}, false, ErrUnknownHandle
	}
	if !now.Before(p.expires) {
		delete(g.pending, handle)
		g.mu.Unlock()
		return Identity{}, false, fmt.Errorf("%w: the device code expired", ErrUnknownHandle)
	}
	if p.polling || now.Before(p.nextPoll) {
		g.mu.Unlock()
		return Identity{}, true, nil
	}
	p.polling = true
	// The interval is counted from before the request, so a client that
	// polls the broker at this interval is never early.
	p.nextPoll = now.Add(p.interval)
	deviceCode := p.deviceCode
	g.mu.Unlock()

	outcome, token, interval, err := g.exchange(ctx, deviceCode)

	g.mu.Lock()
	p.polling = false
	switch outcome {
	case pollSlowDown:
		if interval <= p.interval {
			interval = p.interval + slowDownStep
		}
		p.interval = interval
		p.nextPoll = now.Add(interval)
	case pollGone, pollGranted:
		if g.pending[handle] == p {
			delete(g.pending, handle)
		}
	}
	g.mu.Unlock()

	switch outcome {
	case pollPending, pollSlowDown:
		return Identity{}, true, nil
	case pollGranted:
		id, err := g.identify(ctx, token)
		return id, false, err
	default:
		return Identity{}, false, err
	}
}

// exchange sends one token poll for deviceCode. It returns the outcome, the
// token of a pollGranted, the interval a pollSlowDown named (zero when it
// named none) and the error of a pollGone or a pollFailed.
func (g *GitHub) exchange(ctx context.Context, deviceCode string) (outcome pollOutcome, token string, interval time.Duration, err error) {
	form := url.Values{
		"client_id":   {g.clientID},
		"device_code": {deviceCode},
		"grant_type":  {deviceGrantType},
	}
	var reply struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Interval    int    `json:"interval"`
	}
	if err := g.postForm(ctx, "/login/oauth/access_token", form, &reply); err != nil {
		return pollFailed, "", 0, err
	}
	switch {
	case reply.AccessToken != "":
		return pollGranted, reply.AccessToken, 0, nil
	case reply.Error == oauthAuthorizationPending:
		return pollPending, "", 0, nil
	case reply.Error == oauthSlowDown:
		return pollSlowDown, "", time.Duration(reply.Interval) * time.Second, nil
	case reply.Error == oauthExpiredToken:
		return pollGone, "", 0, fmt.Errorf("%w: the device code expired", ErrUnknownHandle)
	case reply.Error == oauthAccessDenied:
		return pollGone, "", 0, fmt.Errorf("%w: the user refused the login", ErrUnknownHandle)
	case reply.Error != "":
		return pollFailed, "", 0, fmt.Errorf("github: token request refused: %s", oauthCode(reply.Error))
	default:
		return pollFailed, "", 0, errors.New("github: token request: incomplete reply")
	}
}

// oauthCode returns an OAuth error code for an error message. A value that
// does not look like a code is not repeated: it comes from a reply that can
// hold anything.
func oauthCode(code string) string {
	if len(code) > 64 {
		return "an unrecognised error"
	}
	for i := 0; i < len(code); i++ {
		if c := code[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "an unrecognised error"
		}
	}
	return code
}

// identify turns a user's GitHub token into an identity: it reads the login
// and the numeric id, and lets the policy decide, asking GitHub about the
// user's membership of an allowed org when the policy needs it. The token
// goes no further than this call.
func (g *GitHub) identify(ctx context.Context, token string) (Identity, error) {
	var user struct {
		Login string `json:"login"`
		ID    int64  `json:"id"`
	}
	status, err := g.get(ctx, "/user", token, &user)
	if err != nil {
		g.log.Warn("github login failed", "err", err)
		return Identity{}, err
	}
	if status != http.StatusOK {
		err := fmt.Errorf("github: GET /user: status %d", status)
		g.log.Warn("github login failed", "err", err)
		return Identity{}, err
	}
	if user.ID <= 0 || wire.ValidateLogin(user.Login) != nil {
		err := errors.New("github: GET /user: the reply holds no usable login and id")
		g.log.Warn("github login failed", "err", err)
		return Identity{}, err
	}
	login := wire.NormalizeLogin(user.Login)

	via, err := g.policy.Admit(login, func(org string) (bool, error) {
		return g.ownMembership(ctx, token, org)
	})
	if errors.Is(err, ErrNotAllowed) {
		g.log.Info("github login refused", "login", login)
		return Identity{}, err
	}
	if err != nil {
		g.log.Warn("github login failed", "login", login, "err", err)
		return Identity{}, err
	}
	g.log.Info("github login admitted", "login", login, "via", via)
	return Identity{
		Login:    login,
		Provider: ProviderGitHub,
		Subject:  strconv.FormatInt(user.ID, 10),
		Via:      via,
	}, nil
}

// ownMembership reports whether the user behind token is an active member
// of org, as the user's own token sees it.
func (g *GitHub) ownMembership(ctx context.Context, token, org string) (bool, error) {
	var membership struct {
		State string `json:"state"`
	}
	path := "/user/memberships/orgs/" + url.PathEscape(org)
	status, err := g.get(ctx, path, token, &membership)
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusOK:
		return membership.State == membershipActive, nil
	case http.StatusNotFound:
		return false, nil
	default:
		// 403 is what an org answers that has not approved the OAuth app.
		return false, fmt.Errorf("github: GET %s: status %d", path, status)
	}
}

// Recheck asks GitHub, with the org token, whether the identities that were
// admitted through an org are still members of an allowed org.
//
// It looks only at identities of this provider whose Via names an org, and
// skips a login that is an allowed user, because the policy serves that one
// whatever its memberships are. For each of the others it asks about the org
// the identity was admitted through first and then about the other allowed
// orgs, in the order of the policy:
//
//   - the first org that answers 204 says the login is a member, and the
//     account that holds the login is then compared with the identity (see
//     below);
//   - a 404 from every allowed org puts the identity into revoke;
//   - any other answer (a network error, 5xx, 401, 403, or the 302 GitHub
//     sends when the org token's owner is not a member of the org) decides
//     nothing: the login is in neither list and keeps its access.
//
// The member check goes by login name, and an identity is the account with
// the numeric id in Subject. The two come apart when an account is renamed
// and another one takes the name: the member GitHub confirms is then somebody
// else. So a login that an org confirmed is looked up once more
// (GET /users/{login}):
//
//   - the account has the id of the identity: the identity is returned in
//     confirmed with that org as its Via, which differs from the one passed
//     in when the login moved to another allowed org;
//   - the account has another id: the login is not this identity's any more
//     and the identity goes into revoke, as one whose renamed login nobody
//     took does (every org answers 404 for it);
//   - anything else decides nothing, as above.
//
// Both lists hold identities, not names: the caller applies each entry only
// while the login is still held by that account (provider and subject), so a
// login that changed hands while GitHub was asked is not hit by a decision
// about its former holder.
//
// The error joins one warning per org and kind of undecided answer. It is
// not a failure of the call: confirmed and revoke are valid next to it.
// Without an org token Recheck fails with ErrUnsupported.
func (g *GitHub) Recheck(ctx context.Context, identities []Identity) (confirmed, revoke []Identity, err error) {
	if g.orgToken == "" {
		return nil, nil, fmt.Errorf("%w: the github membership re-check needs an org token", ErrUnsupported)
	}
	var warnings recheckWarnings
	for _, id := range identities {
		admitted, viaOrg := OrgOf(id.Via)
		if id.Provider != ProviderGitHub || !viaOrg || contains(g.policy.AllowedUsers, id.Login) {
			continue
		}
		if err := ctx.Err(); err != nil {
			warnings.add("", "", err)
			break
		}
		org, left := g.memberOrg(ctx, id.Login, admitted, &warnings)
		switch {
		case org != "":
			switch g.holderOf(ctx, id, &warnings) {
			case holderSame:
				id.Via = ViaOrg(org)
				confirmed = append(confirmed, id)
			case holderOther:
				g.log.Info("github login is another account's now", "login", id.Login)
				revoke = append(revoke, id)
			case holderUnknown:
			}
		case left:
			revoke = append(revoke, id)
		}
	}
	return confirmed, revoke, warnings.join()
}

// holder is what GitHub says about the account behind a login.
type holder int

const (
	// holderUnknown: the answer decides nothing.
	holderUnknown holder = iota
	// holderSame: the login is held by the account of the identity.
	holderSame
	// holderOther: the login is held by another account.
	holderOther
)

// holderOf asks GitHub which account holds the login of id now and compares
// its numeric id with the Subject of id. An answer that decides nothing goes
// to warnings.
func (g *GitHub) holderOf(ctx context.Context, id Identity, warnings *recheckWarnings) holder {
	var user struct {
		ID int64 `json:"id"`
	}
	status, err := g.get(ctx, "/users/"+url.PathEscape(id.Login), g.orgToken, &user)
	switch {
	case err != nil:
		warnings.add("", "account request", fmt.Errorf("github: account check: %w", err))
	case status != http.StatusOK:
		warnings.add("", "account "+strconv.Itoa(status), fmt.Errorf("github: account check: status %d", status))
	case user.ID <= 0 || id.Subject == "":
		warnings.add("", "account id", errors.New("github: account check: no numeric id to compare"))
	case strconv.FormatInt(user.ID, 10) == id.Subject:
		return holderSame
	default:
		return holderOther
	}
	return holderUnknown
}

// memberOrg asks the allowed orgs, the one named admitted first, whether
// login is a member. It returns the first org that says yes. left is true
// when no org said yes and every allowed org answered 404; an answer that
// decides nothing goes to warnings and leaves both results empty.
func (g *GitHub) memberOrg(ctx context.Context, login, admitted string, warnings *recheckWarnings) (org string, left bool) {
	orgs := g.recheckOrder(admitted)
	undecided := false
	for _, o := range orgs {
		path := "/orgs/" + url.PathEscape(o) + "/members/" + url.PathEscape(login)
		status, err := g.get(ctx, path, g.orgToken, nil)
		switch {
		case err != nil:
			warnings.add(o, "request", fmt.Errorf("github: member check in org %q: %w", o, err))
			undecided = true
		case status == http.StatusNoContent:
			return o, false
		case status == http.StatusNotFound:
		case status == http.StatusFound:
			warnings.add(o, "302", fmt.Errorf(
				"github: member check in org %q: status 302: the org token's owner is not a member of the org", o))
			undecided = true
		default:
			warnings.add(o, strconv.Itoa(status), fmt.Errorf("github: member check in org %q: status %d", o, status))
			undecided = true
		}
	}
	return "", len(orgs) > 0 && !undecided
}

// recheckOrder returns the allowed orgs with the one named admitted moved to
// the front, so a login that is still where it was admitted costs one
// request and keeps its Via.
func (g *GitHub) recheckOrder(admitted string) []string {
	orgs := make([]string, 0, len(g.policy.AllowedOrgs))
	for _, org := range g.policy.AllowedOrgs {
		if strings.EqualFold(org, admitted) {
			orgs = append(orgs, org)
		}
	}
	for _, org := range g.policy.AllowedOrgs {
		if !strings.EqualFold(org, admitted) {
			orgs = append(orgs, org)
		}
	}
	return orgs
}

// recheckWarnings collects the undecided answers of one Recheck, one warning
// per org and kind, so an org token that cannot see an org yields one
// warning with a count and not one per member.
type recheckWarnings struct {
	keys  []string
	first map[string]error
	count map[string]int
}

func (w *recheckWarnings) add(org, kind string, err error) {
	key := org + "|" + kind
	if w.first == nil {
		w.first = make(map[string]error)
		w.count = make(map[string]int)
	}
	if _, seen := w.first[key]; !seen {
		w.keys = append(w.keys, key)
		w.first[key] = err
	}
	w.count[key]++
}

// join returns the collected warnings as one error, nil when there are none.
func (w *recheckWarnings) join() error {
	errs := make([]error, 0, len(w.keys))
	for _, key := range w.keys {
		err := w.first[key]
		if n := w.count[key]; n > 1 {
			err = fmt.Errorf("%w (%d logins)", err, n)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// postForm posts form to a web route of GitHub and decodes the JSON reply
// into out. GitHub answers these routes with status 200 whether the request
// worked or not, so any other status is an error.
func (g *GitHub) postForm(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.baseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("github: POST %s: %w", path, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	status, err := g.do(req, out)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("github: POST %s: status %d", path, status)
	}
	return nil
}

// get sends an API request authorised with token and returns the status. A
// 200 reply is decoded into out when out is not nil.
func (g *GitHub) get(ctx context.Context, path, token string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.apiURL+path, nil)
	if err != nil {
		return 0, fmt.Errorf("github: GET %s: %w", path, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", gitHubAPIVersion)
	req.Header.Set("Authorization", "Bearer "+token)
	return g.do(req, out)
}

// do sends req and returns the status. A 200 reply is decoded as JSON into
// out when out is not nil.
//
// No error of do repeats a part of a reply or of a request body or header: a
// reply can hold a token. An error names the method, the path and what went
// wrong, and a transport error names the URL, which holds no secret.
func (g *GitHub) do(req *http.Request, out any) (int, error) {
	req.Header.Set("User-Agent", "peerbus")
	resp, err := g.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("github: %s %s: %w", req.Method, req.URL.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubReply))
	if err != nil {
		return 0, fmt.Errorf("github: %s %s: reading the reply: %w", req.Method, req.URL.Path, err)
	}
	if resp.StatusCode == http.StatusOK && out != nil {
		if json.Unmarshal(body, out) != nil {
			return 0, fmt.Errorf("github: %s %s: the reply is not the expected JSON", req.Method, req.URL.Path)
		}
	}
	return resp.StatusCode, nil
}
