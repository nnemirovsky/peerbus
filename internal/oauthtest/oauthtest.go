// Package oauthtest is an OAuth client for tests of the MCP authorization
// facade of a broker. It behaves as a host does: it finds the authorization
// server from a 401, registers (DCR) or names a client ID metadata document
// (CIMD), drives the authorize pages the way a browser does (parsing their
// forms and following same-origin 303s), receives the redirect on a loopback
// listener of its own, and exchanges, refreshes, revokes and calls the MCP
// endpoint. It also has the options that make each request wrong in one
// way, for the tests of what the broker must refuse.
//
// It checks what a client must check (the resource of the metadata, the
// issuer, PKCE support, state and iss of the redirect) and fails when the
// broker gets one wrong. It imports oauth and wire and no broker package, so
// it tests a broker from outside. Every wait is bounded by Client.Timeout.
// It never prints a code or a token: its errors carry fixed texts and the
// status and code of an answer.
package oauthtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// maxBody is the most the client reads of any answer.
const maxBody = 1 << 20

// DefaultTimeout bounds each request and the whole of an authorization.
const DefaultTimeout = 15 * time.Second

// Errors a test matches with errors.Is.
var (
	// ErrState is a redirect whose state is not the one sent.
	ErrState = errors.New("oauthtest: the redirect carries another state")
	// ErrIssuer is a redirect whose iss is not the issuer.
	ErrIssuer = errors.New("oauthtest: the redirect carries another iss")
	// ErrDiscovery is a discovery step that a client must refuse.
	ErrDiscovery = errors.New("oauthtest: discovery failed")
	// ErrFormAction is a form post answered by a redirect to another origin:
	// a browser checks each redirect that follows a form post against the
	// form-action 'self' of the pages and blocks it.
	ErrFormAction = errors.New("oauthtest: a form post was redirected to another origin, which form-action 'self' blocks")
)

// OAuthError is an error answer of an endpoint: the status and the OAuth
// error members.
type OAuthError struct {
	Status      int
	Code        string
	Description string
	Header      http.Header
}

// Error returns the status, the code and the description.
func (e *OAuthError) Error() string {
	return fmt.Sprintf("oauthtest: %d %s: %s", e.Status, e.Code, e.Description)
}

// PageError is a page the harness cannot go on from: its status, heading and
// first paragraph (the notice, when there is one).
type PageError struct {
	Status  int
	Heading string
	Text    string
}

// Error returns the heading and the text of the page.
func (e *PageError) Error() string {
	return fmt.Sprintf("oauthtest: page %d %q: %s", e.Status, e.Heading, e.Text)
}

// Discovery is what a client learns from a 401: the resource, its
// authorization server and the endpoints.
type Discovery struct {
	MCPURL              string
	ResourceMetadataURL string
	Scope               string
	Resource            string
	Issuer              string
	Authorization       string
	Token               string
	Registration        string
	Revocation          string
	CIMD                bool
	IssParameter        bool
}

// Tokens is a token answer.
type Tokens struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	Scope        string
	ExpiresIn    int
	// Status and Header are those of the answer, for the tests of its shape.
	Status int
	Header http.Header
}

// Authorization is the outcome of an authorization: the code the redirect
// delivered, or the error it delivered.
type Authorization struct {
	Code  string
	State string
	Iss   string
	// RedirectURI is the redirect_uri that was sent ("" when omitted),
	// Verifier the PKCE verifier, Target the URL the browser was sent to.
	RedirectURI string
	Verifier    string
	Target      string
	// ErrorCode and ErrorDescription are those of an error redirect.
	ErrorCode        string
	ErrorDescription string
}

// MCPResponse is the answer of the MCP endpoint.
type MCPResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

// Client is an OAuth client of one broker. The zero value is not usable: use
// New. A Client is for one goroutine.
type Client struct {
	// Timeout bounds every request and the whole of an authorization.
	Timeout time.Duration
	// PollEvery is the pause between two loads of a wait page.
	PollEvery time.Duration
	// MCPHeader is added to every MCP call, for X-Peerbus-Session.
	MCPHeader http.Header

	// Discovery is what Discover found. ClientID and RedirectURI are the
	// registered client and its first redirect URI.
	Discovery   Discovery
	ClientID    string
	RedirectURI string

	hc     *http.Client
	tokens Tokens
}

// New returns a client that sends its requests through base's transport. A
// nil base is a plain client. The client keeps cookies and follows no
// redirect by itself.
func New(base *http.Client) *Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		panic("oauthtest: " + err.Error())
	}
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if base != nil {
		hc.Transport = base.Transport
	}
	return &Client{Timeout: DefaultTimeout, PollEvery: 25 * time.Millisecond, hc: hc, MCPHeader: http.Header{}}
}

// Tokens returns the tokens of the last successful exchange or refresh.
func (c *Client) Tokens() Tokens { return c.tokens }

// SetTokens replaces the current tokens.
func (c *Client) SetTokens(t Tokens) { c.tokens = t }

// random returns n random bytes as base64url.
func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("oauthtest: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewVerifier returns a fresh PKCE verifier, for the tests that exchange with
// a wrong one.
func NewVerifier() string { return random(32) }

// answer is the status and headers of a response whose body was read.
type answer struct {
	StatusCode int
	Header     http.Header
}

// do sends one request under the client's timeout and returns the status,
// the headers and the body.
func (c *Client) do(ctx context.Context, req *http.Request) (*answer, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	resp, err := c.hc.Do(req.WithContext(ctx))
	if err != nil {
		return nil, nil, fmt.Errorf("oauthtest: %s %s: %w", req.Method, req.URL.Path, urlErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, nil, fmt.Errorf("oauthtest: read %s: %w", req.URL.Path, urlErr(err))
	}
	return &answer{StatusCode: resp.StatusCode, Header: resp.Header}, body, nil
}

// urlErr unwraps a *url.Error, whose text quotes the URL (and so a query
// that may hold a code).
func urlErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func (c *Client) get(ctx context.Context, u string, header http.Header) (*answer, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, errors.New("oauthtest: bad URL")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	return c.do(ctx, req)
}

func (c *Client) postForm(ctx context.Context, u string, v url.Values) (*answer, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(v.Encode()))
	if err != nil {
		return nil, nil, errors.New("oauthtest: bad URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(ctx, req)
}

// oauthError reads an error answer of an endpoint.
func oauthError(resp *answer, body []byte) *OAuthError {
	e := &OAuthError{Status: resp.StatusCode, Header: resp.Header}
	var doc struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &doc) == nil {
		e.Code, e.Description = doc.Error, doc.Description
	}
	return e
}

var paramRE = regexp.MustCompile(`([a-zA-Z_]+)="([^"]*)"`)

// parseChallenge returns the parameters of a Bearer challenge.
func parseChallenge(h string) map[string]string {
	out := make(map[string]string)
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return out
	}
	for _, m := range paramRE.FindAllStringSubmatch(rest, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// asMetadataURL returns the RFC 8414 location of the metadata of an issuer.
func asMetadataURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%w: the issuer is not an absolute URL", ErrDiscovery)
	}
	return u.Scheme + "://" + u.Host + wire.PathASMetadataPrefix + strings.TrimSuffix(u.Path, "/"), nil
}

// Discover finds the authorization server of the MCP endpoint at mcpURL the
// way a host does: an unauthenticated call that must answer 401 with a
// resource_metadata challenge, the protected resource metadata whose resource
// must be mcpURL, and the authorization server metadata at the RFC 8414
// location of its issuer, whose issuer must match and which must offer S256.
func (c *Client) Discover(ctx context.Context, mcpURL string) (*Discovery, error) {
	d := Discovery{MCPURL: mcpURL}
	req, err := http.NewRequest(http.MethodPost, mcpURL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		return nil, fmt.Errorf("%w: bad MCP URL", ErrDiscovery)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, _, err := c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: the MCP endpoint answered %d, not 401", ErrDiscovery, resp.StatusCode)
	}
	ch := parseChallenge(resp.Header.Get("WWW-Authenticate"))
	if ch["resource_metadata"] == "" {
		return nil, fmt.Errorf("%w: the challenge has no resource_metadata", ErrDiscovery)
	}
	d.ResourceMetadataURL, d.Scope = ch["resource_metadata"], ch["scope"]

	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := c.getJSON(ctx, d.ResourceMetadataURL, &prm); err != nil {
		return nil, err
	}
	if prm.Resource != mcpURL {
		return nil, fmt.Errorf("%w: the resource of the metadata is not the URL requested", ErrDiscovery)
	}
	if len(prm.AuthorizationServers) == 0 {
		return nil, fmt.Errorf("%w: the metadata names no authorization server", ErrDiscovery)
	}
	d.Resource, d.Issuer = prm.Resource, prm.AuthorizationServers[0]

	asURL, err := asMetadataURL(d.Issuer)
	if err != nil {
		return nil, err
	}
	var as struct {
		Issuer        string   `json:"issuer"`
		Authorization string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		Registration  string   `json:"registration_endpoint"`
		Revocation    string   `json:"revocation_endpoint"`
		Methods       []string `json:"code_challenge_methods_supported"`
		CIMD          bool     `json:"client_id_metadata_document_supported"`
		IssParameter  bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if err := c.getJSON(ctx, asURL, &as); err != nil {
		return nil, err
	}
	if as.Issuer != d.Issuer {
		return nil, fmt.Errorf("%w: the issuer of the metadata is not the issuer it was fetched for", ErrDiscovery)
	}
	if !slices.Contains(as.Methods, oauth.MethodS256) {
		return nil, fmt.Errorf("%w: the server does not advertise PKCE S256", ErrDiscovery)
	}
	if as.Authorization == "" || as.Token == "" {
		return nil, fmt.Errorf("%w: the metadata has no authorization or token endpoint", ErrDiscovery)
	}
	d.Authorization, d.Token, d.Registration, d.Revocation = as.Authorization, as.Token, as.Registration, as.Revocation
	d.CIMD, d.IssParameter = as.CIMD, as.IssParameter
	c.Discovery = d
	return &d, nil
}

// getJSON fetches a JSON document that must answer 200.
func (c *Client) getJSON(ctx context.Context, u string, into any) error {
	resp, body, err := c.get(ctx, u, http.Header{"Accept": {"application/json"}})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: a metadata document answered %d", ErrDiscovery, resp.StatusCode)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("%w: a metadata document is not JSON", ErrDiscovery)
	}
	return nil
}

// RegisterOptions are the members of a dynamic client registration.
type RegisterOptions struct {
	Name string
	// RedirectURIs defaults to one loopback URI without a port.
	RedirectURIs []string
	// Extra members are added to the request as they are.
	Extra map[string]any
}

// Register registers a client by DCR (RFC 7591) and makes it the client of
// this Client. It returns the client id. A refusal is an *OAuthError.
func (c *Client) Register(ctx context.Context, o RegisterOptions) (string, error) {
	if c.Discovery.Registration == "" {
		return "", fmt.Errorf("%w: the server has no registration endpoint", ErrDiscovery)
	}
	uris := o.RedirectURIs
	if len(uris) == 0 {
		uris = []string{"http://127.0.0.1/callback"}
	}
	doc := map[string]any{
		"redirect_uris": uris, "response_types": []string{"code"},
		"grant_types":                []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken},
		"token_endpoint_auth_method": "none", "application_type": "native",
	}
	if o.Name != "" {
		doc["client_name"] = o.Name
	}
	for k, v := range o.Extra {
		doc[k] = v
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("oauthtest: registration request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.Discovery.Registration, bytes.NewReader(body))
	if err != nil {
		return "", errors.New("oauthtest: bad registration URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, answer, err := c.do(ctx, req)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusCreated {
		return "", oauthError(resp, answer)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(answer, &reg); err != nil || reg.ClientID == "" {
		return "", errors.New("oauthtest: the registration answer holds no client_id")
	}
	c.ClientID, c.RedirectURI = reg.ClientID, uris[0]
	return reg.ClientID, nil
}

// UseCIMD makes the client of the metadata document at documentURL the client
// of this Client. redirectURI is the first redirect URI the document lists
// (a loopback one has its port replaced at the authorization).
func (c *Client) UseCIMD(documentURL, redirectURI string) error {
	if !c.Discovery.CIMD {
		return fmt.Errorf("%w: the server does not take client ID metadata documents", ErrDiscovery)
	}
	c.ClientID, c.RedirectURI = documentURL, redirectURI
	return nil
}

// AuthorizeOptions change the authorization request. The zero value is a
// request as a host sends it.
type AuthorizeOptions struct {
	// RedirectURI replaces the registered URI (with the listener's port) that
	// is sent; OmitRedirectURI sends none.
	RedirectURI     string
	OmitRedirectURI bool
	// Resource replaces the resource sent; OmitResource sends none.
	Resource     string
	OmitResource bool
	// Scope is sent when it is not empty.
	Scope string
	// State replaces the random state. The redirect must carry what was sent.
	State string
	// Query adds raw parameters (a duplicate, an unknown one).
	Query url.Values
	// Deliver, when set, hands a final redirect URL on a loopback address to
	// the listener in place of the client's own GET: the way a user does with
	// the address the done page shows (for example through peerbus login
	// --paste). The listener must still receive the request.
	Deliver func(ctx context.Context, target string) error
}

// How says how the user signs in on the pages.
type How struct {
	kind    string
	approve func(userCode string)
	token   string
	// atIssuer is the Issuer approval, called before the browser goes to the
	// issuer.
	atIssuer func()
}

// GitHub signs in with GitHub: when the wait page shows the user code, the
// harness calls approve with it (the test approves it at its fake GitHub),
// and loads the page until the sign-in is done.
func GitHub(approve func(userCode string)) How { return How{kind: "github", approve: approve} }

// Issuer signs in at the identity provider of the broker: the harness follows
// the issuer link of the choose page to the page that sends the browser away,
// calls approve (the test arms its fake issuer to approve as the user) and
// then goes to the issuer as a browser does. It follows the
// issuer's redirect back to the broker and the meta refresh of the continue
// page, and loads the wait page until the sign-in is done.
func Issuer(approve func()) How { return How{kind: "issuer", atIssuer: approve} }

// Paste signs in with a pasted peerbus token.
func Paste(token string) How { return How{kind: "paste", token: token} }

// Cancel gives up on the first page.
func Cancel() How { return How{kind: "cancel"} }

// callback is the loopback listener a client redirect goes to.
type callback struct {
	ln  net.Listener
	srv *http.Server
	got chan url.Values
}

func newCallback() (*callback, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("oauthtest: listen: %w", err)
	}
	cb := &callback{ln: ln, got: make(chan url.Values, 1)}
	cb.srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case cb.got <- r.URL.Query():
			default:
			}
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = cb.srv.Serve(ln) }()
	return cb, nil
}

func (cb *callback) port() string {
	_, port, _ := net.SplitHostPort(cb.ln.Addr().String())
	return port
}

func (cb *callback) close() { _ = cb.srv.Close() }

// withPort returns the URI with the port replaced.
func withPort(raw, port string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("oauthtest: the registered redirect URI does not parse")
	}
	u.Host = net.JoinHostPort(u.Hostname(), port)
	return u.String(), nil
}

// origin returns scheme://host of a URL.
func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

// reply is a page the client loaded: the browser's view of one step.
type reply struct {
	URL    *url.URL
	Status int
	Body   string
	// Leave is a redirect to another origin that the browser would follow.
	Leave string
}

// walk sends a request and follows redirects to the same origin as base. A
// redirect to another origin ends the walk with Leave set, unless the walk
// began with a form post: a browser checks every redirect of a form post
// against form-action 'self', so that one is ErrFormAction.
func (c *Client) walk(ctx context.Context, req *http.Request, base *url.URL) (*reply, error) {
	formPost := req.Method == http.MethodPost
	for hop := 0; hop < 8; hop++ {
		resp, body, err := c.do(ctx, req)
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect:
			loc, err := req.URL.Parse(resp.Header.Get("Location"))
			if err != nil || resp.Header.Get("Location") == "" {
				return nil, errors.New("oauthtest: a redirect without a usable Location")
			}
			if origin(loc) != origin(base) {
				if formPost {
					return nil, ErrFormAction
				}
				return &reply{URL: req.URL, Status: resp.StatusCode, Leave: loc.String()}, nil
			}
			req, err = http.NewRequest(http.MethodGet, loc.String(), nil)
			if err != nil {
				return nil, errors.New("oauthtest: bad redirect URL")
			}
		default:
			return &reply{URL: req.URL, Status: resp.StatusCode, Body: string(body)}, nil
		}
	}
	return nil, errors.New("oauthtest: too many redirects")
}

func (c *Client) loadPage(ctx context.Context, u string, base *url.URL) (*reply, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("oauthtest: bad page URL")
	}
	return c.walk(ctx, req, base)
}

// submit posts the form of a page, the hidden fields included, with extra
// fields set over them, as a browser does.
func (c *Client) submit(ctx context.Context, from *reply, f form, extra map[string]string, base *url.URL) (*reply, error) {
	action, err := from.URL.Parse(f.Action)
	if err != nil {
		return nil, errors.New("oauthtest: bad form action")
	}
	v := url.Values{}
	for k, val := range f.Fields {
		v.Set(k, val)
	}
	for k, val := range extra {
		v.Set(k, val)
	}
	req, err := http.NewRequest(http.MethodPost, action.String(), strings.NewReader(v.Encode()))
	if err != nil {
		return nil, errors.New("oauthtest: bad form action")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.walk(ctx, req, base)
}

// Authorize runs an authorization as a host does: PKCE S256, a random state,
// the pages driven by how, the redirect received on a loopback listener.
func (c *Client) Authorize(ctx context.Context, how How) (*Authorization, error) {
	return c.AuthorizeWith(ctx, how, AuthorizeOptions{})
}

// AuthorizeWith is Authorize with the request changed by o. A redirect that
// carries an error is not an error of the harness: it is returned with
// ErrorCode set. A state or iss that differs from what is expected is.
func (c *Client) AuthorizeWith(ctx context.Context, how How, o AuthorizeOptions) (*Authorization, error) {
	d := c.Discovery
	if c.ClientID == "" || d.Authorization == "" {
		return nil, errors.New("oauthtest: discover and register first")
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cb, err := newCallback()
	if err != nil {
		return nil, err
	}
	defer cb.close()

	a := &Authorization{Verifier: NewVerifier(), State: o.State}
	if a.State == "" {
		a.State = random(16)
	}
	redirect := o.RedirectURI
	if redirect == "" {
		if redirect, err = withPort(c.RedirectURI, cb.port()); err != nil {
			return nil, err
		}
	}
	q := url.Values{
		"response_type": {oauth.ResponseTypeCode}, "client_id": {c.ClientID}, "state": {a.State},
		"code_challenge": {oauth.S256(a.Verifier)}, "code_challenge_method": {oauth.MethodS256},
	}
	if !o.OmitRedirectURI {
		q.Set("redirect_uri", redirect)
		a.RedirectURI = redirect
	}
	if !o.OmitResource {
		res := d.Resource
		if o.Resource != "" {
			res = o.Resource
		}
		q.Set("resource", res)
	}
	if o.Scope != "" {
		q.Set("scope", o.Scope)
	}
	for k, vs := range o.Query {
		for _, v := range vs {
			q.Add(k, v)
		}
	}
	base, err := url.Parse(d.Issuer)
	if err != nil {
		return nil, errors.New("oauthtest: bad issuer")
	}
	page, err := c.loadPage(ctx, d.Authorization+"?"+q.Encode(), base)
	if err != nil {
		return nil, err
	}
	target, err := c.drive(ctx, page, how, base)
	if err != nil {
		return nil, err
	}
	a.Target = target
	return c.receive(ctx, a, target, cb, o.Deliver)
}

// drive moves through the pages until the browser leaves for the client, and
// returns the URL it leaves for.
func (c *Client) drive(ctx context.Context, page *reply, how How, base *url.URL) (string, error) {
	acted, approved := false, false
	for {
		if page.Leave != "" {
			if how.kind != "issuer" || approved {
				return page.Leave, nil
			}
			// The browser leaves for the issuer, which answers with a redirect
			// back to the broker.
			approved = true
			how.atIssuer()
			req, err := http.NewRequest(http.MethodGet, page.Leave, nil)
			if err != nil {
				return "", errors.New("oauthtest: bad issuer address")
			}
			if page, err = c.walk(ctx, req, base); err != nil {
				return "", err
			}
			continue
		}
		if page.Status == http.StatusOK {
			if _, target, ok := metaRefresh(page.Body); ok && target != "" {
				// A refresh to the broker's own origin is a page of the flow (the
				// continue page of an issuer sign-in); any other is the browser
				// leaving for the client.
				next, err := page.URL.Parse(target)
				if err != nil || origin(next) != origin(base) {
					return target, nil
				}
				if page, err = c.loadPage(ctx, next.String(), base); err != nil {
					return "", err
				}
				continue
			}
		}
		forms := parseForms(page.Body)
		var err error
		switch {
		case page.Status != http.StatusOK:
			return "", pageError(page)
		case userCode(page.Body) != "":
			if how.kind != "github" {
				return "", pageError(page)
			}
			if !approved {
				approved = true
				how.approve(userCode(page.Body))
			}
			page, err = c.reload(ctx, page, base)
		case hasForm(forms, wire.PathOAuthAuthorizeGitHub) || hasForm(forms, wire.PathOAuthAuthorizeToken):
			if acted {
				return "", pageError(page)
			}
			acted = true
			page, err = c.act(ctx, page, forms, how, base)
		case hasForm(forms, wire.PathOAuthAuthorizeCancel):
			// denied, failed: the return button.
			f, _ := findForm(forms, wire.PathOAuthAuthorizeCancel)
			page, err = c.submit(ctx, page, f, nil, base)
		default:
			return "", pageError(page)
		}
		if err != nil {
			return "", err
		}
	}
}

// reload waits PollEvery and loads the page again.
func (c *Client) reload(ctx context.Context, page *reply, base *url.URL) (*reply, error) {
	t := time.NewTimer(c.PollEvery)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("oauthtest: waiting for the sign-in: %w", ctx.Err())
	case <-t.C:
	}
	return c.loadPage(ctx, page.URL.String(), base)
}

func hasForm(forms []form, suffix string) bool {
	_, ok := findForm(forms, suffix)
	return ok
}

// act performs the first move of how on the choose page.
func (c *Client) act(ctx context.Context, page *reply, forms []form, how How, base *url.URL) (*reply, error) {
	switch how.kind {
	case "github":
		f, ok := findForm(forms, wire.PathOAuthAuthorizeGitHub)
		if !ok {
			return nil, errors.New("oauthtest: the page offers no GitHub sign-in")
		}
		return c.submit(ctx, page, f, nil, base)
	case "issuer":
		href, ok := findLink(page.Body, wire.PathOAuthAuthorizeOIDCGo)
		if !ok {
			return nil, errors.New("oauthtest: the page offers no issuer sign-in")
		}
		next, err := page.URL.Parse(href)
		if err != nil {
			return nil, errors.New("oauthtest: bad link")
		}
		return c.loadPage(ctx, next.String(), base)
	case "paste":
		f, ok := findForm(forms, wire.PathOAuthAuthorizeToken)
		if !ok {
			return nil, errors.New("oauthtest: the page offers no token paste")
		}
		return c.submit(ctx, page, f, map[string]string{"token": how.token}, base)
	case "cancel":
		f, ok := findForm(forms, wire.PathOAuthAuthorizeCancel)
		if !ok {
			return nil, errors.New("oauthtest: the page offers no cancel button")
		}
		return c.submit(ctx, page, f, nil, base)
	}
	return nil, errors.New("oauthtest: no way to sign in was given")
}

func pageError(p *reply) *PageError {
	h, para := summary(p.Body)
	if n := notice(p.Body); n != "" {
		para = n
	}
	return &PageError{Status: p.Status, Heading: h, Text: para}
}

// receive delivers the target to the listener when it is a loopback address,
// then checks what arrived.
func (c *Client) receive(ctx context.Context, a *Authorization, target string, cb *callback, deliver func(context.Context, string) error) (*Authorization, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, errors.New("oauthtest: the redirect target does not parse")
	}
	got := u.Query()
	if oauth.IsLoopbackHost(u.Hostname()) {
		dctx, cancel := context.WithTimeout(ctx, c.Timeout)
		defer cancel()
		if deliver != nil {
			if err := deliver(dctx, target); err != nil {
				return nil, fmt.Errorf("oauthtest: deliver to the listener: %w", err)
			}
		} else {
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				return nil, errors.New("oauthtest: bad redirect target")
			}
			plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := plain.Do(req.WithContext(dctx))
			if err != nil {
				return nil, fmt.Errorf("oauthtest: deliver to the listener: %w", urlErr(err))
			}
			_ = resp.Body.Close()
		}
		select {
		case got = <-cb.got:
		case <-dctx.Done():
			return nil, fmt.Errorf("oauthtest: the listener got nothing: %w", dctx.Err())
		}
	}
	a.Code, a.Iss = got.Get("code"), got.Get("iss")
	a.ErrorCode, a.ErrorDescription = got.Get("error"), got.Get("error_description")
	if got.Get("state") != a.State {
		return a, ErrState
	}
	if (c.Discovery.IssParameter || a.Iss != "") && a.Iss != c.Discovery.Issuer {
		return a, ErrIssuer
	}
	if a.Code == "" && a.ErrorCode == "" {
		return a, errors.New("oauthtest: the redirect carries neither a code nor an error")
	}
	return a, nil
}

// ExchangeOptions change the token request. The zero value is the request of
// a host: the client, the verifier, the redirect URI and the resource of the
// authorization.
type ExchangeOptions struct {
	ClientID        string
	Verifier        string
	RedirectURI     string
	OmitRedirectURI bool
	Resource        string
	OmitResource    bool
}

// Exchange redeems a code. A success becomes the current tokens; a refusal is
// an *OAuthError.
func (c *Client) Exchange(ctx context.Context, a *Authorization, o ExchangeOptions) (*Tokens, error) {
	v := url.Values{
		"grant_type": {oauth.GrantAuthorizationCode}, "code": {a.Code},
		"client_id": {pick(o.ClientID, c.ClientID)}, "code_verifier": {pick(o.Verifier, a.Verifier)},
	}
	if redirect := pick(o.RedirectURI, a.RedirectURI); !o.OmitRedirectURI && redirect != "" {
		v.Set("redirect_uri", redirect)
	}
	if !o.OmitResource {
		v.Set("resource", pick(o.Resource, c.Discovery.Resource))
	}
	return c.token(ctx, v)
}

// RefreshOptions change the refresh request.
type RefreshOptions struct {
	ClientID string
	// Resource is sent when it is not empty.
	Resource string
}

// Refresh redeems a refresh token. A success becomes the current tokens; a
// refusal is an *OAuthError.
func (c *Client) Refresh(ctx context.Context, refreshToken string, o RefreshOptions) (*Tokens, error) {
	v := url.Values{
		"grant_type": {oauth.GrantRefreshToken}, "refresh_token": {refreshToken},
		"client_id": {pick(o.ClientID, c.ClientID)},
	}
	if o.Resource != "" {
		v.Set("resource", o.Resource)
	}
	return c.token(ctx, v)
}

func pick(override, def string) string {
	if override != "" {
		return override
	}
	return def
}

func (c *Client) token(ctx context.Context, v url.Values) (*Tokens, error) {
	resp, body, err := c.postForm(ctx, c.Discovery.Token, v)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, oauthError(resp, body)
	}
	var doc struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Scope        string `json:"scope"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &doc); err != nil || doc.AccessToken == "" {
		return nil, errors.New("oauthtest: the token answer is not a token response")
	}
	t := Tokens{
		AccessToken: doc.AccessToken, RefreshToken: doc.RefreshToken, TokenType: doc.TokenType,
		Scope: doc.Scope, ExpiresIn: doc.ExpiresIn, Status: resp.StatusCode, Header: resp.Header,
	}
	c.tokens = t
	return &t, nil
}

// RevokeOptions change the revocation request.
type RevokeOptions struct {
	ClientID string
	// Hint is the token_type_hint, sent when it is not empty.
	Hint string
}

// Revoke revokes a token (RFC 7009). Anything but a 200 is an *OAuthError.
func (c *Client) Revoke(ctx context.Context, token string, o RevokeOptions) error {
	if c.Discovery.Revocation == "" {
		return fmt.Errorf("%w: the server has no revocation endpoint", ErrDiscovery)
	}
	v := url.Values{"token": {token}, "client_id": {pick(o.ClientID, c.ClientID)}}
	if o.Hint != "" {
		v.Set("token_type_hint", o.Hint)
	}
	resp, body, err := c.postForm(ctx, c.Discovery.Revocation, v)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return oauthError(resp, body)
	}
	return nil
}

// CallMCP posts a JSON-RPC request to the resource with the current access
// token. With refresh set, a 401 whose challenge says invalid_token makes the
// client refresh once and retry, as a host does.
func (c *Client) CallMCP(ctx context.Context, method string, params any, refresh bool) (*MCPResponse, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, fmt.Errorf("oauthtest: MCP request: %w", err)
	}
	r, err := c.callMCP(ctx, body)
	if err != nil {
		return nil, err
	}
	if refresh && r.Status == http.StatusUnauthorized &&
		parseChallenge(r.Header.Get("WWW-Authenticate"))["error"] == oauth.CodeInvalidToken && c.tokens.RefreshToken != "" {
		if _, err := c.Refresh(ctx, c.tokens.RefreshToken, RefreshOptions{}); err != nil {
			return nil, err
		}
		return c.callMCP(ctx, body)
	}
	return r, nil
}

func (c *Client) callMCP(ctx context.Context, body []byte) (*MCPResponse, error) {
	req, err := http.NewRequest(http.MethodPost, c.Discovery.Resource, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("oauthtest: bad MCP URL")
	}
	for k, v := range c.MCPHeader {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.tokens.AccessToken != "" {
		req.Header.Set("Authorization", wire.AuthScheme+" "+c.tokens.AccessToken)
	}
	resp, answer, err := c.do(ctx, req)
	if err != nil {
		return nil, err
	}
	return &MCPResponse{Status: resp.StatusCode, Header: resp.Header, Body: answer}, nil
}
