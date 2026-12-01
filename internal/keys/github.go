package keys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

const (
	// DefaultGitHubAPIURL is the API address of github.com.
	DefaultGitHubAPIURL = "https://api.github.com"
	// defaultGitHubTimeout bounds one request of the client GitHub builds
	// when it has none.
	defaultGitHubTimeout = 15 * time.Second
	// perPage is the page size a lookup asks for (GitHub's largest). A
	// lookup reads one page of each list: a list GitHub serves in more
	// pages fails it for good, so one lookup costs at most two requests
	// (the signing list and the authentication list), which is what the
	// broker's lookup budget and the cache's backoffs count on.
	perPage = 100
	// maxReply bounds how much of one reply is read.
	maxReply = 1 << 20
	// gitHubAPIVersion is the version of GitHub's REST API the lookup asks
	// for.
	gitHubAPIVersion = "2022-11-28"
)

// GitHub is a Resolver over the public key lists of a GitHub account.
//
// It asks for the account's SSH signing keys. Only when GitHub answers that
// the account has none (a 200 with an empty list) does it ask for the
// authentication keys, which GitHub also serves to anybody. What decides is
// the list GitHub sent, not the keys that parsed: a signing list whose every
// entry is skipped is an empty Set, never a reason to take the authentication
// keys. A 404 on the signing list means the login is not a GitHub account and
// is an empty Set, with no second request. Each list is read in one request
// of up to 100 entries: a list with more (a Link to a next page) fails the
// lookup for good (ErrLookupFinal) and is not followed, so a lookup makes at
// most two requests whatever the account holds. A 401, or a 403 that is no rate
// limit, fails for good without a token and wraps ErrTokenRefused (not
// final) with one, because the lists are public and only the token can be
// what GitHub refuses. Anything else, on any page of
// either list, fails the whole lookup (a body of null included): no partial
// Set, and never a fall back to authentication keys because the signing keys
// could not be read.
//
// The zero value is not usable: APIURL is required.
type GitHub struct {
	// APIURL is GitHub's API address, without a trailing slash.
	APIURL string
	// Token is sent as a bearer token when it is not empty (it only raises
	// the rate limit; the lists are public).
	Token string
	// HTTP is the client to use. Nil builds one with a 15 second timeout.
	// Redirects are never followed, whatever the client says.
	HTTP *http.Client
	// Logger receives the lines for skipped entries. Nil writes none.
	Logger *slog.Logger
}

// ID returns the address of the source, which names it in a cache.
func (g *GitHub) ID() string { return g.APIURL }

// Keys implements Resolver.
func (g *GitHub) Keys(ctx context.Context, login, _ string) (Set, error) {
	login = wire.NormalizeLogin(login)
	if wire.ValidateLogin(login) != nil {
		return Set{}, nil
	}
	signing, err := g.list(ctx, login, "ssh_signing_keys")
	if err != nil {
		return Set{}, err
	}
	var set Set
	if !signing.found {
		return set, nil
	}
	if signing.listed > 0 {
		for _, k := range signing.keys {
			set.Add(k, SourceGitHubSigning)
		}
		return set, nil
	}
	auth, err := g.list(ctx, login, "keys")
	if err != nil {
		return Set{}, err
	}
	for _, k := range auth.keys {
		set.Add(k, SourceGitHubAuth)
	}
	return set, nil
}

// keyList is what one key list of a login held.
type keyList struct {
	// keys is the entries that parsed.
	keys []ssh.PublicKey
	// listed counts every entry GitHub listed, the skipped ones included.
	listed int
	// found is false when the list was a 404.
	found bool
}

// list reads one key list of login, in one request. A 404 is a list that
// was not found. A list longer than one page fails for good: asking again
// reads the same list, and following it would let an account with many keys
// cost more requests than a lookup is counted as.
func (g *GitHub) list(ctx context.Context, login, kind string) (keyList, error) {
	if base, err := url.Parse(g.APIURL); err != nil || base.Host == "" {
		return keyList{}, fmt.Errorf("keys: github api url %q is not an address", g.APIURL)
	}
	target := fmt.Sprintf("%s/users/%s/%s?per_page=%d", strings.TrimRight(g.APIURL, "/"), url.PathEscape(login), kind, perPage)
	entries, more, found, err := g.page(ctx, target)
	if err != nil {
		return keyList{}, fmt.Errorf("keys: github %s of %s: %w", kind, login, err)
	}
	if !found {
		return keyList{}, nil
	}
	if more {
		return keyList{}, fmt.Errorf("%w: github %s of %s lists more than %d keys", ErrLookupFinal, kind, login, perPage)
	}
	out := keyList{found: true, listed: len(entries)}
	for _, e := range entries {
		key, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(e.Key))
		if perr != nil {
			g.log().Warn("skipping a key github listed that does not parse", "login", login, "list", kind, "id", e.ID)
			continue
		}
		out.keys = append(out.keys, key)
	}
	return out, nil
}

// entry is one element of a key list.
type entry struct {
	ID  int64  `json:"id"`
	Key string `json:"key"`
}

// page fetches one page. more says the list has a next page (a Link with
// rel="next"); found is false for a 404.
func (g *GitHub) page(ctx context.Context, target string) (entries []entry, more, found bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, false, false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", gitHubAPIVersion)
	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	resp, err := g.client().Do(req)
	if err != nil {
		return nil, false, false, errors.New(scrub(err))
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, false, false, nil
	case http.StatusTooManyRequests:
		if note := rateLimitNote(resp); note != "" {
			return nil, false, false, errors.New(note)
		}
		return nil, false, false, errors.New("rate limited by GitHub")
	case http.StatusForbidden:
		if note := rateLimitNote(resp); note != "" {
			return nil, false, false, errors.New(note)
		}
		if secondaryRateLimit(resp) {
			return nil, false, false, errors.New("rate limited by GitHub")
		}
		if g.Token != "" {
			// The lists are public: a refusal of a request with a token is
			// about the token, and fixing it changes the answer.
			return nil, false, false, fmt.Errorf("%w: answered %s", ErrTokenRefused, resp.Status)
		}
		return nil, false, false, fmt.Errorf("%w: answered %s", ErrLookupFinal, resp.Status)
	case http.StatusUnauthorized:
		if g.Token != "" {
			return nil, false, false, fmt.Errorf("%w: answered %s", ErrTokenRefused, resp.Status)
		}
		return nil, false, false, fmt.Errorf("%w: answered %s", ErrLookupFinal, resp.Status)
	default:
		if refusedForGood(resp.StatusCode) {
			return nil, false, false, fmt.Errorf("%w: answered %s", ErrLookupFinal, resp.Status)
		}
		return nil, false, false, fmt.Errorf("answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return nil, false, false, errors.New(scrub(err))
	}
	if len(body) > maxReply {
		return nil, false, false, fmt.Errorf("reply is larger than %d bytes", maxReply)
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, false, false, fmt.Errorf("reply is not a key list: %w", err)
	}
	// An empty array leaves entries an empty slice, a null leaves it nil: a
	// null is not GitHub's answer that the list is empty.
	if entries == nil {
		return nil, false, false, errors.New("reply is null, not a key list")
	}
	return entries, nextLink(resp.Header.Values("Link")) != "", true, nil
}

// rateLimitNote words a 403 or 429 that carries a rate-limit header as "rate
// limited", with the time the limit resets when GitHub said it. It returns ""
// for any other answer.
func rateLimitNote(resp *http.Response) string {
	retry := resp.Header.Get("Retry-After")
	if resp.Header.Get("X-RateLimit-Remaining") != "0" && retry == "" {
		return ""
	}
	if reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && reset > 0 {
		return "rate limited by GitHub until " + time.Unix(reset, 0).UTC().Format("15:04:05 UTC")
	}
	if secs, err := strconv.Atoi(retry); err == nil && secs > 0 {
		return fmt.Sprintf("rate limited by GitHub, retry in %d seconds", secs)
	}
	return "rate limited by GitHub"
}

// refusedForGood reports whether a status (not 200, 401, 403, 404 or 429) is a
// refusal that asking again does not change: a 4xx, except the ones that
// are about this side's network or timing (407, 408, 425). A redirect, which
// is not followed, and a 5xx can change.
func refusedForGood(status int) bool {
	switch status {
	case http.StatusProxyAuthRequired, http.StatusRequestTimeout, http.StatusTooEarly:
		return false
	}
	return status >= 400 && status < 500
}

// maxRateLimitBody bounds how much of a 403 is read to tell a secondary rate
// limit.
const maxRateLimitBody = 4096

// secondaryRateLimit reports whether a 403 without the rate-limit headers is
// GitHub's secondary rate limit, whose message says so in the body.
func secondaryRateLimit(resp *http.Response) bool {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRateLimitBody))
	return strings.Contains(strings.ToLower(string(body)), "rate limit")
}

// scrub renders a transport error without the request URL, which the error
// of net/http carries.
func scrub(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return uerr.Err.Error()
	}
	return err.Error()
}

// nextLink returns the target of the rel="next" link of Link headers, or "".
func nextLink(headers []string) string {
	for _, h := range headers {
		for part := range strings.SplitSeq(h, ",") {
			target, params, ok := strings.Cut(strings.TrimSpace(part), ">")
			if !ok || !strings.HasPrefix(target, "<") {
				continue
			}
			for param := range strings.SplitSeq(params, ";") {
				if strings.ReplaceAll(strings.TrimSpace(param), " ", "") == `rel="next"` {
					return target[1:]
				}
			}
		}
	}
	return ""
}

// client returns the HTTP client with redirects switched off.
func (g *GitHub) client() *http.Client {
	c := &http.Client{Timeout: defaultGitHubTimeout}
	if g.HTTP != nil {
		clone := *g.HTTP
		c = &clone
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// log returns the logger, a discarding one when none was set.
func (g *GitHub) log() *slog.Logger {
	if g.Logger != nil {
		return g.Logger
	}
	return slog.New(slog.DiscardHandler)
}
