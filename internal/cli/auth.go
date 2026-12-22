package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/hmac"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// maxSecretStdin bounds what a token or an HMAC secret read from stdin
	// may weigh.
	maxSecretStdin = 4096
	// defaultFinishWait is how long `login --finish` polls by default.
	defaultFinishWait = time.Minute
	// minPollInterval is the shortest pause between two polls of a login.
	minPollInterval = time.Second
)

// pendingLogin is the content of pending-login.json: a device-flow login
// that `login --start` began and `login --finish` completes.
type pendingLogin struct {
	URL       string    `json:"url"`
	Handle    string    `json:"handle"`
	Interval  int       `json:"interval"`
	ExpiresAt time.Time `json:"expires_at"`
	// GitHubAPIURL is the --github-api-url (or PEERBUS_GITHUB_API_URL) of
	// `login --start`, recorded by --finish unless that names its own.
	GitHubAPIURL string `json:"github_api_url,omitempty"`
}

// Outcomes of polling a login that are not a token.
var (
	errNotApproved  = errors.New("the login is not approved yet")
	errLoginExpired = errors.New("the login code expired or was refused")
	errLoginDenied  = errors.New("this login is not allowed on this broker")
)

// loginOptions are the flags of `peerbus login`.
type loginOptions struct {
	url        string
	tokenStdin bool
	paste      bool
	browser    bool
	start      bool
	finish     bool
	asJSON     bool
	wait       time.Duration
	// githubAPIURL is the GitHub API address to record for a github
	// provider: --github-api-url, else PEERBUS_GITHUB_API_URL.
	githubAPIURL string
}

// loginFlags parses the flags of `peerbus login` and refuses the
// combinations that mean nothing.
func (a *app) loginFlags(args []string) (loginOptions, error) {
	var o loginOptions
	fs := a.commandFlags("login")
	fs.StringVar(&o.url, "url", "", "broker address")
	fs.BoolVar(&o.tokenStdin, "token-stdin", false, "read a login token from stdin instead of using the device flow")
	fs.BoolVar(&o.paste, "paste", false,
		"read one line: a login token, or the address a browser on another machine ended on, which is handed to the client on this machine")
	fs.BoolVar(&o.browser, "browser", false,
		"sign in through the browser: the client listens on a loopback address and the broker's issuer sends the browser back to it")
	fs.BoolVar(&o.start, "start", false, "begin a device-flow login and exit without waiting")
	fs.BoolVar(&o.finish, "finish", false, "complete a login that --start began")
	fs.BoolVar(&o.asJSON, "json", false, "with --start: print one JSON object")
	fs.DurationVar(&o.wait, "wait", defaultFinishWait, "with --finish: how long to wait for the approval")
	fs.StringVar(&o.githubAPIURL, "github-api-url", "",
		"the GitHub API address to look sender keys up at, for a GitHub Enterprise broker (default: "+
			EnvGitHubAPIURL+", else github.com)")
	if err := parse(fs, args); err != nil {
		return o, err
	}
	if o.githubAPIURL == "" {
		o.githubAPIURL = a.getenv(EnvGitHubAPIURL)
	}
	if o.githubAPIURL != "" {
		if !validGitHubAPIURL(o.githubAPIURL) {
			return o, usagef("%s", errGitHubAPIURL)
		}
		o.githubAPIURL = strings.TrimRight(o.githubAPIURL, "/")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case o.paste && (o.tokenStdin || o.start || o.finish || o.asJSON || given["wait"]):
		return o, usagef("--paste cannot be combined with --token-stdin, --start, --finish, --json or --wait")
	case o.browser && (o.tokenStdin || o.paste || o.start || o.finish || o.asJSON || given["wait"]):
		return o, usagef("--browser cannot be combined with --token-stdin, --paste, --start, --finish, --json or --wait")
	case o.start && o.finish:
		return o, usagef("--start and --finish cannot be combined")
	case (o.start || o.finish) && o.tokenStdin:
		return o, usagef("--token-stdin cannot be combined with --start or --finish")
	case o.asJSON && !o.start:
		return o, usagef("--json belongs to --start")
	case given["wait"] && !o.finish:
		return o, usagef("--wait belongs to --finish")
	case o.wait < 0:
		return o, usagef("--wait must not be negative")
	}
	return o, nil
}

// login implements `peerbus login`. It has four ways: a token from stdin,
// a device-flow login it waits for, a device-flow login in two steps
// (--start, then --finish) for a caller that cannot wait, and the browser
// login of an OIDC broker. Without a flag that names one, the broker's info
// decides: the device flow when it has one, else the browser login, else the
// token from stdin.
func (a *app) login(ctx context.Context, args []string) error {
	o, err := a.loginFlags(args)
	if err != nil {
		return err
	}
	if o.paste {
		return a.loginPaste(ctx, o)
	}
	r, err := a.resolve(Flags{URL: o.url})
	if err != nil {
		return err
	}
	if o.finish {
		return a.loginFinish(ctx, r, o.wait, o.githubAPIURL)
	}
	if r.URL == "" {
		return usagef("no broker address: pass --url or set %s", EnvURL)
	}
	c := client.New(r.URL, "")
	info, err := c.Info(ctx)
	if err != nil {
		return failWrap(err, "cannot reach the broker at %s", r.URL)
	}

	if o.browser {
		if !info.Auth.BrowserLogin {
			return failf("this broker has no browser login")
		}
		return a.loginBrowser(ctx, c, r, o, info)
	}
	if o.tokenStdin || (!info.Auth.DeviceFlow && !info.Auth.BrowserLogin) {
		if o.start {
			return failf("this broker uses the %s provider, which has no device-flow login: "+
				"use `peerbus login --token-stdin`", info.Auth.Provider)
		}
		return a.loginWithToken(ctx, r, info.Auth.Provider, o.githubAPIURL)
	}
	if !info.Auth.DeviceFlow {
		if o.start {
			return failf("this broker has no device-flow login: run `peerbus login --browser` in a terminal")
		}
		return a.loginBrowser(ctx, c, r, o, info)
	}
	return a.loginDevice(ctx, c, r, o, info)
}

// loginDevice begins a device-flow login. With --start it records the login
// and returns; otherwise it shows the code and waits for the approval.
func (a *app) loginDevice(ctx context.Context, c *client.Client, r Resolved, o loginOptions, info wire.InfoReply) error {
	begun, err := c.DeviceStart(ctx)
	if err != nil {
		return failWrap(err, "cannot start the login")
	}
	expires := a.now().Add(time.Duration(begun.ExpiresIn) * time.Second)
	if o.start {
		return a.loginStart(r, begun, expires, o.asJSON, o.githubAPIURL)
	}
	_, _ = fmt.Fprintf(a.stderr(), "Open %s and enter the code %s\nWaiting for the approval (the code expires at %s)...\n",
		begun.VerificationURI, begun.UserCode, expires.UTC().Format(time.RFC3339))
	reply, err := a.pollLogin(ctx, c, begun.Handle, pollInterval(begun.Interval), expires, time.Time{}, true)
	if err != nil {
		return loginError(err)
	}
	return a.saveLogin(ctx, r, reply, info.Auth.Provider, o.githubAPIURL)
}

// loginWithToken logs in with a token read from stdin, after the broker
// accepted it.
func (a *app) loginWithToken(ctx context.Context, r Resolved, provider, githubAPIURL string) error {
	token, err := a.readSecret(ctx, maxSecretStdin)
	if err != nil {
		return err
	}
	if token == "" {
		return usagef("no token on stdin: pipe it in, for example `peerbus login --token-stdin < token-file`")
	}
	return a.loginToken(ctx, r, token, provider, githubAPIURL)
}

// loginToken stores a token after the broker accepted it.
func (a *app) loginToken(ctx context.Context, r Resolved, token, provider, githubAPIURL string) error {
	who, err := client.New(r.URL, token).WhoAmI(ctx)
	if err != nil {
		return failWrap(err, "the broker did not accept the token")
	}
	return a.saveLogin(ctx, r, wire.DevicePollReply{Token: token, Login: who.Login}, provider, githubAPIURL)
}

// saveLogin stores the token of a completed login, keeping the HMAC secret
// and replacing everything else that identifies the login. provider is the
// one the broker named in its info; it is recorded with the URL and is the
// only place a client learns whether to ask GitHub for keys. githubAPIURL is
// the user's own GitHub API address (--github-api-url or
// PEERBUS_GITHUB_API_URL), recorded for a github provider only; without one,
// a login again to the same broker keeps the recorded address. The broker
// never names one.
func (a *app) saveLogin(ctx context.Context, r Resolved, reply wire.DevicePollReply, provider, githubAPIURL string) error {
	err := UpdateCredentials(ctx, r.ConfigDir, func(c *Credentials) error {
		if githubAPIURL == "" && sameBroker(c.URL, r.URL) {
			// a login again to the same broker keeps the address the user
			// gave before
			githubAPIURL = c.GitHubAPIURL
		}
		if provider != providerGitHub {
			githubAPIURL = ""
		}
		c.URL, c.Token, c.Login, c.Provider = r.URL, reply.Token, reply.Login, provider
		c.GitHubAPIURL = githubAPIURL
		return nil
	})
	if err != nil {
		return updateFailure(err, "cannot save the login")
	}
	_, _ = fmt.Fprintf(a.stdout(), "logged in to %s as %s\n", r.URL, reply.Login)
	return nil
}

// loginStart records a begun device-flow login and tells the user how to
// approve it.
func (a *app) loginStart(r Resolved, begun wire.DeviceStartReply, expires time.Time, asJSON bool, githubAPIURL string) error {
	pending := pendingLogin{
		URL: r.URL, Handle: begun.Handle, Interval: begun.Interval, ExpiresAt: expires.UTC(),
		GitHubAPIURL: githubAPIURL,
	}
	if err := writeJSON(r.ConfigDir, pendingLoginFile, pending); err != nil {
		return failWrap(err, "cannot save the pending login")
	}
	if asJSON {
		out, err := jsonLine(struct {
			VerificationURI string    `json:"verification_uri"`
			UserCode        string    `json:"user_code"`
			ExpiresAt       time.Time `json:"expires_at"`
			ExpiresIn       int       `json:"expires_in"`
		}{begun.VerificationURI, begun.UserCode, expires.UTC(), begun.ExpiresIn})
		if err != nil {
			return failWrap(err, "cannot encode the reply")
		}
		_, err = a.stdout().Write(out)
		return err
	}
	_, err := fmt.Fprintf(a.stdout(),
		"Open %s and enter the code %s\nThe code expires at %s. Then run: peerbus login --finish\n",
		begun.VerificationURI, begun.UserCode, expires.UTC().Format(time.RFC3339))
	return err
}

// loginFinish completes a login that --start began.
func (a *app) loginFinish(ctx context.Context, r Resolved, wait time.Duration, githubAPIURL string) error {
	var pending pendingLogin
	path := filepath.Join(r.ConfigDir, pendingLoginFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return failf("no login is in progress: run `peerbus login --start` first")
	}
	if err != nil {
		return configErrorf(err, "cannot read %s", path)
	}
	if err := json.Unmarshal(data, &pending); err != nil || pending.Handle == "" || pending.URL == "" {
		return configErrorf(err, "%s is not valid: delete it and run `peerbus login --start` again", path)
	}

	c := client.New(pending.URL, "")
	r.URL = pending.URL
	reply, err := a.pollLogin(ctx, c, pending.Handle, pollInterval(pending.Interval),
		pending.ExpiresAt, a.now().Add(wait), false)
	switch {
	case err == nil:
		provider := ""
		if info, ierr := c.Info(ctx); ierr != nil {
			_, _ = fmt.Fprintf(a.stderr(), "warning: cannot read the broker's provider (%v): "+
				"signatures will be checked against pins only; run `peerbus login` again to record it\n", ierr)
		} else {
			provider = info.Auth.Provider
		}
		if githubAPIURL == "" {
			githubAPIURL = pending.GitHubAPIURL
		}
		if err := a.saveLogin(ctx, r, reply, provider, githubAPIURL); err != nil {
			return err
		}
		return removeFile(r.ConfigDir, pendingLoginFile)
	case errors.Is(err, errNotApproved):
		return failf("not approved yet, run `peerbus login --finish` again")
	case errors.Is(err, errLoginExpired), errors.Is(err, errLoginDenied):
		if rmErr := removeFile(r.ConfigDir, pendingLoginFile); rmErr != nil {
			return rmErr
		}
		return loginError(err)
	}
	return failWrap(err, "cannot complete the login")
}

// loginError words a login outcome for the user.
func loginError(err error) error {
	switch {
	case errors.Is(err, errLoginExpired):
		return failf("the login code expired or was refused: run `peerbus login` again")
	case errors.Is(err, errLoginDenied):
		return failf("this login is not allowed on this broker")
	}
	return failWrap(err, "cannot complete the login")
}

func pollInterval(seconds int) time.Duration {
	return max(time.Duration(seconds)*time.Second, minPollInterval)
}

// pollLogin polls a device-flow login until it is approved. It returns
// errLoginExpired when expires has passed or the broker no longer knows the
// handle, errLoginDenied when the account is not allowed, and errNotApproved
// when give (when set) passes while the login is still pending. With
// sleepFirst it waits one interval before the first poll, as a client that
// has just shown the code should.
func (a *app) pollLogin(ctx context.Context, c *client.Client, handle string, interval time.Duration,
	expires, give time.Time, sleepFirst bool,
) (wire.DevicePollReply, error) {
	first := true
	for {
		if !first || sleepFirst {
			pause := interval
			if !give.IsZero() {
				pause = min(pause, max(give.Sub(a.now()), 0))
			}
			if err := a.sleep(ctx, pause); err != nil {
				return wire.DevicePollReply{}, err
			}
		}
		first = false
		if !expires.IsZero() && !a.now().Before(expires) {
			return wire.DevicePollReply{}, errLoginExpired
		}
		reply, err := c.DevicePoll(ctx, wire.DevicePollRequest{Handle: handle})
		switch {
		case wire.IsCode(err, wire.CodeUnknownHandle):
			return wire.DevicePollReply{}, errLoginExpired
		case wire.IsCode(err, wire.CodeNotAllowed):
			return wire.DevicePollReply{}, errLoginDenied
		case err != nil:
			return wire.DevicePollReply{}, err
		case reply.Status == wire.DeviceStatusOK:
			return reply, nil
		}
		if !give.IsZero() && !a.now().Before(give) {
			return wire.DevicePollReply{}, errNotApproved
		}
	}
}

// logout implements `peerbus logout`: revoke the stored login on the broker
// that issued it, then forget it locally even when the revoke failed.
//
// Logout is about the login in credentials.json and nothing else. The token
// it revokes is the one it forgets, on the broker stored next to it, whatever
// PEERBUS_URL and PEERBUS_TOKEN say. A token in PEERBUS_TOKEN is
// configuration somebody else put there, possibly shared: it is neither
// revoked nor can it be forgotten here, and the command says so.
func (a *app) logout(ctx context.Context, args []string) error {
	fs := a.commandFlags("logout")
	if err := parse(fs, args); err != nil {
		return err
	}
	// Resolve is not used: it would hand back the environment's token and
	// address, and a problem with another value (a short HMAC secret) must
	// not keep anyone from logging out.
	dir, err := ConfigDir(a.getenv)
	if err != nil {
		return err
	}
	creds, err := LoadCredentials(dir)
	if err != nil {
		return err
	}
	envToken := a.getenv(EnvToken) != ""
	if creds.Token == "" {
		if envToken {
			_, _ = fmt.Fprintf(a.stdout(), "no stored login to forget; %s is set in the environment and was left alone: "+
				"it is not revoked, unset it to stop using it\n", EnvToken)
			return nil
		}
		_, _ = fmt.Fprintln(a.stdout(), "not logged in")
		return nil
	}

	var revokeErr error
	if creds.URL != "" {
		revokeErr = client.New(creds.URL, creds.Token).Logout(ctx)
	} else {
		revokeErr = errors.New("the credentials file names no broker")
	}
	// Forget exactly the token this command dealt with: a login that another
	// command stored in the meantime stays.
	err = UpdateCredentials(ctx, dir, func(c *Credentials) error {
		if c.Token == creds.Token {
			c.Token, c.Login = "", ""
		}
		return nil
	})
	if err != nil {
		return updateFailure(err, "cannot update the credentials file")
	}
	if envToken {
		_, _ = fmt.Fprintf(a.stderr(), "note: %s is set in the environment and still in use: it was not revoked\n", EnvToken)
	}

	var we *wire.Error
	switch {
	case revokeErr == nil:
		_, _ = fmt.Fprintln(a.stdout(), "logged out")
		return nil
	case errors.As(revokeErr, &we) && we.Code == wire.CodeUnsupported:
		_, _ = fmt.Fprintf(a.stdout(), "logged out locally: %s\n", we.Message)
		return nil
	case wire.IsCode(revokeErr, wire.CodeUnauthorized):
		_, _ = fmt.Fprintln(a.stdout(), "logged out locally: the broker no longer accepted the token")
		return nil
	}
	return failWrap(revokeErr, "the token was removed here but the broker could not revoke it")
}

// hmac implements `peerbus hmac set|clear`.
func (a *app) hmac(ctx context.Context, args []string) error {
	fs := a.commandFlags("hmac")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "set" && fs.Arg(0) != "clear") {
		fs.Usage()
		return errSilentUsage
	}
	// Resolve is not used: a short secret already stored is what `hmac set`
	// is about to replace, so only an unusable config directory or a corrupt
	// file stops the command.
	dir, err := ConfigDir(a.getenv)
	if err != nil {
		return err
	}
	if _, err := LoadCredentials(dir); err != nil {
		return err
	}
	store := func(secret string) error {
		err := UpdateCredentials(ctx, dir, func(c *Credentials) error {
			c.HMACSecret = secret
			return nil
		})
		if err != nil {
			return updateFailure(err, "cannot update the credentials file")
		}
		return nil
	}

	if fs.Arg(0) == "clear" {
		if err := store(""); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(a.stdout(), "the HMAC secret was removed: messages are sent unsigned")
		return nil
	}
	secret, err := a.readSecret(ctx, maxSecretStdin)
	if err != nil {
		return err
	}
	if len(secret) < hmac.MinSecretLen {
		return usagef("the HMAC secret must be at least %d bytes (read %d from stdin)", hmac.MinSecretLen, len(secret))
	}
	if err := store(secret); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(a.stdout(), "the HMAC secret was stored: messages are signed with it")
	return nil
}
