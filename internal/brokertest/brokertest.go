// Package brokertest runs a real broker inside a test: the service of
// internal/broker over a SQLite file in a temporary directory, behind the
// HTTP server a production broker uses, on a loopback port.
//
// It is the one in-process broker of the tests outside internal/broker (the
// tests of that package have a helper of their own, because this package
// imports it). A test gets the address and a token and talks to the broker
// the way a client does:
//
//	b := brokertest.New(t)
//	c := client.Client{BaseURL: b.URL(), Token: b.Token("alice")}
//
// Without options the broker runs the static provider with the logins alice
// and bob. WithGitHub makes it run the GitHub provider against a fake
// GitHub, and WithOIDC the OIDC provider against a fake issuer. The clock of the broker is the test's: it stands still until the
// test moves it with Advance. The keep-alive and sweep intervals are short,
// so a test that waits for one does not wait long.
package brokertest

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

const (
	// DefaultKeepAlive is the keep-alive interval of the event streams of a
	// test broker, unless WithKeepAlive sets another.
	DefaultKeepAlive = 100 * time.Millisecond
	// DefaultSweepInterval is the time between two retention sweeps of a
	// test broker, unless WithSweepInterval sets another.
	DefaultSweepInterval = 100 * time.Millisecond
	// loginTimeout bounds the device-flow login Token runs for a login of
	// the fake GitHub.
	loginTimeout = 30 * time.Second
	// requestTimeout bounds one API call a helper of the test broker makes
	// as a login (SetWebhook, ClearWebhook).
	requestTimeout = 30 * time.Second
)

// options is what the options of New fill in.
type options struct {
	logins        []string
	policy        *identity.Policy
	config        broker.Config
	keepAlive     time.Duration
	sweepInterval time.Duration
	pageBytes     int
	hookBackoff   time.Duration
	oauth         bool
	service       []broker.Option
	oidc          *oidcOptions
}

// oidcOptions is what WithOIDC fills in.
type oidcOptions struct {
	policy   identity.OIDCPolicy
	fakeOpts []oidcfake.Option
}

// Option configures the broker New builds.
type Option func(*options)

// WithLogins makes the broker run the static provider with these logins.
// Without it, and without WithGitHub, the logins are alice and bob.
func WithLogins(logins ...string) Option {
	return func(o *options) { o.logins, o.policy = logins, nil }
}

// WithGitHub makes the broker run the GitHub provider against a fake GitHub
// (see GitHub), admitting by policy. A test adds its users to the fake.
func WithGitHub(policy identity.Policy) Option {
	return func(o *options) { o.policy, o.logins = &policy, nil }
}

// WithOIDC makes the broker run the OIDC provider against a fake issuer (see
// OIDC), admitting by policy. The issuer starts with the accounts "sub-alice"
// and "sub-bob", whose claims are preferred_username alice and bob, the
// groups eng and ops and a verified address at example.org. The re-check is
// on, and the refresh tokens are sealed with a key the harness builds (unless
// WithConfig sets one). With WithOAuth the broker has a public URL, so the
// issuer knows the callback of the browser login.
func WithOIDC(policy identity.OIDCPolicy, fakeOpts ...oidcfake.Option) Option {
	return func(o *options) {
		o.oidc = &oidcOptions{policy: policy, fakeOpts: fakeOpts}
		o.policy, o.logins = nil, nil
	}
}

// WithConfig edits the configuration of the broker before it is built: the
// limits, the lifetimes, the org token of the membership re-check. The
// listen address, the database path and the choice of the provider are the
// harness's and are ignored.
func WithConfig(edit func(*broker.Config)) Option {
	return func(o *options) { edit(&o.config) }
}

// WithStaticKeys gives the logins of a static broker SSH keys, as the
// PEERBUS_STATIC_KEYS list of a real one would (the service parses it the
// same way). It has no effect on a GitHub broker, which takes the keys of an
// account from the fake GitHub: a test adds them with GitHub().AddSigningKey.
func WithStaticKeys(byLogin map[string][]ssh.PublicKey) Option {
	return func(o *options) {
		var entries []string
		for login, list := range byLogin {
			for _, key := range list {
				entries = append(entries, login+"="+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))
			}
		}
		sort.Strings(entries)
		o.config.StaticKeys = strings.Join(entries, ";")
	}
}

// WithKeepAlive sets the keep-alive interval of the event streams.
func WithKeepAlive(d time.Duration) Option {
	return func(o *options) { o.keepAlive = d }
}

// WithSweepInterval sets the time between two retention sweeps.
func WithSweepInterval(d time.Duration) Option {
	return func(o *options) { o.sweepInterval = d }
}

// WithPageBytes sets the byte budget of one page of unread records, which is
// 1 MiB otherwise. A pull reply ends before the record that would take its
// payloads past the budget, with "more" set and at least one record in it,
// so a small budget lets a test see a page end early without megabytes of
// messages.
func WithPageBytes(n int) Option {
	return func(o *options) { o.pageBytes = n }
}

// WithDeliveryBackoff sets the fixed pause a webhook worker takes after a
// failed delivery, in place of the backoff that doubles from 1 second to 5
// minutes. A test that takes a webhook through many failures needs it.
func WithDeliveryBackoff(d time.Duration) Option {
	return func(o *options) { o.hookBackoff = d }
}

// WithOAuth turns the OAuth facade of the remote MCP on. The public URL is the
// address the broker listens on, which is taken before the service is built
// and is the same after a Restart.
func WithOAuth() Option {
	return func(o *options) { o.oauth = true }
}

// WithServiceOptions passes options to broker.NewService, after the ones the
// harness sets: a test injects what the service takes (a client metadata
// document fetcher that reaches a loopback server, for one).
func WithServiceOptions(opts ...broker.Option) Option {
	return func(o *options) { o.service = append(o.service, opts...) }
}

// logBuffer collects the log of the broker.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// Broker is a broker that runs inside a test. Its methods are safe for
// concurrent use. A method that cannot do its work fails the test.
type Broker struct {
	t     testing.TB
	opts  options
	store *store.Store
	// appender is the single audit writer. It outlives a Restart: a request
	// the old server still answers and the new server must not write the
	// chain side by side.
	appender *audit.Appender
	clock    *Clock
	log      *logBuffer
	gh       *githubfake.Server
	idp      *oidcfake.Server
	// addr is the address the broker listens on, the same after a Restart.
	addr string

	mu sync.Mutex
	// tokens holds the token of every static login, and the token of every
	// login Token signed in through the fake GitHub or the fake issuer.
	tokens map[string]string
	svc    *broker.Service
	// stop ends the server and the background work of svc and waits for
	// both. It is nil while the broker does not run.
	stop   func()
	closed bool
}

// New starts a broker and stops it when the test ends.
func New(t testing.TB, opts ...Option) *Broker {
	t.Helper()
	o := options{
		logins:        []string{"alice", "bob"},
		keepAlive:     DefaultKeepAlive,
		sweepInterval: DefaultSweepInterval,
	}
	for _, opt := range opts {
		opt(&o)
	}
	b := &Broker{
		t:      t,
		opts:   o,
		clock:  NewClock(),
		log:    &logBuffer{},
		tokens: make(map[string]string),
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "peerbus.db"), store.WithClock(b.clock.Now))
	if err != nil {
		t.Fatalf("brokertest: open the store: %v", err)
	}
	b.store = st
	b.appender = audit.NewAppender(st)
	t.Cleanup(b.Close)
	if o.policy != nil {
		b.gh = githubfake.New(t)
	} else if o.oidc == nil {
		for _, login := range o.logins {
			b.tokens[wire.NormalizeLogin(login)] = "brokertest-token-of-" + login + "-0123456789abcdef"
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.start()
	return b
}

// start builds a service over the store and serves it. The caller holds
// b.mu.
func (b *Broker) start() {
	b.t.Helper()
	logger := slog.New(slog.NewTextHandler(b.log, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var provider identity.Provider
	var staticSync store.StaticSync
	if b.opts.policy != nil {
		gh, err := identity.NewGitHub(identity.GitHubConfig{
			ClientID: githubfake.ClientID,
			BaseURL:  b.gh.URL(),
			APIURL:   b.gh.URL(),
			Policy:   *b.opts.policy,
			OrgToken: b.opts.config.GitHubOrgToken,
			Clock:    b.clock.Now,
			Logger:   logger,
		})
		if err != nil {
			b.t.Fatalf("brokertest: the github provider: %v", err)
		}
		provider = gh
	} else if b.opts.oidc == nil {
		static := identity.NewStatic(b.tokens)
		var err error
		if staticSync, err = b.store.SyncStaticTokens(static.Hashes()); err != nil {
			b.t.Fatalf("brokertest: sync the static tokens: %v", err)
		}
		provider = static
	}

	// The keys of a GitHub account come from the fake GitHub, through a cache
	// on the test's clock, so a broker of a test never reaches the real
	// GitHub. A static broker takes the default of the service, which reads
	// the configured keys.
	var resolver keys.Prober
	if b.opts.policy != nil {
		resolver = keys.NewCache(keys.CacheConfig{
			Source: &keys.GitHub{APIURL: b.gh.URL(), Token: b.opts.config.GitHubOrgToken, Logger: logger},
			TTL:    10 * time.Minute,
			Clock:  b.clock.Now,
		})
	}
	// The first start takes a free port; a restart takes the same one, so
	// the address a client holds stays good. The broker listens before it is
	// built: with the OAuth facade on, its public URL is that address.
	addr := b.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		b.t.Fatalf("brokertest: listen on %s: %v", addr, err)
	}
	b.addr = ln.Addr().String()

	cfg := b.opts.config
	if b.opts.oauth {
		cfg.PublicURL = "http://" + b.addr
	}
	if b.opts.oidc != nil {
		provider = b.buildOIDC(&cfg, logger)
	}
	svc, err := broker.NewService(cfg, b.store, provider, b.appender, append([]broker.Option{
		broker.WithClock(b.clock.Now), broker.WithLogger(logger),
		broker.WithKeepAlive(b.opts.keepAlive), broker.WithSweepInterval(b.opts.sweepInterval),
		broker.WithPageBytes(b.opts.pageBytes), broker.WithKeyResolver(resolver),
		broker.WithDeliveryBackoff(b.opts.hookBackoff),
	}, b.opts.service...)...)
	if err != nil {
		_ = ln.Close()
		b.t.Fatalf("brokertest: the service: %v", err)
	}
	svc.AuditStaticSync(staticSync)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := svc.Serve(ctx, ln); err != nil {
			b.t.Errorf("brokertest: serve: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		svc.RunBackground(ctx)
	}()
	b.svc = svc
	b.stop = func() {
		cancel()
		wg.Wait()
	}
}

// URL returns the base address of the broker's API, "http://host:port". It
// stays the same after a Restart.
func (b *Broker) URL() string { return "http://" + b.addr }

// Token returns a token of login that the broker accepts.
//
// For a static broker it is the configured token of the login. For a GitHub
// broker the first call signs the login in through the device flow of the
// fake GitHub, which must know the user, and later calls return the same
// token. For an OIDC broker it does the same through the device flow of the
// fake issuer, as the account "sub-<login>", which must exist there.
func (b *Broker) Token(login string) string {
	b.t.Helper()
	login = wire.NormalizeLogin(login)
	b.mu.Lock()
	defer b.mu.Unlock()
	if token, ok := b.tokens[login]; ok {
		return token
	}
	if b.gh == nil && b.idp == nil {
		b.t.Fatalf("brokertest: no static token for the login %q", login)
	}
	if b.stop == nil {
		b.t.Fatal("brokertest: Token after Close")
	}
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	start, err := b.svc.DeviceStart(ctx)
	if err != nil {
		b.t.Fatalf("brokertest: start the login of %q: %v", login, err)
	}
	if b.idp != nil {
		// The account of the login at the issuer is "sub-<login>".
		b.idp.ApproveDevice(start.UserCode, "sub-"+login)
	} else {
		b.gh.Approve(start.UserCode, login)
	}
	reply, err := b.svc.DevicePoll(ctx, wire.DevicePollRequest{Handle: start.Handle})
	if err != nil {
		b.t.Fatalf("brokertest: the login of %q: %v", login, err)
	}
	if reply.Status != wire.DeviceStatusOK || reply.Token == "" {
		b.t.Fatalf("brokertest: the login of %q: status %q", login, reply.Status)
	}
	b.tokens[login] = reply.Token
	return reply.Token
}

// Store returns the store of the broker, for a test that prepares or checks
// state behind the API. It stays the same after a Restart.
func (b *Broker) Store() *store.Store { return b.store }

// GitHub returns the fake GitHub of a broker built with WithGitHub, and nil
// for a static one.
func (b *Broker) GitHub() *githubfake.Server { return b.gh }

// Service returns the service that runs now, for a test that calls an
// operation without HTTP or runs a sweep or a membership re-check by hand. A
// Restart replaces it.
func (b *Broker) Service() *broker.Service {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.svc
}

// Now returns the time on the broker's clock.
func (b *Broker) Now() time.Time { return b.clock.Now() }

// Advance moves the broker's clock forward by d. Nothing else moves it.
func (b *Broker) Advance(d time.Duration) { b.clock.Advance(d) }

// Logs returns everything the broker has logged, at every level.
func (b *Broker) Logs() string { return b.log.String() }

// Restart stops the server and starts a new one over the same store, at the
// same address: what a client sees when the broker process is restarted.
// Every event stream ends, and whatever lives in memory only (the rate
// limits, the logins that were started and not completed) is gone.
func (b *Broker) Restart() {
	b.t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		b.t.Fatal("brokertest: Restart after Close")
	}
	b.stop()
	b.start()
}

// Close stops the broker and closes its store. New arranges for it to run
// when the test ends; calling it earlier, or twice, is fine.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	if b.stop != nil {
		b.stop()
		b.stop = nil
	}
	_ = b.store.Close()
}

// oidcKey is the key the harness seals the refresh tokens of an OIDC broker
// with unless the configuration sets one: 32 bytes the harness builds.
func oidcKey() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
}

// buildOIDC makes the OIDC provider over the fake issuer, which the first
// start creates (after the broker's address is known, so that the issuer can
// have the callback of the browser login registered) and a restart keeps.
func (b *Broker) buildOIDC(cfg *broker.Config, logger *slog.Logger) identity.Provider {
	b.t.Helper()
	redirect := cfg.OIDCRedirectURL()
	if b.idp == nil {
		opts := []oidcfake.Option{oidcfake.WithClock(b.clock.Now)}
		if redirect != "" {
			opts = append(opts, oidcfake.WithRedirectURI(redirect))
		}
		b.idp = oidcfake.New(b.t, append(opts, b.opts.oidc.fakeOpts...)...)
		for _, name := range []string{"alice", "bob"} {
			b.idp.AddUser("sub-"+name, oidcfake.Claims{
				"preferred_username": name,
				"groups":             []string{"eng", "ops"},
				"email":              name + "@example.org",
				"email_verified":     true,
			})
		}
	}
	if cfg.OIDCKey == "" {
		cfg.OIDCKey = oidcKey()
	}
	cfg.OIDCIssuer = b.idp.URL()
	provider, err := identity.NewOIDC(context.Background(), identity.OIDCConfig{
		Issuer:       b.idp.URL(),
		ClientID:     b.idp.ClientID(),
		ClientSecret: b.idp.ClientSecret(),
		Scopes:       []string{"profile", "email"},
		Policy:       b.opts.oidc.policy,
		RedirectURL:  redirect,
		Recheck:      cfg.OIDCRecheckOn(),
		Clock:        b.clock.Now,
		Logger:       logger,
	})
	if err != nil {
		b.t.Fatalf("brokertest: the oidc provider: %v", err)
	}
	return provider
}

// OIDC returns the fake issuer of a broker built with WithOIDC, and nil for
// any other. A test adds accounts to it and approves device codes.
func (b *Broker) OIDC() *oidcfake.Server { return b.idp }
