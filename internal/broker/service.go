// Package broker is the peerbus broker: one transport-independent Service
// with a method per operation of the API, and the HTTP layer in front of it.
//
// The broker is a managed, long-lived process. It owns the store, the one
// identity provider and the single audit writer. A Service method takes an
// authenticated Caller and a typed request from internal/wire; the HTTP
// layer (http.go) only decodes, authenticates, calls and encodes, so every
// transport that is added later runs the same code.
package broker

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Service is the broker API. It has one method per operation; each takes
// typed values and knows nothing about HTTP. What does is the api type
// (http.go), which Handler returns and Serve runs.
//
// A method that fails returns a *wire.Error when the caller can do something
// about it (the code says what). Any other error is a failure of the broker
// itself: a transport logs it and answers with the code "internal".
//
// A Service is safe for concurrent use.
type Service struct {
	store    *store.Store
	provider identity.Provider
	// audit is the single audit writer of the broker. The hash chain is only
	// well defined under one writer, so nothing else appends audit rows. A
	// nil appender switches the audit log off.
	audit *audit.Appender
	cfg   Config
	now   func() time.Time
	log   *slog.Logger
	// keys finds the SSH keys of a login: a cache over GitHub on a GitHub
	// broker, the configured list on a static one. It tells whether a
	// lookup would ask the key source, which the lookup budget charges.
	keys keys.Prober

	// deviceStarts limits how many device-flow logins are started, over all
	// callers.
	deviceStarts *bucket
	// registrations limits POST /oauth/register, over all callers.
	registrations *bucket
	// authorizes limits the pending authorizations GET /oauth/authorize
	// creates, over all callers.
	authorizes *bucket
	// pasteFailures limits the failed token pastes of the authorize page,
	// over all callers.
	pasteFailures *bucket
	// tokenFailures limits the failed requests to POST /oauth/token, over
	// all callers. A success refunds its token.
	tokenFailures *bucket
	// revocations limits POST /oauth/revoke, over all callers.
	revocations *bucket
	// maxGrants is the number of live grants a login keeps.
	maxGrants int
	// pending holds the authorizations that wait for a sign-in.
	pending pendingMap
	// browsers holds the browser logins of the CLI, and upstream the sign-ins
	// at the issuer they and the facade's pages send the browser to.
	browsers browserMap
	upstream upstreamMap
	// upstreamStarts limits the sign-ins at the issuer the broker starts,
	// over all callers.
	upstreamStarts *bucket
	// maxClients is the cap of the clients registered by DCR.
	maxClients int
	// cimd is the client metadata document machinery of the OAuth facade.
	cimd cimdClients
	// sends limits how many messages a peer posts to a log.
	sends *rateLimiter
	// keyLookups is the lookup budget of each login (keyLookupBudget).
	keyLookups *rateLimiter
	// hub holds the push sinks of the attached sessions: event streams and
	// active webhooks.
	hub *hub
	// webhooks is the webhook machinery of the broker: the allowlist, the key
	// that seals URLs and secrets, the guarded HTTP client and the limits on
	// setting and testing a webhook.
	webhooks webhooks
	// deliver is the timing of the webhook workers.
	deliver deliverTiming
	// holders orders the work of the callers against a login changing hands:
	// see hold, which takes it shared, and admit, which takes it alone.
	holders sync.RWMutex
	// hooks lets a test of this package watch an event stream from inside.
	hooks streamHooks
	// oidc is the state of an OIDC provider: the key that seals the stored
	// refresh tokens and the issuer. It is zero for any other provider.
	oidc oidcState
	// stallLimit is how long the re-check leaves a login whose refresh answer
	// was lost stalled before it revokes the login (recheck_stalled). Tests
	// shorten it.
	stallLimit time.Duration
}

// Option configures a Service at NewService.
type Option func(*Service)

// WithClock replaces the clock of the service. Tests inject one to control
// token lifetimes and rate limits. The store has its own clock option.
func WithClock(now func() time.Time) Option {
	return func(s *Service) { s.now = now }
}

// WithLogger sets where the service writes its log lines. Without it nothing
// is logged. No log line holds a token.
func WithLogger(log *slog.Logger) Option {
	return func(s *Service) { s.log = log }
}

// WithKeepAlive sets the time between two keep-alive pings on an event
// stream, which is 20 seconds otherwise. A test that waits for something a
// keep-alive does shortens it. A value that is not positive changes nothing.
func WithKeepAlive(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.cfg.keepAlive = d
		}
	}
}

// WithSweepInterval sets the time between two retention sweeps of
// RunBackground, which is 10 minutes otherwise. A value that is not positive
// changes nothing.
func WithSweepInterval(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.cfg.sweepInterval = d
		}
	}
}

// WithPageBytes sets the byte budget of one page of unread records, which is
// 1 MiB otherwise: a pull reply, and one read of an event stream from the
// store, end before the record that would take them past it. A test that
// wants a page to end early without megabytes of messages lowers it. A value
// that is not positive changes nothing.
func WithPageBytes(n int) Option {
	return func(s *Service) {
		if n > 0 {
			s.cfg.pageBytes = n
		}
	}
}

// WithKeyResolver replaces the resolver of the SSH keys of a login, which is
// otherwise built from the configuration and the provider: a keys.Cache over
// keys.GitHub on a GitHub broker, keys.Static on a static one. Tests inject
// one to keep the broker away from the real GitHub. A nil resolver changes
// nothing.
func WithKeyResolver(r keys.Prober) Option {
	return func(s *Service) {
		if r != nil {
			s.keys = r
		}
	}
}

// WithWebhookResolver replaces the resolver the webhook client looks host
// names up with, which is the system resolver otherwise. Tests inject one so a
// name resolves to an address of their choosing. A nil resolver changes
// nothing.
func WithWebhookResolver(r webhook.Resolver) Option {
	return func(s *Service) {
		if r != nil {
			s.webhooks.resolver = r
		}
	}
}

// WithDeliveryBackoff makes a webhook worker wait d, a fixed pause, after
// every failed delivery, in place of the doubling backoff with full jitter
// (1 second up to 5 minutes). A test that drives a webhook through many
// failures uses it to keep them quick. A value that is not positive changes
// nothing.
func WithDeliveryBackoff(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.deliver.jitter = func(time.Duration) time.Duration { return d }
		}
	}
}

// WithCIMDClient replaces the client that fetches client metadata documents,
// which is otherwise a webhook.Client that dials public addresses only (with
// the resolver of WithWebhookResolver). Tests inject one that reaches a
// loopback document server. A nil client changes nothing.
func WithCIMDClient(f DocumentFetcher) Option {
	return func(s *Service) {
		if f != nil {
			s.cimd.fetcher = f
		}
	}
}

// brokerKeyTTL is how long the broker serves an answer with keys: shorter than
// a client's, so a key removed from GitHub stops verifying sooner.
const brokerKeyTTL = 10 * time.Minute

// defaultKeyResolver builds the resolver for the provider of s. A provider
// with another name has no key source, and the resolver is then nil.
func (s *Service) defaultKeyResolver() (keys.Prober, error) {
	switch s.provider.Name() {
	case identity.ProviderStatic, identity.ProviderOIDC:
		// An OIDC broker has no login list to compare the keys with; they are
		// the broker's own source of sig_check, and no client takes them.
		static, err := keys.ParseStatic(s.cfg.StaticKeys)
		if err != nil {
			return nil, fmt.Errorf("broker: %s: %w", EnvStaticKeys, err)
		}
		return static, nil
	case identity.ProviderGitHub:
		apiURL := strings.TrimRight(s.cfg.GitHubAPIURL, "/")
		if apiURL == "" {
			apiURL = keys.DefaultGitHubAPIURL
		}
		return keys.NewCache(keys.CacheConfig{
			Source: &keys.GitHub{APIURL: apiURL, Token: s.cfg.GitHubOrgToken, Logger: s.log},
			TTL:    brokerKeyTTL,
			Clock:  s.now,
		}), nil
	}
	return nil, nil
}

// KeyResolver returns the resolver the broker finds the SSH keys of a login
// with. It is nil for a provider that has no key source.
func (s *Service) KeyResolver() keys.Prober { return s.keys }

// NewService returns the broker API over st, with provider as the one
// identity provider. appender is the single audit writer of this broker; nil
// switches the audit log off. Fields of cfg that are not set take their
// defaults.
func NewService(cfg Config, st *store.Store, provider identity.Provider, appender *audit.Appender, opts ...Option) (*Service, error) {
	if st == nil {
		return nil, errors.New("broker: a store is required")
	}
	if provider == nil {
		return nil, errors.New("broker: an identity provider is required")
	}
	cfg = cfg.withDefaults()
	if err := cfg.checkLimits(); err != nil {
		return nil, err
	}
	cfg, err := cfg.withPublicURL()
	if err != nil {
		return nil, err
	}
	policy, key, err := cfg.webhookSetup()
	if err != nil {
		return nil, err
	}
	s := &Service{
		store:    st,
		provider: provider,
		audit:    appender,
		cfg:      cfg,
		now:      time.Now,
		log:      slog.New(slog.DiscardHandler),
		deliver:  defaultDeliverTiming(),

		stallLimit: StallLimit,

		maxClients: maxDCRClients,
		maxGrants:  maxGrantsPerLogin,
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.oidc, err = newOIDCState(cfg, provider); err != nil {
		return nil, err
	}
	if s.keys == nil {
		r, err := s.defaultKeyResolver()
		if err != nil {
			return nil, err
		}
		s.keys = r
	}
	s.deviceStarts = newBucket(deviceStartLimit, deviceStartWindow, s.now())
	s.upstreamStarts = newBucket(upstreamStartLimit, upstreamStartWindow, s.now())
	s.registrations = newBucket(registerLimit, registerWindow, s.now())
	s.authorizes = newBucket(authorizeLimit, authorizeWindow, s.now())
	s.pasteFailures = newBucket(pasteBrokerLimit, pasteBrokerWindow, s.now())
	s.tokenFailures = newBucket(tokenFailureLimit, tokenFailureWindow, s.now())
	s.revocations = newBucket(revokeLimit, revokeWindow, s.now())
	s.cimd.init(s.now(), s.webhooks.resolver)
	s.sends = newRateLimiter(s.cfg.rateLimit(), s.cfg.RateWindow, s.now)
	s.keyLookups = newRateLimiter(keyLookupBudget, keyLookupWindow, s.now)
	s.hub = newHub(st, s.log)
	s.hub.spawn = s.runDeliverer
	s.webhooks.init(policy, key, s.now)
	if err := s.loadWebhooks(); err != nil {
		return nil, err
	}
	return s, nil
}

// Shutdown ends every event stream, so the HTTP server that carries them can
// stop. A stream that is ended this way gets no closing event: its client
// sees the stream end and attaches again, to this broker or to the next one.
//
// Shutdown is final. A stream that asks to attach afterwards is refused, and
// every other operation keeps working until the store is closed.
func (s *Service) Shutdown() {
	s.hub.shutdown()
}

// Caller is an authenticated caller of the API: the result of Authenticate.
type Caller struct {
	// Login is the lowercase login of the caller's identity.
	Login string
	// TokenHash is the hash of the token the caller presented.
	TokenHash string
	// Grant is the id of the OAuth grant behind the token, "" for a login
	// token. A grant's webhook owner has a TokenHash of "oauth:<Grant>".
	Grant string
}

// Info describes the broker to a client that has no token yet.
func (s *Service) Info() wire.InfoReply {
	_, deviceFlow := identity.DeviceFlowOf(s.provider)
	_, browserLogin := identity.CodeFlowOf(s.provider)
	return wire.InfoReply{
		ProtocolVersion: wire.ProtocolVersion,
		BrokerVersion:   version.Version,
		Auth: wire.InfoAuth{
			Provider:     s.provider.Name(),
			DeviceFlow:   deviceFlow,
			BrowserLogin: browserLogin,
		},
		Signing: wire.InfoSigning{
			Algorithms:    []string{wire.AlgHMAC, wire.AlgSSHSig},
			RequireSigned: s.cfg.RequireSigned,
		},
		Limits: wire.InfoLimits{
			MaxMessageBytes:   s.cfg.MaxMessageBytes,
			RateLimit:         s.cfg.rateLimit(),
			RateWindowSeconds: int64(s.cfg.RateWindow / time.Second),
		},
		RetentionSeconds:  int64(s.cfg.Retention / time.Second),
		SessionTTLSeconds: int64(s.cfg.SessionTTL / time.Second),
		KeepaliveSeconds:  ceilSeconds(s.cfg.keepAlive),
	}
}

// ceilSeconds returns d in whole seconds, rounded up.
func ceilSeconds(d time.Duration) int {
	return int(math.Ceil(d.Seconds()))
}
