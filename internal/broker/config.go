package broker

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/seal"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The environment variables of the broker. A variable that is set and not
// empty overrides the matching Config field.
const (
	EnvListen             = "PEERBUS_LISTEN"
	EnvDB                 = "PEERBUS_DB"
	EnvStaticTokens       = "PEERBUS_STATIC_TOKENS"
	EnvGitHubClientID     = "PEERBUS_GITHUB_CLIENT_ID"
	EnvGitHubAllowedOrgs  = "PEERBUS_GITHUB_ALLOWED_ORGS"
	EnvGitHubAllowedUsers = "PEERBUS_GITHUB_ALLOWED_USERS"
	EnvGitHubDeniedUsers  = "PEERBUS_GITHUB_DENIED_USERS"
	EnvGitHubOrgToken     = "PEERBUS_GITHUB_ORG_TOKEN"
	EnvStaticKeys         = "PEERBUS_STATIC_KEYS"
	EnvRequireSigned      = "PEERBUS_REQUIRE_SIGNED"
	EnvGitHubRecheck      = "PEERBUS_GITHUB_RECHECK"
	EnvGitHubURL          = "PEERBUS_GITHUB_URL"
	EnvGitHubAPIURL       = "PEERBUS_GITHUB_API_URL"
	EnvTokenTTL           = "PEERBUS_TOKEN_TTL"
	EnvRetention          = "PEERBUS_RETENTION"
	EnvSessionTTL         = "PEERBUS_SESSION_TTL"
	EnvRateLimit          = "PEERBUS_RATE_LIMIT"
	EnvRateWindow         = "PEERBUS_RATE_WINDOW"
	EnvMaxMessageBytes    = "PEERBUS_MAX_MESSAGE_BYTES"
	EnvWebhookAllow       = "PEERBUS_WEBHOOK_ALLOW"
	EnvWebhookKey         = "PEERBUS_WEBHOOK_KEY"
	EnvMCP                = "PEERBUS_MCP"
	EnvMCPAllowedOrigins  = "PEERBUS_MCP_ALLOWED_ORIGINS"
	EnvPublicURL          = "PEERBUS_PUBLIC_URL"
	EnvOAuthCIMD          = "PEERBUS_OAUTH_CIMD"
)

// EnvLegacyTokens is the v1 name of the static-token list. A broker that
// finds it set refuses to start and names EnvStaticTokens, because the v2
// list has another format (login:token) and silently ignoring the old one
// would start a broker nobody can log in to.
const EnvLegacyTokens = "PEERBUS_TOKENS"

// The defaults of the configuration.
const (
	// DefaultListenAddr binds to loopback: an operator who wants the broker
	// reachable from other hosts sets PEERBUS_LISTEN explicitly.
	DefaultListenAddr    = "127.0.0.1:47821"
	DefaultDBPath        = "peerbus.db"
	DefaultGitHubRecheck = time.Hour
	DefaultRetention     = 720 * time.Hour
	DefaultSessionTTL    = 720 * time.Hour
	DefaultRateLimit     = 30
	DefaultRateWindow    = 10 * time.Minute
)

// MaxMessageBytesLimit is the largest payload limit a broker accepts in its
// configuration. It keeps wire.BodyLimit, six times the payload limit, far
// from the range of an int.
const MaxMessageBytesLimit = wire.MaxMessageBytesLimit

const (
	// defaultKeepAlive is the time between two keep-alive pings on an event
	// stream.
	defaultKeepAlive = 20 * time.Second
	// defaultSweepInterval is the time between two retention sweeps.
	defaultSweepInterval = 10 * time.Minute
	// defaultWriteTimeout is how long one write to an event stream may take
	// before the broker gives the client up, and the least time a client has
	// to take an ordinary reply.
	defaultWriteTimeout = 30 * time.Second
	// defaultReadTimeout is the least time a client has to send the body of
	// a request.
	defaultReadTimeout = 30 * time.Second
	// defaultPageBytes is the byte budget of one page of unread records: a
	// pull reply, or one read of an event stream from the store. The payload
	// limit is the largest record, so the default is a few of the largest
	// records, or hundreds of ordinary ones.
	defaultPageBytes = 1 << 20
)

// Config is the configuration of a broker.
//
// Precedence is "env overrides struct": LoadConfig starts from a base Config
// and replaces a field with its PEERBUS_* variable when that variable is set
// and not empty. A field left at its zero value takes the default, so the
// zero Config is a valid base.
type Config struct {
	// ListenAddr is the address the HTTP server binds (host:port).
	ListenAddr string
	// DBPath is the path of the SQLite database.
	DBPath string

	// StaticTokens is the static-token list, "login:token,…". Setting it
	// selects the static provider. It holds secrets: never log it.
	StaticTokens string

	// StaticKeys is the list of SSH public keys of a static-provider broker,
	// "login=<type> <base64> [comment];…". Only a static broker takes it, and
	// every login in it must be in StaticTokens.
	StaticKeys string
	// RequireSigned makes the broker refuse a post without a broker-verified
	// SSH signature.
	RequireSigned bool

	// GitHubClientID is the client id of the OAuth app. Setting it selects
	// the GitHub provider.
	GitHubClientID string
	// GitHubAllowedOrgs, GitHubAllowedUsers and GitHubDeniedUsers are the
	// access policy of the GitHub provider.
	GitHubAllowedOrgs  []string
	GitHubAllowedUsers []string
	GitHubDeniedUsers  []string
	// GitHubOrgToken is the token of the scheduled membership re-check;
	// without it there is no re-check. It is a secret: never log it.
	GitHubOrgToken string
	// GitHubRecheck is the time between two membership re-checks.
	GitHubRecheck time.Duration
	// GitHubURL and GitHubAPIURL are the addresses of GitHub's web routes and
	// of its API. Empty means github.com.
	GitHubURL    string
	GitHubAPIURL string

	// TokenTTL is the lifetime of a login token the broker issues. Zero means
	// that such a token never expires.
	TokenTTL time.Duration
	// Retention is the age at which a message is pruned, and the time of
	// inactivity after which an empty topic without subscribers is deleted.
	Retention time.Duration
	// SessionTTL is the time of inactivity after which a session is deleted.
	SessionTTL time.Duration
	// RateLimit is the number of sends per session per log in one RateWindow.
	// Zero means DefaultRateLimit, because zero is "not set" in this struct;
	// a negative value switches the limit off. PEERBUS_RATE_LIMIT=0 switches
	// it off as well.
	RateLimit int
	// RateWindow is the window of RateLimit.
	RateWindow time.Duration
	// MaxMessageBytes is the limit on the size of a payload.
	MaxMessageBytes int

	// WebhookAllow is the list of webhook destinations the broker may POST
	// to: exact host names, "*.domain" patterns and CIDRs. Empty switches
	// webhooks off.
	WebhookAllow string
	// WebhookKey is the 32-byte base64 key that seals webhook URLs and
	// secrets at rest. It is required with WebhookAllow. It is a secret:
	// never log it.
	WebhookKey string

	// DisableMCP switches the remote MCP endpoint (wire.PathMCP) off. It is
	// on by default, so the zero Config serves it; PEERBUS_MCP=0 sets this.
	DisableMCP bool
	// MCPAllowedOrigins lists the Origin values the remote MCP accepts. A
	// request without an Origin header is always fine; with this list empty,
	// one that has an Origin is refused.
	MCPAllowedOrigins []string
	// PublicURL is the external base URL of the broker, which is its OAuth
	// issuer (<PublicURL>/mcp is the protected resource). Set, it turns the
	// OAuth facade of the remote MCP on, as long as the remote MCP is on:
	// see OAuthEnabled. LoadConfig and NewService refuse a value that
	// oauth.ValidPublicURL refuses and use it in its one form.
	PublicURL string
	// DisableOAuthCIMD makes the facade refuse client ids that are URLs
	// (client ID metadata documents) and say so in its metadata. The zero
	// value serves them; PEERBUS_OAUTH_CIMD=0 sets this.
	DisableOAuthCIMD bool

	// keepAlive, sweepInterval, writeTimeout, readTimeout and pageBytes are
	// knobs for tests, fixed in a real broker: the time between two
	// keep-alive pings on an event stream, the time between two retention
	// sweeps, how long one write to an event stream may take (and the base of
	// the time a client has to take a reply), the base of the time a client
	// has to send a request body, and the byte budget of a page of unread
	// records.
	keepAlive     time.Duration
	sweepInterval time.Duration
	writeTimeout  time.Duration
	readTimeout   time.Duration
	pageBytes     int
	// keyTimeout is the bound on the key lookup of one send; zero means
	// defaultKeyLookupTimeout.
	keyTimeout time.Duration
}

// LoadConfig returns the effective configuration: base, overridden by every
// PEERBUS_* variable that is set and not empty, with the defaults filled in.
//
// It fails on a value that cannot be used, and on a configuration that does
// not select exactly one identity provider. No error repeats a token.
func LoadConfig(base Config) (Config, error) {
	if os.Getenv(EnvLegacyTokens) != "" {
		return Config{}, fmt.Errorf("broker config: %s is the v1 token list and is no longer read: "+
			"set %s to a list of login:token entries instead", EnvLegacyTokens, EnvStaticTokens)
	}
	cfg := base
	loadText(&cfg)
	if err := loadRequireSigned(&cfg); err != nil {
		return Config{}, err
	}
	if err := loadMCP(&cfg); err != nil {
		return Config{}, err
	}
	if err := loadOAuth(&cfg); err != nil {
		return Config{}, err
	}
	if err := loadDurations(&cfg); err != nil {
		return Config{}, err
	}
	if err := loadNumbers(&cfg); err != nil {
		return Config{}, err
	}

	cfg = cfg.withDefaults()
	if err := cfg.checkLimits(); err != nil {
		return Config{}, err
	}
	cfg, err := cfg.withPublicURL()
	if err != nil {
		return Config{}, err
	}
	if err := cfg.checkProvider(); err != nil {
		return Config{}, err
	}
	if _, _, err := cfg.webhookSetup(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// loadText replaces the fields of c that hold text, and the lists, with
// their variables.
func loadText(c *Config) {
	for _, v := range []struct {
		env string
		dst *string
	}{
		{EnvListen, &c.ListenAddr},
		{EnvDB, &c.DBPath},
		{EnvStaticTokens, &c.StaticTokens},
		{EnvStaticKeys, &c.StaticKeys},
		{EnvGitHubClientID, &c.GitHubClientID},
		{EnvGitHubOrgToken, &c.GitHubOrgToken},
		{EnvGitHubURL, &c.GitHubURL},
		{EnvGitHubAPIURL, &c.GitHubAPIURL},
		{EnvWebhookAllow, &c.WebhookAllow},
		{EnvWebhookKey, &c.WebhookKey},
	} {
		if s := os.Getenv(v.env); s != "" {
			*v.dst = s
		}
	}
	for _, v := range []struct {
		env string
		dst *[]string
	}{
		{EnvGitHubAllowedOrgs, &c.GitHubAllowedOrgs},
		{EnvGitHubAllowedUsers, &c.GitHubAllowedUsers},
		{EnvGitHubDeniedUsers, &c.GitHubDeniedUsers},
		{EnvMCPAllowedOrigins, &c.MCPAllowedOrigins},
	} {
		if s := os.Getenv(v.env); s != "" {
			*v.dst = splitList(s)
		}
	}
}

// loadRequireSigned replaces the require-signed switch of c with its
// variable, when that is set and not empty.
func loadRequireSigned(c *Config) error {
	s := os.Getenv(EnvRequireSigned)
	if s == "" {
		return nil
	}
	on, err := ParseSwitch(s)
	if err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvRequireSigned, err)
	}
	c.RequireSigned = on
	return nil
}

// loadMCP replaces the remote MCP switch of c with its variable, when that is
// set and not empty.
func loadMCP(c *Config) error {
	s := os.Getenv(EnvMCP)
	if s == "" {
		return nil
	}
	on, err := ParseSwitch(s)
	if err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvMCP, err)
	}
	c.DisableMCP = !on
	return nil
}

// loadOAuth replaces the public URL and the client metadata document switch
// of c with their variables, when they are set and not empty.
func loadOAuth(c *Config) error {
	if s := os.Getenv(EnvPublicURL); s != "" {
		c.PublicURL = s
	}
	s := os.Getenv(EnvOAuthCIMD)
	if s == "" {
		return nil
	}
	on, err := ParseSwitch(s)
	if err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvOAuthCIMD, err)
	}
	c.DisableOAuthCIMD = !on
	return nil
}

// withPublicURL returns c with its public URL in its one form, or an error
// that names the variable (and not the value) when the URL cannot be used.
func (c Config) withPublicURL() (Config, error) {
	if c.PublicURL == "" {
		return c, nil
	}
	u, err := oauth.ValidPublicURL(c.PublicURL)
	if err != nil {
		return c, fmt.Errorf("broker config: %s: %w", EnvPublicURL, err)
	}
	c.PublicURL = u
	return c, nil
}

// OAuthEnabled reports whether the OAuth facade is on: the public URL is set
// and the remote MCP is on. The facade serves nothing else, so a public URL
// with the remote MCP off switches it off without an error.
func (c Config) OAuthEnabled() bool { return c.PublicURL != "" && !c.DisableMCP }

// OAuthOffReason says why the facade is off, and is empty when it is on.
func (c Config) OAuthOffReason() string {
	switch {
	case c.OAuthEnabled():
		return ""
	case c.PublicURL == "":
		return "no " + EnvPublicURL
	}
	return "the remote MCP is off (" + EnvMCP + ")"
}

// ParseSwitch parses an on/off value: 1, true or on, and 0, false or off, in
// any case. Any other value is an error, so a typo does not silently leave a
// safety switch off.
func ParseSwitch(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "on":
		return true, nil
	case "0", "false", "off":
		return false, nil
	}
	return false, errors.New("want 1, true or on, or 0, false or off")
}

// loadDurations replaces the durations of c with their variables. A duration has
// to be positive, except one that has a meaning at zero (zeroOK): a token
// lifetime of zero is a token that never expires.
func loadDurations(c *Config) error {
	for _, v := range []struct {
		env    string
		dst    *time.Duration
		zeroOK bool
	}{
		{EnvGitHubRecheck, &c.GitHubRecheck, false},
		{EnvTokenTTL, &c.TokenTTL, true},
		{EnvRetention, &c.Retention, false},
		{EnvSessionTTL, &c.SessionTTL, false},
		{EnvRateWindow, &c.RateWindow, false},
	} {
		s := os.Getenv(v.env)
		if s == "" {
			continue
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("broker config: %s: %w", v.env, err)
		}
		switch {
		case d < 0 && v.zeroOK:
			return fmt.Errorf("broker config: %s: the duration must not be negative", v.env)
		case d <= 0 && !v.zeroOK:
			return fmt.Errorf("broker config: %s: the duration must be positive", v.env)
		}
		*v.dst = d
	}
	return nil
}

// loadNumbers replaces the send limit and the message size limit of c with
// their variables.
func loadNumbers(c *Config) error {
	if s := os.Getenv(EnvRateLimit); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return fmt.Errorf("broker config: %s: want a whole number, 0 or more", EnvRateLimit)
		}
		if n == 0 {
			n = -1 // zero is "not set" in the struct
		}
		c.RateLimit = n
	}
	if s := os.Getenv(EnvMaxMessageBytes); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			return fmt.Errorf("broker config: %s: want a whole number above 0", EnvMaxMessageBytes)
		}
		c.MaxMessageBytes = n
	}
	return nil
}

// splitList splits a comma-separated list, trims the entries and drops the
// empty ones.
func splitList(s string) []string {
	var out []string
	for _, entry := range strings.Split(s, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// withDefaults returns c with every field that is not set at its default.
func (c Config) withDefaults() Config {
	if c.ListenAddr == "" {
		c.ListenAddr = DefaultListenAddr
	}
	if c.DBPath == "" {
		c.DBPath = DefaultDBPath
	}
	if c.GitHubRecheck == 0 {
		c.GitHubRecheck = DefaultGitHubRecheck
	}
	if c.Retention == 0 {
		c.Retention = DefaultRetention
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = DefaultSessionTTL
	}
	if c.RateLimit == 0 {
		c.RateLimit = DefaultRateLimit
	}
	if c.RateWindow == 0 {
		c.RateWindow = DefaultRateWindow
	}
	if c.MaxMessageBytes == 0 {
		c.MaxMessageBytes = wire.DefaultMaxMessageBytes
	}
	if c.keepAlive == 0 {
		c.keepAlive = defaultKeepAlive
	}
	if c.sweepInterval == 0 {
		c.sweepInterval = defaultSweepInterval
	}
	if c.writeTimeout == 0 {
		c.writeTimeout = defaultWriteTimeout
	}
	if c.readTimeout == 0 {
		c.readTimeout = defaultReadTimeout
	}
	if c.pageBytes == 0 {
		c.pageBytes = defaultPageBytes
	}
	return c
}

// checkLimits refuses the durations and sizes a broker cannot run with. It
// expects the defaults to be filled in.
func (c Config) checkLimits() error {
	if c.TokenTTL < 0 {
		return errors.New("broker config: the token lifetime is negative")
	}
	for _, v := range []struct {
		what string
		d    time.Duration
	}{
		{"the membership re-check interval", c.GitHubRecheck},
		{"the retention", c.Retention},
		{"the session lifetime", c.SessionTTL},
		{"the rate window", c.RateWindow},
		{"the keep-alive interval", c.keepAlive},
		{"the sweep interval", c.sweepInterval},
		{"the write timeout", c.writeTimeout},
		{"the read timeout of a request body", c.readTimeout},
	} {
		if v.d <= 0 {
			return fmt.Errorf("broker config: %s must be positive", v.what)
		}
	}
	if c.MaxMessageBytes <= 0 || c.MaxMessageBytes > MaxMessageBytesLimit {
		return fmt.Errorf("broker config: the message size limit must be between 1 and %d bytes", MaxMessageBytesLimit)
	}
	if c.pageBytes <= 0 {
		return errors.New("broker config: the byte budget of a page must be positive")
	}
	return nil
}

// webhookSetup parses the webhook allowlist and key of the configuration. An
// allowlist needs a key, because a webhook URL and secret are never stored in
// the clear. The policy of an empty list allows nothing; the key is nil
// without one. An error names the variable and never repeats a value.
func (c Config) webhookSetup() (*webhook.Policy, *seal.Key, error) {
	policy, err := webhook.ParsePolicy(c.WebhookAllow)
	if err != nil {
		return nil, nil, fmt.Errorf("broker config: %s: %w", EnvWebhookAllow, err)
	}
	if c.WebhookKey == "" {
		if strings.TrimSpace(c.WebhookAllow) != "" {
			return nil, nil, fmt.Errorf("broker config: %s needs %s, the key that seals webhook URLs and secrets",
				EnvWebhookAllow, EnvWebhookKey)
		}
		return policy, nil, nil
	}
	key, err := seal.ParseKey(c.WebhookKey)
	if err != nil {
		return nil, nil, fmt.Errorf("broker config: %s: %w", EnvWebhookKey, err)
	}
	return policy, key, nil
}

// checkProvider refuses a configuration that does not select exactly one
// identity provider, or whose provider cannot work.
func (c Config) checkProvider() error {
	name, err := c.Provider()
	if err != nil {
		return err
	}
	if name == identity.ProviderStatic {
		// The error of ParseStaticTokens names an entry by its position and
		// never repeats a part of it.
		tokens, err := identity.ParseStaticTokens(c.StaticTokens)
		if err != nil {
			return fmt.Errorf("broker config: %s: %w", EnvStaticTokens, err)
		}
		return c.checkStaticKeys(tokens)
	}
	if c.StaticKeys != "" {
		return fmt.Errorf("broker config: %s needs the static provider (%s); a GitHub broker takes the keys of an account from GitHub",
			EnvStaticKeys, EnvStaticTokens)
	}
	if err := c.Policy().Validate(); err != nil {
		return fmt.Errorf("broker config: the github access lists (%s, %s, %s): %w",
			EnvGitHubAllowedOrgs, EnvGitHubAllowedUsers, EnvGitHubDeniedUsers, err)
	}
	return nil
}

// checkStaticKeys validates the static key list against the logins of the
// static-token list. An error names an entry by its position, or by its login
// once the login is known to be valid; it never repeats a token.
func (c Config) checkStaticKeys(tokens map[string]string) error {
	static, err := keys.ParseStatic(c.StaticKeys)
	if err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvStaticKeys, err)
	}
	for _, login := range static.Logins() {
		if _, ok := tokens[login]; !ok {
			return fmt.Errorf("broker config: %s: the login %q is not in %s", EnvStaticKeys, login, EnvStaticTokens)
		}
	}
	return nil
}

// Provider returns the name of the identity provider the configuration
// selects: identity.ProviderStatic when the static-token list is set,
// identity.ProviderGitHub when the GitHub client id is set. Both or neither
// is an error.
func (c Config) Provider() (string, error) {
	static, github := c.StaticTokens != "", c.GitHubClientID != ""
	switch {
	case static && github:
		return "", fmt.Errorf("broker config: both %s and %s are set: a broker runs exactly one identity provider",
			EnvStaticTokens, EnvGitHubClientID)
	case static:
		return identity.ProviderStatic, nil
	case github:
		return identity.ProviderGitHub, nil
	default:
		return "", fmt.Errorf("broker config: no identity provider: set %s (a list of login:token entries) "+
			"or %s (the client id of a GitHub OAuth app)", EnvStaticTokens, EnvGitHubClientID)
	}
}

// Policy returns the access policy of the GitHub provider.
func (c Config) Policy() identity.Policy {
	return identity.Policy{
		AllowedOrgs:  c.GitHubAllowedOrgs,
		AllowedUsers: c.GitHubAllowedUsers,
		DeniedUsers:  c.GitHubDeniedUsers,
	}
}

// rateLimit returns the send limit as the API reports it: 0 when the limit
// is switched off.
func (c Config) rateLimit() int { return max(c.RateLimit, 0) }
