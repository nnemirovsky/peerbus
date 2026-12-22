package broker

import (
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// configStaticTokens is a valid static-token list for the configuration
// tests.
const configStaticTokens = "alice:alice-static-token-0123456789abcdef,Bob:bob-static-token-0123456789abcdefgh"

// allEnv lists every variable LoadConfig reads.
var allEnv = []string{
	EnvLegacyTokens,
	EnvListen, EnvDB, EnvStaticTokens,
	EnvGitHubClientID, EnvGitHubAllowedOrgs, EnvGitHubAllowedUsers, EnvGitHubDeniedUsers,
	EnvGitHubOrgToken, EnvGitHubRecheck, EnvGitHubURL, EnvGitHubAPIURL, EnvStaticKeys, EnvRequireSigned,
	EnvTokenTTL, EnvRetention, EnvSessionTTL, EnvRateLimit, EnvRateWindow, EnvMaxMessageBytes,
	EnvWebhookAllow, EnvWebhookKey, EnvMCP, EnvMCPAllowedOrigins, EnvPublicURL, EnvOAuthCIMD,
	EnvOIDCIssuer, EnvOIDCClientID, EnvOIDCClientSecret, EnvOIDCScopes, EnvOIDCAuthParams,
	EnvOIDCLoginClaim, EnvOIDCGroupsClaim, EnvOIDCAllowedUsers, EnvOIDCDeniedUsers, EnvOIDCAllowedGroups,
	EnvOIDCAllowedDomains, EnvOIDCRequiredClaims, EnvOIDCRecheck, EnvOIDCKey,
}

// setEnv clears every variable LoadConfig reads, so the environment of the
// test run cannot leak in, and then sets the given ones.
func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, name := range allEnv {
		t.Setenv(name, "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	setEnv(t, map[string]string{EnvStaticTokens: configStaticTokens})
	cfg, err := LoadConfig(Config{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := Config{
		ListenAddr:      "127.0.0.1:47821",
		DBPath:          "peerbus.db",
		StaticTokens:    configStaticTokens,
		GitHubRecheck:   time.Hour,
		OIDCRecheck:     time.Hour,
		TokenTTL:        0,
		Retention:       720 * time.Hour,
		SessionTTL:      720 * time.Hour,
		RateLimit:       30,
		RateWindow:      10 * time.Minute,
		MaxMessageBytes: 262144,
		keepAlive:       20 * time.Second,
		sweepInterval:   10 * time.Minute,
		writeTimeout:    30 * time.Second,
		readTimeout:     30 * time.Second,
		pageBytes:       1 << 20,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("LoadConfig(Config{}) =\n%+v\nwant\n%+v", cfg, want)
	}
	if cfg.MaxMessageBytes != wire.DefaultMaxMessageBytes {
		t.Errorf("MaxMessageBytes = %d, want wire.DefaultMaxMessageBytes", cfg.MaxMessageBytes)
	}
	if name, err := cfg.Provider(); err != nil || name != identity.ProviderStatic {
		t.Errorf("Provider() = %q, %v, want static", name, err)
	}

	// A loaded configuration loads to itself.
	again, err := LoadConfig(cfg)
	if err != nil || !reflect.DeepEqual(again, cfg) {
		t.Errorf("LoadConfig(loaded) = %+v, %v, want the same configuration", again, err)
	}
}

func TestLoadConfig_Overrides(t *testing.T) {
	github := map[string]string{EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice"}
	static := map[string]string{EnvStaticTokens: configStaticTokens}

	tests := []struct {
		name  string
		base  map[string]string
		env   string
		value string
		get   func(Config) any
		want  any
	}{
		{"listen", static, EnvListen, "0.0.0.0:9000", func(c Config) any { return c.ListenAddr }, "0.0.0.0:9000"},
		{"db", static, EnvDB, "/var/lib/peerbus/bus.db", func(c Config) any { return c.DBPath }, "/var/lib/peerbus/bus.db"},
		{"static tokens", nil, EnvStaticTokens, configStaticTokens, func(c Config) any { return c.StaticTokens }, configStaticTokens},
		{
			"github client id",
			map[string]string{EnvGitHubAllowedOrgs: "example-org"},
			EnvGitHubClientID, "Iv1.other",
			func(c Config) any { return c.GitHubClientID }, "Iv1.other",
		},
		{
			"github allowed orgs", github, EnvGitHubAllowedOrgs, " example-org , Other-Org,, ",
			func(c Config) any { return c.GitHubAllowedOrgs },
			[]string{"example-org", "Other-Org"},
		},
		{
			"github allowed users", github, EnvGitHubAllowedUsers, "alice,bob",
			func(c Config) any { return c.GitHubAllowedUsers },
			[]string{"alice", "bob"},
		},
		{
			"github denied users", github, EnvGitHubDeniedUsers, "mallory",
			func(c Config) any { return c.GitHubDeniedUsers },
			[]string{"mallory"},
		},
		{"github org token", github, EnvGitHubOrgToken, "ghp_org-token", func(c Config) any { return c.GitHubOrgToken }, "ghp_org-token"},
		{"github recheck", github, EnvGitHubRecheck, "15m", func(c Config) any { return c.GitHubRecheck }, 15 * time.Minute},
		{"github url", github, EnvGitHubURL, "https://github.example", func(c Config) any { return c.GitHubURL }, "https://github.example"},
		{
			"github api url", github, EnvGitHubAPIURL, "https://github.example/api/v3",
			func(c Config) any { return c.GitHubAPIURL }, "https://github.example/api/v3",
		},
		{"token ttl", static, EnvTokenTTL, "36h", func(c Config) any { return c.TokenTTL }, 36 * time.Hour},
		{"token ttl zero", static, EnvTokenTTL, "0", func(c Config) any { return c.TokenTTL }, time.Duration(0)},
		{"retention", static, EnvRetention, "48h", func(c Config) any { return c.Retention }, 48 * time.Hour},
		{"session ttl", static, EnvSessionTTL, "90m", func(c Config) any { return c.SessionTTL }, 90 * time.Minute},
		{"rate limit", static, EnvRateLimit, "5", func(c Config) any { return c.RateLimit }, 5},
		{"rate limit off", static, EnvRateLimit, "0", func(c Config) any { return c.rateLimit() }, 0},
		{"rate window", static, EnvRateWindow, "30s", func(c Config) any { return c.RateWindow }, 30 * time.Second},
		{"max message bytes", static, EnvMaxMessageBytes, "4096", func(c Config) any { return c.MaxMessageBytes }, 4096},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, tc.base)
			t.Setenv(tc.env, tc.value)
			cfg, err := LoadConfig(Config{})
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if got := tc.get(cfg); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s=%q gave %#v, want %#v", tc.env, tc.value, got, tc.want)
			}
		})
	}
}

func TestLoadConfig_EnvOverridesStruct(t *testing.T) {
	base := Config{
		ListenAddr:         "127.0.0.1:1",
		DBPath:             "base.db",
		GitHubClientID:     "Iv1.base",
		GitHubAllowedUsers: []string{"alice"},
		GitHubDeniedUsers:  []string{"mallory"},
		TokenTTL:           time.Hour,
		Retention:          2 * time.Hour,
		RateLimit:          7,
		MaxMessageBytes:    2048,
		keepAlive:          50 * time.Millisecond,
	}

	t.Run("the struct stands where the environment is silent", func(t *testing.T) {
		setEnv(t, nil)
		cfg, err := LoadConfig(base)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		want := base
		want.GitHubRecheck = DefaultGitHubRecheck
		want.OIDCRecheck = DefaultOIDCRecheck
		want.SessionTTL = DefaultSessionTTL
		want.RateWindow = DefaultRateWindow
		want.sweepInterval = defaultSweepInterval
		want.writeTimeout = defaultWriteTimeout
		want.readTimeout = defaultReadTimeout
		want.pageBytes = defaultPageBytes
		if !reflect.DeepEqual(cfg, want) {
			t.Errorf("LoadConfig(base) =\n%+v\nwant\n%+v", cfg, want)
		}
		if name, err := cfg.Provider(); err != nil || name != identity.ProviderGitHub {
			t.Errorf("Provider() = %q, %v, want github", name, err)
		}
		wantPolicy := identity.Policy{AllowedUsers: []string{"alice"}, DeniedUsers: []string{"mallory"}}
		if got := cfg.Policy(); !reflect.DeepEqual(got, wantPolicy) {
			t.Errorf("Policy() = %+v, want %+v", got, wantPolicy)
		}
	})

	t.Run("a set variable wins", func(t *testing.T) {
		setEnv(t, map[string]string{
			EnvDB:                 "env.db",
			EnvGitHubAllowedUsers: "bob",
			EnvTokenTTL:           "0",
			EnvRateLimit:          "0",
		})
		cfg, err := LoadConfig(base)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.DBPath != "env.db" || !reflect.DeepEqual(cfg.GitHubAllowedUsers, []string{"bob"}) {
			t.Errorf("DBPath = %q, AllowedUsers = %v, want the values of the environment", cfg.DBPath, cfg.GitHubAllowedUsers)
		}
		if cfg.TokenTTL != 0 {
			t.Errorf("TokenTTL = %v, want 0 from the environment", cfg.TokenTTL)
		}
		if cfg.rateLimit() != 0 || cfg.RateLimit >= 0 {
			t.Errorf("RateLimit = %d, want the limit switched off", cfg.RateLimit)
		}
		if cfg.ListenAddr != base.ListenAddr || cfg.Retention != base.Retention {
			t.Errorf("ListenAddr = %q, Retention = %v, want the values of the struct", cfg.ListenAddr, cfg.Retention)
		}
	})
}

func TestLoadConfig_Errors(t *testing.T) {
	const shortToken = "short-token-123"
	static := EnvStaticTokens
	tests := []struct {
		name string
		env  map[string]string
		base Config
		want []string // parts of the error message
		not  []string // what the message must not hold
	}{
		{
			name: "no provider",
			want: []string{"no identity provider", EnvStaticTokens, EnvGitHubClientID},
		},
		{
			name: "both providers",
			env:  map[string]string{static: configStaticTokens, EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice"},
			want: []string{EnvStaticTokens, EnvGitHubClientID, "exactly one"},
		},
		{
			name: "both providers, one from the struct",
			env:  map[string]string{static: configStaticTokens},
			base: Config{GitHubClientID: "Iv1.client", GitHubAllowedUsers: []string{"alice"}},
			want: []string{"exactly one"},
		},
		{
			name: "legacy token list",
			env:  map[string]string{EnvLegacyTokens: "legacy-secret-1,legacy-secret-2"},
			want: []string{EnvLegacyTokens, EnvStaticTokens, "login:token"},
			not:  []string{"legacy-secret"},
		},
		{
			name: "legacy token list next to the new one",
			env:  map[string]string{EnvLegacyTokens: "t1,t2", static: configStaticTokens},
			want: []string{EnvLegacyTokens, EnvStaticTokens},
		},
		{
			name: "short static token",
			env:  map[string]string{static: "alice:" + shortToken},
			want: []string{EnvStaticTokens, "shorter than 32"},
			not:  []string{shortToken},
		},
		{
			name: "static entry without a login",
			env:  map[string]string{static: "alice-static-token-0123456789abcdef"},
			want: []string{EnvStaticTokens, "login:token"},
			not:  []string{"alice-static-token"},
		},
		{
			name: "github without an allowlist",
			env:  map[string]string{EnvGitHubClientID: "Iv1.client"},
			want: []string{EnvGitHubAllowedOrgs, EnvGitHubAllowedUsers, "allows nobody"},
		},
		{
			name: "github with only a deny list",
			env:  map[string]string{EnvGitHubClientID: "Iv1.client", EnvGitHubDeniedUsers: "mallory"},
			want: []string{"allows nobody"},
		},
		{
			name: "github with a name no login can have",
			env:  map[string]string{EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice,bad name"},
			want: []string{EnvGitHubAllowedUsers},
		},
		{
			name: "allowlist without a client id",
			env:  map[string]string{EnvGitHubAllowedOrgs: "example-org"},
			want: []string{"no identity provider"},
		},
		{name: "token ttl not a duration", env: map[string]string{static: configStaticTokens, EnvTokenTTL: "soon"}, want: []string{EnvTokenTTL}},
		{name: "token ttl without a unit", env: map[string]string{static: configStaticTokens, EnvTokenTTL: "30"}, want: []string{EnvTokenTTL}},
		{name: "token ttl negative", env: map[string]string{static: configStaticTokens, EnvTokenTTL: "-1h"}, want: []string{EnvTokenTTL, "negative"}},
		{name: "retention not a duration", env: map[string]string{static: configStaticTokens, EnvRetention: "30d"}, want: []string{EnvRetention}},
		{name: "retention zero", env: map[string]string{static: configStaticTokens, EnvRetention: "0"}, want: []string{EnvRetention, "positive"}},
		{name: "retention negative", env: map[string]string{static: configStaticTokens, EnvRetention: "-720h"}, want: []string{EnvRetention, "positive"}},
		{name: "session ttl not a duration", env: map[string]string{static: configStaticTokens, EnvSessionTTL: "x"}, want: []string{EnvSessionTTL}},
		{name: "session ttl zero", env: map[string]string{static: configStaticTokens, EnvSessionTTL: "0s"}, want: []string{EnvSessionTTL, "positive"}},
		{name: "rate window not a duration", env: map[string]string{static: configStaticTokens, EnvRateWindow: "ten"}, want: []string{EnvRateWindow}},
		{name: "rate window zero", env: map[string]string{static: configStaticTokens, EnvRateWindow: "0"}, want: []string{EnvRateWindow, "positive"}},
		{name: "recheck not a duration", env: map[string]string{static: configStaticTokens, EnvGitHubRecheck: "hourly"}, want: []string{EnvGitHubRecheck}},
		{name: "recheck zero", env: map[string]string{static: configStaticTokens, EnvGitHubRecheck: "0"}, want: []string{EnvGitHubRecheck, "positive"}},
		{name: "rate limit not a number", env: map[string]string{static: configStaticTokens, EnvRateLimit: "many"}, want: []string{EnvRateLimit}},
		{name: "rate limit negative", env: map[string]string{static: configStaticTokens, EnvRateLimit: "-1"}, want: []string{EnvRateLimit}},
		{name: "max message bytes not a number", env: map[string]string{static: configStaticTokens, EnvMaxMessageBytes: "1MB"}, want: []string{EnvMaxMessageBytes}},
		{name: "max message bytes zero", env: map[string]string{static: configStaticTokens, EnvMaxMessageBytes: "0"}, want: []string{EnvMaxMessageBytes}},
		{name: "max message bytes too large", env: map[string]string{static: configStaticTokens, EnvMaxMessageBytes: "67108865"}, want: []string{"message size limit"}},
		{
			name: "negative duration in the struct",
			env:  map[string]string{static: configStaticTokens},
			base: Config{Retention: -time.Hour},
			want: []string{"retention", "positive"},
		},
		{
			name: "negative token lifetime in the struct",
			env:  map[string]string{static: configStaticTokens},
			base: Config{TokenTTL: -time.Hour},
			want: []string{"token lifetime", "negative"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, tc.env)
			cfg, err := LoadConfig(tc.base)
			if err == nil {
				t.Fatalf("LoadConfig = %+v, want an error", cfg)
			}
			if !reflect.DeepEqual(cfg, Config{}) {
				t.Errorf("a failed LoadConfig returned a configuration: %+v", cfg)
			}
			if !strings.HasPrefix(err.Error(), "broker config: ") {
				t.Errorf("error %q does not start with \"broker config: \"", err)
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not mention %q", err, part)
				}
			}
			for _, part := range tc.not {
				if strings.Contains(err.Error(), part) {
					t.Errorf("error %q repeats %q", err, part)
				}
			}
		})
	}
}

func TestLoadConfig_LargestMessageSize(t *testing.T) {
	setEnv(t, map[string]string{EnvStaticTokens: configStaticTokens, EnvMaxMessageBytes: "67108864"})
	cfg, err := LoadConfig(Config{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.MaxMessageBytes != MaxMessageBytesLimit {
		t.Errorf("MaxMessageBytes = %d, want %d", cfg.MaxMessageBytes, MaxMessageBytesLimit)
	}
	if limit := wire.BodyLimit(cfg.MaxMessageBytes); limit <= cfg.MaxMessageBytes {
		t.Errorf("BodyLimit = %d: it overflowed", limit)
	}
}

func TestConfig_RateLimitInStruct(t *testing.T) {
	tests := []struct {
		name      string
		rateLimit int
		want      int // as the API reports it
	}{
		{"zero is not set", 0, DefaultRateLimit},
		{"a positive value stands", 3, 3},
		{"a negative value switches the limit off", -1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{RateLimit: tc.rateLimit}.withDefaults()
			if got := cfg.rateLimit(); got != tc.want {
				t.Errorf("rateLimit() = %d, want %d", got, tc.want)
			}
		})
	}
}

// authorizedKey returns a fresh ed25519 public key in authorized_keys form.
func authorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestLoadConfig_StaticKeys(t *testing.T) {
	key := authorizedKey(t)
	t.Run("a valid list", func(t *testing.T) {
		list := "alice=" + key + " laptop;Bob=" + key + " a=b"
		setEnv(t, map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: list})
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.StaticKeys != list {
			t.Errorf("StaticKeys = %q, want %q", cfg.StaticKeys, list)
		}
	})
	t.Run("the struct is the base", func(t *testing.T) {
		setEnv(t, map[string]string{EnvStaticTokens: configStaticTokens})
		cfg, err := LoadConfig(Config{StaticKeys: "alice=" + key})
		if err != nil || cfg.StaticKeys != "alice="+key {
			t.Errorf("LoadConfig = %q, %v, want the key of the struct", cfg.StaticKeys, err)
		}
	})
	tests := []struct {
		name string
		env  map[string]string
		want []string
		not  []string
	}{
		{
			name: "a github broker",
			env: map[string]string{
				EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice", EnvStaticKeys: "alice=" + key,
			},
			want: []string{EnvStaticKeys, "static provider"},
		},
		{
			name: "a login that has no token",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: "carol=" + key},
			want: []string{EnvStaticKeys, "carol", EnvStaticTokens},
		},
		{
			name: "an entry that is not a key",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: "alice=ssh-ed25519 nope"},
			want: []string{EnvStaticKeys, "entry 1"},
		},
		{
			name: "the token list in the keys variable",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: configStaticTokens},
			want: []string{EnvStaticKeys, "entry 1"},
		},
		{
			name: "the token list with a padded token in the keys variable",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: configStaticTokens + "="},
			want: []string{EnvStaticKeys, "entry 1"},
		},
		{
			name: "an entry without a login",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: key},
			want: []string{EnvStaticKeys},
		},
		{
			name: "key options",
			env:  map[string]string{EnvStaticTokens: configStaticTokens, EnvStaticKeys: `alice=command="x" ` + key},
			want: []string{EnvStaticKeys},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setEnv(t, tc.env)
			_, err := LoadConfig(Config{})
			if err == nil {
				t.Fatal("LoadConfig succeeded, want an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not hold %q", err, w)
				}
			}
			for _, part := range []string{"alice-static", "bob-static", "alice:"} {
				if strings.Contains(err.Error(), part) {
					t.Errorf("error repeats a part of a token entry (%q): %q", part, err)
				}
			}
		})
	}
}

func TestLoadConfig_RequireSigned(t *testing.T) {
	tests := []struct {
		value string
		base  bool
		want  bool
		err   bool
	}{
		{value: "", want: false},
		{value: "", base: true, want: true},
		{value: "1", want: true},
		{value: "true", want: true},
		{value: "TRUE", want: true},
		{value: "On", want: true},
		{value: "0", base: true, want: false},
		{value: "false", base: true, want: false},
		{value: "OFF", base: true, want: false},
		{value: "yes", err: true},
		{value: "2", err: true},
		{value: "enabled", err: true},
	}
	for _, tc := range tests {
		t.Run(tc.value, func(t *testing.T) {
			setEnv(t, map[string]string{EnvStaticTokens: configStaticTokens, EnvRequireSigned: tc.value})
			cfg, err := LoadConfig(Config{RequireSigned: tc.base})
			if tc.err {
				if err == nil || !strings.Contains(err.Error(), EnvRequireSigned) {
					t.Fatalf("LoadConfig = %v, want an error naming %s", err, EnvRequireSigned)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.RequireSigned != tc.want {
				t.Errorf("RequireSigned = %v, want %v", cfg.RequireSigned, tc.want)
			}
		})
	}
}

func TestLoadConfig_MCP(t *testing.T) {
	base := map[string]string{EnvStaticTokens: configStaticTokens}
	with := func(extra map[string]string) map[string]string {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		for k, v := range extra {
			env[k] = v
		}
		return env
	}

	setEnv(t, base)
	cfg, err := LoadConfig(Config{})
	if err != nil || cfg.DisableMCP || len(cfg.MCPAllowedOrigins) != 0 {
		t.Fatalf("default = %+v, %v: the remote MCP is on and takes no origin", cfg, err)
	}
	for value, disabled := range map[string]bool{"0": true, "off": true, "false": true, "1": false, "ON": false, "true": false} {
		setEnv(t, with(map[string]string{EnvMCP: value}))
		if cfg, err := LoadConfig(Config{}); err != nil || cfg.DisableMCP != disabled {
			t.Errorf("%s=%q: DisableMCP = %v, %v, want %v", EnvMCP, value, cfg.DisableMCP, err, disabled)
		}
	}
	// The variable overrides the struct, both ways.
	setEnv(t, with(map[string]string{EnvMCP: "1"}))
	if cfg, err := LoadConfig(Config{DisableMCP: true}); err != nil || cfg.DisableMCP {
		t.Errorf("%s=1 over a disabled struct: %v, %v", EnvMCP, cfg.DisableMCP, err)
	}
	setEnv(t, with(map[string]string{EnvMCP: "maybe"}))
	if _, err := LoadConfig(Config{}); err == nil || !strings.Contains(err.Error(), EnvMCP) {
		t.Errorf("a typo in %s: %v, want an error that names it", EnvMCP, err)
	}

	setEnv(t, with(map[string]string{EnvMCPAllowedOrigins: " https://app.example , ,https://tool.example"}))
	cfg, err = LoadConfig(Config{})
	if err != nil || !slices.Equal(cfg.MCPAllowedOrigins, []string{"https://app.example", "https://tool.example"}) {
		t.Errorf("origins = %v, %v", cfg.MCPAllowedOrigins, err)
	}
}
