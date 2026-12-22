package broker

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/seal"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// engPolicy admits the group eng.
var engPolicy = identity.OIDCPolicy{AllowedGroups: []string{"eng"}}

// oidcEnvBase is the environment of a valid OIDC broker for the configuration
// tests.
func oidcEnvBase() map[string]string {
	return map[string]string{
		EnvOIDCIssuer:        "https://idp.example",
		EnvOIDCClientID:      "client-1",
		EnvOIDCAllowedGroups: "eng",
		EnvOIDCKey:           testOIDCKey(),
	}
}

// with returns a copy of env with the given members set.
func withEnv(env map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(env)+len(extra))
	for k, v := range env {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func TestLoadConfig_OIDCEveryVariable(t *testing.T) {
	setEnv(t, map[string]string{
		EnvOIDCIssuer:         "https://idp.example/realm/",
		EnvOIDCClientID:       "client-1",
		EnvOIDCClientSecret:   "client-secret-value",
		EnvOIDCScopes:         "profile, groups",
		EnvOIDCAuthParams:     "access_type=offline&hd=example.org",
		EnvOIDCLoginClaim:     "nickname",
		EnvOIDCGroupsClaim:    "roles",
		EnvOIDCAllowedUsers:   "alice,bob",
		EnvOIDCDeniedUsers:    "mallory",
		EnvOIDCAllowedGroups:  "eng, ops",
		EnvOIDCAllowedDomains: "example.org",
		EnvOIDCRequiredClaims: "tid=tenant-1,hd=example.org",
		EnvOIDCRecheck:        "30m",
		EnvOIDCKey:            testOIDCKey(),
		EnvStaticKeys:         "carol=" + authorizedKey(t),
	})
	cfg, err := LoadConfig(Config{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if name, err := cfg.Provider(); err != nil || name != identity.ProviderOIDC {
		t.Fatalf("Provider = %q, %v, want oidc", name, err)
	}
	policy := cfg.OIDCPolicy()
	if got := strings.Join(policy.AllowedUsers, ","); got != "alice,bob" {
		t.Errorf("allowed users = %q", got)
	}
	if got := strings.Join(policy.DeniedUsers, ","); got != "mallory" {
		t.Errorf("denied users = %q", got)
	}
	if got := strings.Join(policy.AllowedGroups, ","); got != "eng,ops" {
		t.Errorf("allowed groups = %q", got)
	}
	if got := strings.Join(policy.AllowedDomains, ","); got != "example.org" {
		t.Errorf("allowed domains = %q", got)
	}
	if len(policy.Required) != 2 || policy.Required["tid"] != "tenant-1" || policy.Required["hd"] != "example.org" {
		t.Errorf("required claims = %v", policy.Required)
	}
	if policy.LoginClaim != "nickname" || policy.GroupsClaim != "roles" {
		t.Errorf("claims = %q, %q", policy.LoginClaim, policy.GroupsClaim)
	}
	if got := strings.Join(cfg.OIDCScopes, ","); got != "profile,groups" {
		t.Errorf("scopes = %q", got)
	}
	if cfg.OIDCRecheck != 30*time.Minute || !cfg.OIDCRecheckOn() {
		t.Errorf("recheck = %v on=%v", cfg.OIDCRecheck, cfg.OIDCRecheckOn())
	}
	if cfg.OIDCClientSecret != "client-secret-value" || cfg.OIDCIssuer != "https://idp.example/realm/" {
		t.Errorf("secret or issuer not loaded")
	}
	values, err := cfg.OIDCAuthValues()
	if err != nil || values.Get("hd") != "example.org" || values.Get("access_type") != "offline" {
		t.Errorf("auth values = %v, %v", values, err)
	}
	if key, err := cfg.OIDCSealKey(); err != nil || key == nil {
		t.Errorf("seal key = %v, %v", key, err)
	}
}

func TestLoadConfig_OIDCDefaults(t *testing.T) {
	setEnv(t, oidcEnvBase())
	cfg, err := LoadConfig(Config{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := strings.Join(cfg.OIDCScopeList(), ","); got != "profile,email" {
		t.Errorf("scopes = %q, want profile,email", got)
	}
	if cfg.OIDCRecheck != time.Hour || !cfg.OIDCRecheckOn() {
		t.Errorf("recheck = %v on=%v, want 1h on", cfg.OIDCRecheck, cfg.OIDCRecheckOn())
	}
	if w := cfg.ProviderWarnings(); len(w) != 0 {
		t.Errorf("warnings = %v, want none", w)
	}
}

func TestLoadConfig_OIDCRefusals(t *testing.T) {
	secret := "client-secret-value"
	keyText := testOIDCKey()
	tests := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"no client id", withEnv(oidcEnvBase(), map[string]string{EnvOIDCClientID: ""}), []string{EnvOIDCClientID}},
		{"an issuer off https", withEnv(oidcEnvBase(), map[string]string{EnvOIDCIssuer: "http://idp.example"}), []string{EnvOIDCIssuer}},
		{"an issuer with a query", withEnv(oidcEnvBase(), map[string]string{EnvOIDCIssuer: "https://idp.example/?x=1"}), []string{EnvOIDCIssuer}},
		{"nobody allowed", withEnv(oidcEnvBase(), map[string]string{EnvOIDCAllowedGroups: ""}), []string{"allows nobody"}},
		{"a bad allowed user", withEnv(oidcEnvBase(), map[string]string{EnvOIDCAllowedUsers: "not a login"}), []string{"allowed user"}},
		{"a bad domain", withEnv(oidcEnvBase(), map[string]string{EnvOIDCAllowedDomains: "Example.ORG"}), []string{"domain"}},
		{"a bad scope", withEnv(oidcEnvBase(), map[string]string{EnvOIDCScopes: `a"b`}), []string{EnvOIDCScopes}},
		{"a reserved auth param", withEnv(oidcEnvBase(), map[string]string{EnvOIDCAuthParams: "state=x"}), []string{EnvOIDCAuthParams, "state"}},
		{"an auth param that does not parse", withEnv(oidcEnvBase(), map[string]string{EnvOIDCAuthParams: "a=%zz"}), []string{EnvOIDCAuthParams}},
		{"a pin without a value", withEnv(oidcEnvBase(), map[string]string{EnvOIDCRequiredClaims: "tid"}), []string{EnvOIDCRequiredClaims}},
		{"a claim pinned twice", withEnv(oidcEnvBase(), map[string]string{EnvOIDCRequiredClaims: "tid=a,tid=b"}), []string{"twice"}},
		{"email-local with two domains", withEnv(oidcEnvBase(), map[string]string{
			EnvOIDCLoginClaim: "email-local", EnvOIDCAllowedDomains: "a.example,b.example",
		}), []string{"exactly one allowed domain"}},
		{"a zero re-check", withEnv(oidcEnvBase(), map[string]string{EnvOIDCRecheck: "0s"}), []string{EnvOIDCRecheck, "positive"}},
		{"a re-check that is no duration", withEnv(oidcEnvBase(), map[string]string{EnvOIDCRecheck: "soon"}), []string{EnvOIDCRecheck}},
		{"the re-check off without a token lifetime", withEnv(oidcEnvBase(), map[string]string{EnvOIDCRecheck: "OFF"}), []string{EnvTokenTTL}},
		{"no key while the re-check is on", withEnv(oidcEnvBase(), map[string]string{EnvOIDCKey: ""}), []string{EnvOIDCKey, "required"}},
		{"a short key", withEnv(oidcEnvBase(), map[string]string{EnvOIDCKey: "c2hvcnQ="}), []string{EnvOIDCKey}},
		{"static keys that do not parse", withEnv(oidcEnvBase(), map[string]string{EnvStaticKeys: "alice=nonsense"}), []string{EnvStaticKeys}},
		{
			"two providers, static and oidc", withEnv(oidcEnvBase(), map[string]string{EnvStaticTokens: configStaticTokens}),
			[]string{EnvStaticTokens, EnvGitHubClientID, EnvOIDCIssuer},
		},
		{
			"two providers, github and oidc", withEnv(oidcEnvBase(), map[string]string{EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice"}),
			[]string{EnvStaticTokens, EnvGitHubClientID, EnvOIDCIssuer},
		},
		{"no provider", map[string]string{}, []string{EnvStaticTokens, EnvGitHubClientID, EnvOIDCIssuer}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := withEnv(tc.env, map[string]string{EnvOIDCClientSecret: secret})
			setEnv(t, env)
			_, err := LoadConfig(Config{})
			if err == nil {
				t.Fatal("LoadConfig succeeded")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
			for _, leak := range []string{secret, keyText, "https://idp.example", "not a login", "nonsense"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q repeats %q", err, leak)
				}
			}
		})
	}
}

func TestLoadConfig_OIDCRecheckOff(t *testing.T) {
	env := withEnv(oidcEnvBase(), map[string]string{EnvOIDCRecheck: "off", EnvTokenTTL: "24h"})
	t.Run("with a lifetime it needs no key", func(t *testing.T) {
		setEnv(t, withEnv(env, map[string]string{EnvOIDCKey: ""}))
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.OIDCRecheckOn() {
			t.Error("the re-check is on")
		}
		if key, err := cfg.OIDCSealKey(); key != nil || err != nil {
			t.Errorf("seal key = %v, %v, want none", key, err)
		}
		warnings := strings.Join(cfg.ProviderWarnings(), "\n")
		if !strings.Contains(warnings, "re-check is off") || strings.Contains(warnings, EnvOIDCKey) {
			t.Errorf("warnings = %q", warnings)
		}
	})
	t.Run("a key that is set is named as unused", func(t *testing.T) {
		setEnv(t, env)
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if w := strings.Join(cfg.ProviderWarnings(), "\n"); !strings.Contains(w, EnvOIDCKey) || strings.Contains(w, testOIDCKey()) {
			t.Errorf("warnings = %q", w)
		}
	})
}

func TestLoadConfig_OIDCStaticKeysAreAccepted(t *testing.T) {
	setEnv(t, withEnv(oidcEnvBase(), map[string]string{EnvStaticKeys: "carol=" + authorizedKey(t)}))
	cfg, err := LoadConfig(Config{})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !strings.HasPrefix(cfg.StaticKeys, "carol=") {
		t.Errorf("StaticKeys = %q", cfg.StaticKeys)
	}
}

func TestConfig_ProviderWarnings(t *testing.T) {
	t.Run("oidc variables on a static broker", func(t *testing.T) {
		setEnv(t, map[string]string{
			EnvStaticTokens: configStaticTokens, EnvOIDCClientID: "c", EnvOIDCKey: testOIDCKey(), EnvOIDCAllowedGroups: "eng",
		})
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		w := strings.Join(cfg.ProviderWarnings(), "\n")
		for _, want := range []string{EnvOIDCClientID, EnvOIDCKey, EnvOIDCAllowedGroups, "static"} {
			if !strings.Contains(w, want) {
				t.Errorf("warnings %q do not name %s", w, want)
			}
		}
		if strings.Contains(w, testOIDCKey()) {
			t.Error("a warning repeats the key")
		}
	})
	t.Run("github variables on an oidc broker", func(t *testing.T) {
		setEnv(t, withEnv(oidcEnvBase(), map[string]string{
			EnvGitHubAllowedOrgs: "example-org", EnvGitHubOrgToken: "gh-org-token-value",
		}))
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		w := strings.Join(cfg.ProviderWarnings(), "\n")
		if !strings.Contains(w, EnvGitHubAllowedOrgs) || !strings.Contains(w, EnvGitHubOrgToken) || strings.Contains(w, "gh-org-token-value") {
			t.Errorf("warnings = %q", w)
		}
	})
	t.Run("a github broker with no oidc variables has none", func(t *testing.T) {
		setEnv(t, map[string]string{EnvGitHubClientID: "Iv1.client", EnvGitHubAllowedUsers: "alice"})
		cfg, err := LoadConfig(Config{})
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if w := cfg.ProviderWarnings(); len(w) != 0 {
			t.Errorf("warnings = %v", w)
		}
	})
}

func TestInfo_EveryProviderAndFlow(t *testing.T) {
	tests := []struct {
		name            string
		opts            []brokerOption
		provider        string
		device, browser bool
	}{
		{"static", nil, "static", false, false},
		{"github", []brokerOption{withGitHub(identity.Policy{AllowedUsers: []string{"alice"}})}, "github", true, false},
		{"oidc, device only", []brokerOption{withOIDC(engPolicy)}, "oidc", true, false},
		{"oidc, device and browser", []brokerOption{withOIDC(engPolicy), withOAuth("")}, "oidc", true, true},
		{"oidc, browser only", []brokerOption{withOIDC(engPolicy, oidcfake.WithoutDevice()), withOAuth("")}, "oidc", false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestBroker(t, tc.opts...)
			info := decodeReply[wire.InfoReply](t, tb.send(t, http.MethodGet, wire.PathInfo, nil, nil))
			if info.Auth.Provider != tc.provider || info.Auth.DeviceFlow != tc.device || info.Auth.BrowserLogin != tc.browser {
				t.Errorf("auth = %+v, want %s device=%v browser=%v", info.Auth, tc.provider, tc.device, tc.browser)
			}
		})
	}
}

// refreshRows returns the stored refresh tokens of the OIDC accounts.
func (tb *testBroker) refreshRows(t *testing.T) []store.RefreshRow {
	t.Helper()
	rows, err := tb.store.ListRefresh(identity.ProviderOIDC)
	if err != nil {
		t.Fatalf("ListRefresh: %v", err)
	}
	return rows
}

func TestOIDC_DeviceLoginStoresASealedRefreshToken(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy))
	reply := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-alice"))
	if reply.Status != wire.DeviceStatusOK || reply.Login != "alice" || !strings.HasPrefix(reply.Token, TokenPrefix) {
		t.Fatalf("poll reply = %+v", reply)
	}
	who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, reply.Token))
	if who.Login != "alice" || who.Provider != "oidc" || who.Via != "group:eng" {
		t.Errorf("whoami = %+v", who)
	}

	wantSubject := tb.idp.URL() + "#sub-alice"
	id, err := tb.store.GetIdentity("alice")
	if err != nil || id.Subject != wantSubject || id.Provider != "oidc" {
		t.Fatalf("identity = %+v, %v, want subject %s", id, err, wantSubject)
	}

	rows := tb.refreshRows(t)
	if len(rows) != 1 || rows[0].Login != "alice" || rows[0].Subject != wantSubject || rows[0].ID == "" {
		t.Fatalf("refresh rows = %+v", rows)
	}
	key, err := seal.ParseKey(testOIDCKey())
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	plain, err := key.Open(rows[0].Sealed, refreshAAD(rows[0].ID, "oidc", wantSubject))
	if err != nil || len(plain) == 0 {
		t.Fatalf("the stored token does not open with its own AAD: %v", err)
	}
	if bytes.Contains(rows[0].Sealed, plain) {
		t.Error("the stored token is not sealed")
	}
	// It opens for this account and this generation only.
	for name, aad := range map[string][]byte{
		"another subject":    refreshAAD(rows[0].ID, "oidc", tb.idp.URL()+"#sub-bob"),
		"another generation": refreshAAD("other-generation", "oidc", wantSubject),
		"another provider":   refreshAAD(rows[0].ID, "github", wantSubject),
	} {
		if _, err := key.Open(rows[0].Sealed, aad); err == nil {
			t.Errorf("the stored token opens under the AAD of %s", name)
		}
	}
	if n, err := tb.svc.UnopenableRefresh(); err != nil || n != 0 {
		t.Errorf("UnopenableRefresh = %d, %v, want 0", n, err)
	}

	// A login of the same account replaces the row with a new generation.
	again := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-alice"))
	if again.Status != wire.DeviceStatusOK {
		t.Fatalf("second login: %+v", again)
	}
	next := tb.refreshRows(t)
	if len(next) != 1 || next[0].ID == rows[0].ID {
		t.Errorf("rows after the second login = %+v, want one with a new generation (was %s)", next, rows[0].ID)
	}
}

// TestOIDC_DevicePollOutlivesItsCaller: once the issuer granted the login the
// handle is spent, so a poll whose caller went away still identifies and
// records the login instead of losing it half way.
func TestOIDC_DevicePollOutlivesItsCaller(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy))
	start := decodeReply[wire.DeviceStartReply](t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}))
	tb.idp.ApproveDevice(start.UserCode, "sub-alice")
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	reply, err := tb.svc.DevicePoll(gone, wire.DevicePollRequest{Handle: start.Handle})
	if err != nil || reply.Status != wire.DeviceStatusOK || reply.Login != "alice" || reply.Token == "" {
		t.Fatalf("DevicePoll on a cancelled context = %+v, %v", reply, err)
	}
	if rows := tb.refreshRows(t); len(rows) != 1 {
		t.Errorf("refresh rows = %+v, want the login's", rows)
	}
}

func TestOIDC_UnopenableRefreshIsCounted(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy))
	tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	other := newTestBroker(t, rebuiltFrom(tb), withOIDC(engPolicy), withConfig(func(c *Config) {
		c.OIDCKey = webhookKeyText(9)
	}))
	if n, err := other.svc.UnopenableRefresh(); err != nil || n != 2 {
		t.Errorf("UnopenableRefresh with another key = %d, %v, want 2", n, err)
	}
	back := newTestBroker(t, rebuiltFrom(other), withOIDC(engPolicy))
	if n, err := back.svc.UnopenableRefresh(); err != nil || n != 0 {
		t.Errorf("UnopenableRefresh with the key = %d, %v, want 0", n, err)
	}
	// With the re-check off the broker has no key: the rows are not a key
	// problem, and the start warning would be false.
	off := newTestBroker(t, rebuiltFrom(back), withOIDC(engPolicy), withConfig(func(c *Config) {
		c.DisableOIDCRecheck, c.TokenTTL = true, time.Hour
	}))
	if n, err := off.svc.UnopenableRefresh(); err != nil || n != 0 {
		t.Errorf("UnopenableRefresh with the re-check off = %d, %v, want 0", n, err)
	}
}

func TestOIDC_LoginRefusals(t *testing.T) {
	t.Run("a policy refusal is not_allowed and keeps the cause in the log", func(t *testing.T) {
		tb := newTestBroker(t, withOIDC(identity.OIDCPolicy{AllowedGroups: []string{"nobody"}}))
		r := tb.oidcLoginSub(t, "sub-alice")
		wantError(t, r, wire.CodeNotAllowed)
		if strings.Contains(string(r.body), "group") {
			t.Errorf("the refusal explains itself: %s", r.body)
		}
		if len(tb.refreshRows(t)) != 0 {
			t.Error("a refused login stored a refresh token")
		}
	})
	t.Run("no refresh token while the re-check is on", func(t *testing.T) {
		tb := newTestBroker(t, withOIDC(engPolicy, oidcfake.WithoutRefreshTokens()))
		r := tb.oidcLoginSub(t, "sub-alice")
		e := errorOf(t, r, wire.CodeNotAllowed)
		if strings.Contains(e.Message, "offline_access") {
			t.Errorf("the answer names the cause: %s", e.Message)
		}
		if logs := tb.log.String(); !strings.Contains(logs, "offline_access") || !strings.Contains(logs, "PEERBUS_OIDC_AUTH_PARAMS") {
			t.Errorf("the log does not name the cause:\n%s", logs)
		}
		if _, err := tb.store.GetIdentity("alice"); err == nil {
			t.Error("a refused login recorded an identity")
		}
	})
	t.Run("a login claim that is no peer login", func(t *testing.T) {
		tb := newTestBroker(t, withOIDC(engPolicy))
		tb.idp.AddUser("sub-odd", oidcfake.Claims{
			"preferred_username": "odd name\nforged log line", "groups": []string{"eng"},
		})
		r := tb.oidcLoginSub(t, "sub-odd")
		wantError(t, r, wire.CodeNotAllowed)
		logs := tb.log.String()
		if !strings.Contains(logs, "preferred_username") {
			t.Errorf("the log does not name the claim:\n%s", logs)
		}
		if strings.Contains(logs, "forged log line\n") || strings.Contains(logs, "odd name\n") {
			t.Errorf("the claim value reached the log with a line break:\n%s", logs)
		}
	})
}

func TestOIDC_ANameHeldByAnotherAccountIsNotHandedOver(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy))
	tb.idp.AddUser("sub-mallory", oidcfake.Claims{"preferred_username": "alice", "groups": []string{"eng"}})
	alice := tb.oidcToken(t, "alice")
	tb.ensureSession(t, "alice", "laptop")
	before := tb.refreshRows(t)

	r := tb.oidcLoginSub(t, "sub-mallory")
	wantError(t, r, wire.CodeNotAllowed)

	// The holder keeps everything.
	if who := decodeReply[wire.WhoAmIReply](t, tb.whoami(t, alice)); who.Login != "alice" {
		t.Errorf("whoami = %+v", who)
	}
	if names := tb.sessionNames(t); len(names) != 1 || names[0] != "alice/laptop" {
		t.Errorf("sessions = %v, want alice/laptop", names)
	}
	after := tb.refreshRows(t)
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].Subject != before[0].Subject {
		t.Errorf("refresh rows = %+v, want the holder's, unchanged (%+v)", after, before)
	}
	id, err := tb.store.GetIdentity("alice")
	if err != nil || !strings.HasSuffix(id.Subject, "#sub-alice") {
		t.Errorf("identity = %+v, %v, want the holder's", id, err)
	}
	logs := tb.log.String()
	for _, sub := range []string{"sub-alice", "sub-mallory"} {
		if want := shortHash(tb.idp.URL() + "#" + sub); !strings.Contains(logs, want) {
			t.Errorf("the log lacks the short hash %s of %s:\n%s", want, sub, logs)
		}
	}
	assertNoSecret(t, "log", logs, alice)

	// Once the operator releases the name, the newcomer takes it over and the
	// former holder's row goes with it.
	if _, err := tb.store.RevokeTokensFor("alice"); err != nil {
		t.Fatalf("RevokeTokensFor: %v", err)
	}
	reply := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-mallory"))
	if reply.Status != wire.DeviceStatusOK || reply.Login != "alice" {
		t.Fatalf("login after the release: %+v", reply)
	}
	rows := tb.refreshRows(t)
	if len(rows) != 1 || !strings.HasSuffix(rows[0].Subject, "#sub-mallory") || rows[0].ID == before[0].ID {
		t.Errorf("rows after the hand-over = %+v", rows)
	}
	if names := tb.sessionNames(t); len(names) != 0 {
		t.Errorf("the former holder's sessions survived: %v", names)
	}
}

func TestOIDC_AnotherIssuerIsRefusedAndNothingIsRevoked(t *testing.T) {
	rcv := newReceiver(t)
	first := newTestBroker(t, withOIDC(engPolicy), withLoopbackWebhooks())
	token := first.oidcToken(t, "alice")
	first.ensureSession(t, "alice", "laptop")
	first.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	if got := first.svc.hub.sink(key); got != wire.SinkWebhook {
		t.Fatalf("sink = %q, want webhook", got)
	}
	row, err := first.store.GetWebhook(key)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}

	second := newTestBroker(t, rebuiltFrom(first), withOIDC(engPolicy), withLoopbackWebhooks(),
		withOIDCFake(oidcfake.New(t, oidcfake.WithClock(first.clock.Now))))
	if second.idp.URL() == first.idp.URL() {
		t.Fatal("the second broker runs the same issuer")
	}
	e := errorOf(t, second.whoami(t, token), wire.CodeUnauthorized)
	if !strings.Contains(e.Message, "another identity provider") {
		t.Errorf("message = %q", e.Message)
	}
	// A grant of the facade is checked by checkAccount (the refresh, /mcp,
	// a webhook's owner): it is refused the same way, as unauthorized.
	held, err := second.store.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	var we *wire.Error
	if err := second.svc.checkAccount(held); !errors.As(err, &we) || we.Code != wire.CodeUnauthorized ||
		!strings.Contains(we.Message, "another identity provider") {
		t.Errorf("checkAccount under another issuer = %v, want unauthorized", err)
	}
	// Nothing was revoked or deleted.
	tok, err := second.store.LookupToken(identity.HashToken(token))
	if err != nil || tok.Revoked() {
		t.Errorf("token = %+v, %v: the other issuer revoked it", tok, err)
	}
	if rows := second.refreshRows(t); len(rows) != 1 {
		t.Errorf("refresh rows = %d, want 1", len(rows))
	}
	// Its webhook is inactive for the reason, runs nowhere and is not disabled.
	if got := second.svc.hub.sink(key); got != "" {
		t.Errorf("sink under the other issuer = %q, want none", got)
	}
	stored, err := second.store.GetWebhook(key)
	if err != nil || !stored.Disabled.IsZero() || stored.ID != row.ID || stored.Failures != 0 {
		t.Fatalf("stored webhook = %+v, %v: must be untouched", stored, err)
	}
	if _, reason := second.svc.inspectWebhook(stored); reason != wire.InactiveOtherIssuer {
		t.Errorf("inactive reason = %q, want %s", reason, wire.InactiveOtherIssuer)
	}

	// Running the first issuer again brings both back.
	back := newTestBroker(t, rebuiltFrom(second), withOIDC(engPolicy), withLoopbackWebhooks(), withOIDCFake(first.idp))
	if who := decodeReply[wire.WhoAmIReply](t, back.whoami(t, token)); who.Login != "alice" {
		t.Errorf("whoami after switching back = %+v", who)
	}
	if err := back.svc.checkAccount(held); err != nil {
		t.Errorf("checkAccount after switching back = %v", err)
	}
	if got := back.svc.hub.sink(key); got != wire.SinkWebhook {
		t.Errorf("sink after switching back = %q, want webhook", got)
	}
}

// TestOIDC_AnotherProvidersWebhookIsNotOfAnotherIssuer: a webhook whose owner
// is an identity of another provider (left from before the switch to OIDC) is
// not "other_issuer": it stays active, and the deliverer disables it on the
// refused token as on any other provider switch.
func TestOIDC_AnotherProvidersWebhookIsNotOfAnotherIssuer(t *testing.T) {
	rcv := newReceiver(t)
	first := newTestBroker(t, withLoopbackWebhooks())
	first.ensureSession(t, "alice", "laptop")
	first.mustSetHook(t, "alice", "laptop", rcv.hookURL())
	key := store.SessionKey{Login: "alice", Name: "laptop"}
	second := newTestBroker(t, rebuiltFrom(first), withOIDC(engPolicy), withLoopbackWebhooks())
	stored, err := second.store.GetWebhook(key)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if second.svc.ownerOfOtherIssuer(stored) {
		t.Error("a static identity's webhook is taken for one of another issuer")
	}
	if _, reason := second.svc.inspectWebhook(stored); reason == wire.InactiveOtherIssuer {
		t.Errorf("inactive reason = %q", reason)
	}
}

func TestOIDC_StaticKeysAreTheSourceOfSigChecks(t *testing.T) {
	alice := newSSHSigner(t)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(alice.PublicKey())))
	tb := newTestBroker(t, withOIDC(engPolicy), withConfig(func(c *Config) { c.StaticKeys = "alice=" + pub }))
	tb.oidcToken(t, "alice")
	tb.oidcToken(t, "bob")
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	if check := signedPost(t, tb, "alice", "laptop", alice, "listed key"); check != wire.SigCheckVerified {
		t.Errorf("a listed key: sig_check = %q, want verified", check)
	}
	if check := signedPost(t, tb, "alice", "laptop", newSSHSigner(t), "another key"); check != wire.SigCheckUnknownKey {
		t.Errorf("an unlisted key: sig_check = %q, want unknown_key", check)
	}
	if check := signedPost(t, tb, "bob", "desk", alice, "no key for the login"); check != wire.SigCheckUnknownKey {
		t.Errorf("a login without keys: sig_check = %q, want unknown_key", check)
	}
}

func TestOIDC_ChoosePageOffersNoGitHub(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy), withOAuth(""))
	p := tb.startAuth(t)
	r, _ := tb.roundTrip(t, http.MethodGet, "/oauth/authorize/wait?p="+p.ID, nil, []*http.Cookie{p.cookie()}, "")
	if text := wantPage(t, r, http.StatusOK); strings.Contains(text, "Sign in with GitHub") ||
		strings.Contains(string(r.body), `action="/oauth/authorize/github"`) {
		t.Errorf("the choose page offers GitHub on an OIDC broker:\n%s", text)
	}
	// A hand-made POST must not start the issuer's device flow under GitHub's
	// wording.
	starts := tb.idp.Requests(oidcfake.EndpointDevice)
	r = tb.postForm(t, "/oauth/authorize/github", p, nil)
	wantPage(t, r, http.StatusBadRequest)
	if n := tb.idp.Requests(oidcfake.EndpointDevice); n != starts {
		t.Errorf("the issuer got %d device starts", n-starts)
	}
}

func TestOIDC_RecheckOffDeletesTheRowOfAnEarlierLogin(t *testing.T) {
	on := newTestBroker(t, withOIDC(engPolicy))
	on.oidcToken(t, "alice")
	if len(on.refreshRows(t)) != 1 {
		t.Fatal("the login stored no refresh token")
	}
	off := newTestBroker(t, rebuiltFrom(on), withOIDC(engPolicy), withConfig(func(c *Config) {
		c.DisableOIDCRecheck, c.TokenTTL = true, time.Hour
	}))
	reply := decodeReply[wire.DevicePollReply](t, off.oidcLoginSub(t, "sub-alice"))
	if reply.Status != wire.DeviceStatusOK || reply.ExpiresAt == nil {
		t.Fatalf("login with the re-check off: %+v", reply)
	}
	if rows := off.refreshRows(t); len(rows) != 0 {
		t.Errorf("refresh rows = %+v, want none: the login carried no token", rows)
	}
	provider, ok := off.svc.provider.(*identity.OIDC)
	if !ok {
		t.Fatalf("provider is %T", off.svc.provider)
	}
	if scopes := strings.Join(provider.Scopes(), " "); strings.Contains(scopes, "offline_access") {
		t.Errorf("offline_access is requested with the re-check off: %q", scopes)
	}
}

func TestOIDC_NothingSecretReachesALogOrAnAuditRow(t *testing.T) {
	tb := newTestBroker(t, withOIDC(engPolicy, oidcfake.WithClientSecret("client-secret-value")))
	token := tb.oidcToken(t, "alice")
	tb.idp.AddUser("sub-odd", oidcfake.Claims{"preferred_username": "no good", "groups": []string{"eng"}})
	wantError(t, tb.oidcLoginSub(t, "sub-odd"), wire.CodeNotAllowed)

	rows := tb.refreshRows(t)
	key, err := seal.ParseKey(testOIDCKey())
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	refresh, err := key.Open(rows[0].Sealed, refreshAAD(rows[0].ID, rows[0].Provider, rows[0].Subject))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	events := tb.auditEvents(t)
	if len(events) == 0 || !strings.Contains(strings.Join(events, "\n"), `"provider":"oidc"`) {
		t.Fatalf("no oidc login event in the audit log: %v", events)
	}
	if !strings.Contains(strings.Join(events, "\n"), `"via":"group:eng"`) {
		t.Errorf("the login event has no via: %v", events)
	}
	for what, text := range map[string]string{"log": tb.log.String(), "audit": strings.Join(events, "\n")} {
		assertNoSecret(t, what, text, append([]string{
			token, string(refresh), "client-secret-value", testOIDCKey(), string(rows[0].Sealed), "eyJ",
		}, tb.idp.Issued()...)...)
	}
}
