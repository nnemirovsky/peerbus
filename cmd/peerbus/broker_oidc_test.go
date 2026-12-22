package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// oidcTestKey is a PEERBUS_OIDC_KEY a test builds: 32 bytes in base64.
func oidcTestKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

// oidcEnv is the environment of an OIDC broker over the fake issuer.
func oidcEnv(fake *oidcfake.Server, extra map[string]string) map[string]string {
	env := map[string]string{
		broker.EnvOIDCIssuer:        fake.URL(),
		broker.EnvOIDCClientID:      fake.ClientID(),
		broker.EnvOIDCAllowedGroups: "eng",
		broker.EnvOIDCKey:           oidcTestKey(7),
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func withOIDCEnvNames() {
	brokerEnv = append(brokerEnv,
		broker.EnvOIDCIssuer, broker.EnvOIDCClientID, broker.EnvOIDCClientSecret, broker.EnvOIDCScopes,
		broker.EnvOIDCAuthParams, broker.EnvOIDCLoginClaim, broker.EnvOIDCGroupsClaim, broker.EnvOIDCAllowedUsers,
		broker.EnvOIDCDeniedUsers, broker.EnvOIDCAllowedGroups, broker.EnvOIDCAllowedDomains,
		broker.EnvOIDCRequiredClaims, broker.EnvOIDCRecheck, broker.EnvOIDCKey)
}

func init() { withOIDCEnvNames() }

func TestAssembledBroker_OIDCStartLog(t *testing.T) {
	tests := []struct {
		name  string
		fake  []oidcfake.Option
		extra map[string]string
		want  []string
		not   []string
	}{
		{
			name:  "device flow only",
			want:  []string{"provider=oidc", "device_flow=true", "browser_login=false", "login_claim=preferred_username", `"oidc re-check on"`, "every=1h0m0s"},
			not:   []string{"callback="},
			extra: nil,
		},
		{
			name:  "device flow and browser login",
			extra: map[string]string{broker.EnvPublicURL: "https://broker.example"},
			want:  []string{"device_flow=true", "browser_login=true", "callback=https://broker.example/oidc/callback"},
		},
		{
			name:  "browser login only",
			fake:  []oidcfake.Option{oidcfake.WithoutDevice()},
			extra: map[string]string{broker.EnvPublicURL: "https://broker.example/prefix"},
			want:  []string{"device_flow=false", "browser_login=true", "callback=https://broker.example/prefix/oidc/callback"},
		},
		{
			name:  "re-check off and another login claim",
			extra: map[string]string{broker.EnvOIDCRecheck: "off", broker.EnvTokenTTL: "24h", broker.EnvOIDCLoginClaim: "nickname"},
			want:  []string{"login_claim=nickname", `"oidc re-check off"`},
			not:   []string{"re-check every"},
		},
		{
			name:  "re-check every 15 minutes",
			extra: map[string]string{broker.EnvOIDCRecheck: "15m"},
			want:  []string{`"oidc re-check on"`, "every=15m0s"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := oidcfake.New(t, tc.fake...)
			b, log := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"), oidcEnv(fake, tc.extra))
			srv := httptest.NewServer(b.svc.Handler())
			t.Cleanup(srv.Close)
			info := getInfo(t, srv.URL)
			if info.Auth.Provider != identity.ProviderOIDC {
				t.Errorf("info = %+v", info)
			}
			for _, want := range tc.want {
				if !strings.Contains(log.String(), want) {
					t.Errorf("the log lacks %q:\n%s", want, log.String())
				}
			}
			for _, not := range tc.not {
				if strings.Contains(log.String(), not) {
					t.Errorf("the log holds %q:\n%s", not, log.String())
				}
			}
			for _, secret := range []string{oidcTestKey(7)} {
				if strings.Contains(log.String(), secret) {
					t.Errorf("the log holds the key")
				}
			}
		})
	}
}

func TestAssembledBroker_OIDCWarnings(t *testing.T) {
	t.Run("the issuer lists no offline_access", func(t *testing.T) {
		fake := oidcfake.New(t, oidcfake.WithScopesSupported("openid", "profile", "email"))
		_, log := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"),
			oidcEnv(fake, map[string]string{broker.EnvPublicURL: "https://broker.example"}))
		if !strings.Contains(log.String(), "lacks offline_access") {
			t.Errorf("no warning:\n%s", log.String())
		}
	})
	t.Run("not without a browser login, with the auth params set or the re-check off", func(t *testing.T) {
		for _, extra := range []map[string]string{
			nil,
			{broker.EnvPublicURL: "https://broker.example", broker.EnvOIDCAuthParams: "access_type=offline"},
			{broker.EnvPublicURL: "https://broker.example", broker.EnvOIDCRecheck: "off", broker.EnvTokenTTL: "1h"},
		} {
			fake := oidcfake.New(t, oidcfake.WithScopesSupported("openid", "profile", "email"))
			_, log := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"), oidcEnv(fake, extra))
			if strings.Contains(log.String(), "lacks offline_access") {
				t.Errorf("a warning with %v:\n%s", extra, log.String())
			}
		}
	})
	t.Run("the issuer rules PKCE S256 out", func(t *testing.T) {
		fake := oidcfake.New(t, oidcfake.WithS256Missing())
		b, log := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"),
			oidcEnv(fake, map[string]string{broker.EnvPublicURL: "https://broker.example"}))
		if !strings.Contains(log.String(), "without S256") || !strings.Contains(log.String(), "browser_login=false") {
			t.Errorf("log:\n%s", log.String())
		}
		_ = b
	})
	t.Run("stored refresh tokens that do not open", func(t *testing.T) {
		fake := oidcfake.New(t)
		db := filepath.Join(t.TempDir(), "peerbus.db")
		env := oidcEnv(fake, nil)
		first, _ := assemble(t, db, env)
		first.close()

		st, err := store.Open(db)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		id := store.Identity{Login: "alice", Provider: identity.ProviderOIDC, Subject: fake.URL() + "#sub-alice", Via: "group:eng"}
		tok := store.Token{Hash: identity.HashToken("a-test-token"), Login: "alice", Label: "login"}
		if _, _, _, err := st.Login(id, tok, &store.SealedRefresh{ID: "gen-1", Sealed: []byte("not a sealed value")}, store.NameRule{}); err != nil {
			t.Fatalf("Login: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		_, log := assemble(t, db, env)
		if !strings.Contains(log.String(), "do not open with "+broker.EnvOIDCKey) || !strings.Contains(log.String(), "count=1") {
			t.Errorf("no warning with the count:\n%s", log.String())
		}
		if strings.Contains(log.String(), "not a sealed value") {
			t.Errorf("the log holds the stored value")
		}
	})
}

func TestBrokerServe_OIDCExitCodes(t *testing.T) {
	t.Run("a document that cannot be used is a configuration error", func(t *testing.T) {
		fake := oidcfake.New(t, oidcfake.WithDiscoveryIssuer("https://other.example"))
		setBrokerEnv(t, oidcEnv(fake, nil))
		var out, errb bytes.Buffer
		if code := serveUntil(context.Background(), []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &out, &errb); code != 2 {
			t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
		}
		if strings.Contains(errb.String(), "other.example") || strings.Contains(errb.String(), fake.URL()) {
			t.Errorf("stderr repeats an address: %q", errb.String())
		}
	})
	t.Run("an issuer with no way to sign in is a configuration error", func(t *testing.T) {
		fake := oidcfake.New(t, oidcfake.WithoutDevice())
		setBrokerEnv(t, oidcEnv(fake, nil))
		var out, errb bytes.Buffer
		if code := serveUntil(context.Background(), []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &out, &errb); code != 2 {
			t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
		}
		for _, want := range []string{broker.EnvPublicURL, "/oidc/callback"} {
			if !strings.Contains(errb.String(), want) {
				t.Errorf("stderr lacks %q: %q", want, errb.String())
			}
		}
	})
	t.Run("no PKCE S256 and no device endpoint", func(t *testing.T) {
		fake := oidcfake.New(t, oidcfake.WithoutDevice(), oidcfake.WithS256Missing())
		setBrokerEnv(t, oidcEnv(fake, map[string]string{broker.EnvPublicURL: "https://broker.example"}))
		var out, errb bytes.Buffer
		if code := serveUntil(context.Background(), []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &out, &errb); code != 2 {
			t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
		}
		if !strings.Contains(errb.String(), "S256") {
			t.Errorf("stderr = %q", errb.String())
		}
	})
	t.Run("an issuer that cannot be reached is a failure to start", func(t *testing.T) {
		// A loopback port nobody listens on: the connection is refused.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		issuer := "http://" + ln.Addr().String()
		_ = ln.Close()
		setBrokerEnv(t, map[string]string{
			broker.EnvOIDCIssuer: issuer, broker.EnvOIDCClientID: "client-1",
			broker.EnvOIDCAllowedGroups: "eng", broker.EnvOIDCKey: oidcTestKey(7),
		})
		var out, errb bytes.Buffer
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		code := serveUntil(ctx, []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &out, &errb)
		if code != 1 {
			t.Fatalf("exit %d, want 1 (stderr=%q)", code, errb.String())
		}
		if time.Since(start) > testTimeout {
			t.Errorf("took %v", time.Since(start))
		}
		if !strings.Contains(errb.String(), "not reachable") {
			t.Errorf("stderr = %q", errb.String())
		}
	})
	t.Run("a missing database is not created for a bad configuration", func(t *testing.T) {
		fake := oidcfake.New(t)
		db := filepath.Join(t.TempDir(), "peerbus.db")
		setBrokerEnv(t, oidcEnv(fake, map[string]string{broker.EnvOIDCKey: ""}))
		var out, errb bytes.Buffer
		if code := serveUntil(context.Background(), []string{"--db", db}, &out, &errb); code != 2 {
			t.Fatalf("exit %d, want 2 (stderr=%q)", code, errb.String())
		}
		if _, err := os.Stat(db); err == nil {
			t.Error("serve created the database")
		}
	})
}

func TestBrokerServe_OIDCWarningsOfTheConfiguration(t *testing.T) {
	fake := oidcfake.New(t)
	db := filepath.Join(t.TempDir(), "peerbus.db")
	env := oidcEnv(fake, map[string]string{
		broker.EnvOIDCRecheck: "off", broker.EnvTokenTTL: "1h", broker.EnvGitHubOrgToken: "gh-org-token-value",
	})
	setBrokerEnv(t, env)
	// The warnings come before the broker is built, so a cancelled context,
	// which stops the discovery at once, still shows them.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	serveUntil(ctx, []string{"--db", db}, &out, &errb)
	for _, want := range []string{"re-check is off", broker.EnvOIDCKey + " is set but", broker.EnvGitHubOrgToken} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb.String())
		}
	}
	if strings.Contains(errb.String(), "gh-org-token-value") || strings.Contains(errb.String(), oidcTestKey(7)) {
		t.Errorf("stderr repeats a secret:\n%s", errb.String())
	}
}

// TestBrokerServe_OIDCNoSecretReachesTheOutput: a broker over a working
// issuer that uses its client secret logs one account in, refuses one the
// policy denies and one the issuer answers with an error; nothing it prints
// holds the client secret, the key, a token or the issuer's own words.
func TestBrokerServe_OIDCNoSecretReachesTheOutput(t *testing.T) {
	secret := strings.Repeat("c", 40)
	fake := oidcfake.New(t, oidcfake.WithClientSecret(secret))
	fake.AddUser("sub-alice", oidcfake.Claims{"preferred_username": "alice", "groups": []string{"eng"}})
	fake.AddUser("sub-mallory", oidcfake.Claims{"preferred_username": "mallory", "groups": []string{"sales"}})
	setBrokerEnv(t, oidcEnv(fake, map[string]string{
		broker.EnvOIDCClientSecret: secret, broker.EnvListen: "127.0.0.1:0",
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout syncBuffer
	stderr := newAddrWatcher()
	exit := make(chan int, 1)
	go func() {
		exit <- serveUntil(ctx, []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &stdout, stderr)
	}()
	var c *client.Client
	select {
	case addr := <-stderr.addrs:
		c = client.New("http://"+addr, "")
	case code := <-exit:
		t.Fatalf("serve exited %d before it listened (stderr=%q)", code, stderr.String())
	case <-time.After(testTimeout):
		t.Fatalf("serve never listened (stderr=%q)", stderr.String())
	}
	login := func(sub string) (wire.DevicePollReply, error) {
		t.Helper()
		rctx, rcancel := context.WithTimeout(context.Background(), testTimeout)
		defer rcancel()
		start, err := c.DeviceStart(rctx)
		if err != nil {
			t.Fatalf("DeviceStart: %v", err)
		}
		fake.ApproveDevice(start.UserCode, sub)
		return c.DevicePoll(rctx, wire.DevicePollRequest{Handle: start.Handle})
	}

	alice, err := login("sub-alice")
	if err != nil || alice.Token == "" {
		t.Fatalf("the login of alice = %+v, %v", alice, err)
	}
	if _, err := login("sub-mallory"); !wire.IsCode(err, wire.CodeNotAllowed) {
		t.Fatalf("the login of mallory = %v, want not_allowed", err)
	}
	const words = "issuer-words-that-stay-out"
	fake.NextTokenAnswer(400, `{"error":"invalid_grant","error_description":"`+words+`"}`)
	if _, err := login("sub-alice"); err == nil {
		t.Fatal("a login the issuer refused succeeded")
	}

	cancel()
	select {
	case <-exit:
	case <-time.After(testTimeout):
		t.Fatal("serve did not return after its context ended")
	}
	issued := fake.Issued()
	if len(issued) == 0 {
		t.Fatal("the issuer handed out nothing")
	}
	out := stdout.String() + stderr.String()
	if !strings.Contains(out, "not allowed") && !strings.Contains(out, "not_allowed") {
		t.Errorf("the output does not show the refusal:\n%s", out)
	}
	for _, s := range append(issued, secret, oidcTestKey(7), alice.Token, words, "eyJ") {
		if strings.Contains(out, s) {
			t.Errorf("the output holds a secret it must not show:\n%s", out)
		}
	}
}
