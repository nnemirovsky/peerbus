package broker

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// facadeSignIn signs alice in to the broker by a token paste and returns the
// client with its tokens.
func (tb *testBroker) facadeSignIn(t *testing.T) signedIn {
	t.Helper()
	c := tb.oauthClient(t)
	return tb.exchanged(t, c, tb.pasteAs(t, c, "alice"))
}

// mcpAs calls tools/list at /mcp with the bearer token.
func (tb *testBroker) mcpAs(t *testing.T, token string) reply {
	t.Helper()
	return tb.mcpSend(t, mcpHeaders(token, "", nil), rpcRequest(1, "tools/list", nil))
}

func TestMCPFacade_AccessToken(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	access := in.tokens.AccessToken

	wantList := []string{
		"bus_send", "bus_broadcast", "bus_publish", "bus_subscribe", "bus_unsubscribe", "bus_topics", "bus_peers",
		"bus_message_get", "bus_webhook_set", "bus_webhook_show", "bus_webhook_clear", "bus_webhook_test", "bus_drain",
	}
	if got := tb.listedTools(t, access); !slices.Equal(got, wantList) {
		t.Fatalf("tools/list = %v", got)
	}
	out := tb.callToolWith(t, access, "laptop", "bus_peers", map[string]any{})
	if out.isError {
		t.Fatalf("bus_peers: %s", out.text)
	}
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil {
		t.Fatalf("the session of the facade caller: %v", err)
	}

	// A refresh leaves the earlier access token live to its own expiry.
	again, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	mustStatus(t, tb.mcpAs(t, access), http.StatusOK)
	mustStatus(t, tb.mcpAs(t, again.AccessToken), http.StatusOK)

	// A refresh token is no bearer, and a login token still is.
	r := tb.mcpAs(t, again.RefreshToken)
	wantError(t, r, wire.CodeUnauthorized)
	mustStatus(t, tb.mcpAs(t, tb.token(t, "alice")), http.StatusOK)
}

func TestMCPFacade_AccessTokenExpires(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	tb.clock.Advance(accessLife)
	r := tb.mcpAs(t, in.tokens.AccessToken)
	wantError(t, r, wire.CodeUnauthorized)
	challenge := r.header.Get("WWW-Authenticate")
	if !strings.Contains(challenge, `error="invalid_token"`) || !strings.Contains(challenge, "resource_metadata=") {
		t.Errorf("WWW-Authenticate = %q", challenge)
	}
	// The client's refresh makes a working token again.
	again, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{})
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	mustStatus(t, tb.mcpAs(t, again.AccessToken), http.StatusOK)
}

func TestMCPFacade_DeniedLogin(t *testing.T) {
	tb, denied := denyingBroker(t)
	in := tb.facadeSignIn(t)
	denied.Store(true)
	wantError(t, tb.mcpAs(t, in.tokens.AccessToken), wire.CodeForbidden)
	denied.Store(false)
	mustStatus(t, tb.mcpAs(t, in.tokens.AccessToken), http.StatusOK)
}

// TestMCPFacade_Restarts: a grant is refused, not revoked, when the broker
// runs another provider, another public URL or none.
func TestMCPFacade_Restarts(t *testing.T) {
	cases := []struct {
		name    string
		restart func(old *testBroker) []brokerOption
	}{
		{"another provider", func(old *testBroker) []brokerOption {
			return []brokerOption{
				withGitHub(identity.Policy{AllowedUsers: []string{"alice"}}), withOAuth(old.publicURL()),
			}
		}},
		{"another public URL", func(*testBroker) []brokerOption { return []brokerOption{withOAuth("")} }},
		{"no public URL", func(*testBroker) []brokerOption { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestBroker(t, withOAuth(""))
			in := tb.facadeSignIn(t)
			mustStatus(t, tb.mcpAs(t, in.tokens.AccessToken), http.StatusOK)
			grant := tb.grantOf(t, in.tokens.AccessToken)

			again := newTestBroker(t, append([]brokerOption{rebuiltFrom(tb)}, tc.restart(tb)...)...)
			wantError(t, again.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
			live, err := again.store.GetGrant(grant.ID)
			if err != nil || !live.Revoked.IsZero() {
				t.Fatalf("the grant after the restart: %+v, %v", live, err)
			}
			if rows := again.auditEvents(t); strings.Contains(strings.Join(rows, "\n"), "oauth_revoke") {
				t.Errorf("a restart audited a revocation: %v", rows)
			}
		})
	}
}

func TestMCPFacade_V2RefusesFacadeTokens(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	for _, path := range []string{wire.PathWhoAmI, wire.PathPull} {
		e := errorOf(t, tb.post(t, path, in.tokens.AccessToken, wire.Empty{}), wire.CodeUnauthorized)
		if !strings.Contains(e.Message, "(/mcp)") {
			t.Errorf("%s: message %q does not name /mcp", path, e.Message)
		}
	}
	// A login token is not affected, and an unknown one gets the plain message.
	mustStatus(t, tb.whoami(t, tb.token(t, "alice")), http.StatusOK)
	e := errorOf(t, tb.whoami(t, "pbat_"+strings.Repeat("z", 43)), wire.CodeUnauthorized)
	if strings.Contains(e.Message, "/mcp") {
		t.Errorf("an unknown token got %q", e.Message)
	}
	// Revoked with its grant, the token is only unknown.
	if _, err := tb.store.RevokeGrant(tb.grantOf(t, in.tokens.AccessToken).ID, store.RevokedClient); err != nil {
		t.Fatal(err)
	}
	wantError(t, tb.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
}

func TestMCPFacade_RevokedGrant(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	if ok, err := tb.store.RevokeGrant(tb.grantOf(t, in.tokens.AccessToken).ID, store.RevokedClient); err != nil || !ok {
		t.Fatalf("RevokeGrant: %v %v", ok, err)
	}
	wantError(t, tb.mcpAs(t, in.tokens.AccessToken), wire.CodeUnauthorized)
}

func TestMCPFacade_AccessTokenPastedOnTheAuthorizePage(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	p := tb.startAuth(t)
	got := tb.pasteOn(t, p, in.tokens.AccessToken)
	if got.Status != statusChoose || got.PasteFailures != 1 || got.Notice != noticeBadToken || got.Code != "" {
		t.Fatalf("entry = %+v", got)
	}
}

func TestMCPFacade_Secrets(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	c := tb.oauthClient(t)
	a := tb.pasteAs(t, c, "alice")
	in := tb.exchanged(t, c, a)
	secrets := []string{in.tokens.AccessToken, in.tokens.RefreshToken, a.Code, a.Verifier, tb.token(t, "alice")}

	var seen []string
	collect := func(r reply) { seen = append(seen, string(r.body)+headerText(r.header)) }
	collect(tb.mcpAs(t, in.tokens.AccessToken))
	collect(tb.mcpAs(t, in.tokens.RefreshToken))
	collect(tb.mcpAs(t, in.tokens.AccessToken+"x"))
	collect(tb.whoami(t, in.tokens.AccessToken))
	collect(tb.post(t, wire.PathPull, in.tokens.RefreshToken, wire.Empty{}))
	tb.clock.Advance(accessLife)
	collect(tb.mcpAs(t, in.tokens.AccessToken))
	for i, text := range seen {
		// The login token only appears in answers that were asked with it.
		assertNoSecret(t, "answer "+string(rune('a'+i)), text, secrets...)
	}
	assertNoSecret(t, "log", tb.log.String(), secrets...)
	for _, event := range tb.auditEvents(t) {
		assertNoSecret(t, "audit row", event, secrets...)
	}
}

// hookFacadeBroker is a broker with webhooks, the facade and fast workers,
// with alice and bob and their sessions.
func hookFacadeBroker(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	return hookBroker(t, append([]brokerOption{withOAuth("")}, opts...)...)
}

// setFacadeHook sets the webhook of alice/laptop through /mcp with a facade
// access token.
func (tb *testBroker) setFacadeHook(t *testing.T, access, hookURL string) {
	t.Helper()
	out := tb.callToolWith(t, access, "laptop", "bus_webhook_set", map[string]any{"url": hookURL, "secret": webhookSecret})
	if out.isError {
		t.Fatalf("bus_webhook_set failed: %s", out.text)
	}
}

// hookSinks returns how many webhook sinks the hub holds.
func (tb *testBroker) hookSinks() int {
	tb.svc.hub.mu.Lock()
	defer tb.svc.hub.mu.Unlock()
	return len(tb.svc.hub.webhooks)
}

func TestMCPFacade_WebhookOwnedByTheGrant(t *testing.T) {
	tb := hookFacadeBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	in := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	tb.setFacadeHook(t, in.tokens.AccessToken, rcv.hookURL())
	if got := tb.hookRow(t, "alice", "laptop").TokenHash; got != "oauth:"+grant.ID {
		t.Fatalf("the owner of the webhook = %q", got)
	}
	tb.mailTo(t, "one")
	rcv.waitRequests(t, 1)

	// The access token is long gone and a refresh made a new pair: the
	// webhook still delivers, for the grant.
	tb.clock.Advance(accessLife)
	if _, err := in.c.Refresh(testCtx(t), in.tokens.RefreshToken, oauthtest.RefreshOptions{}); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	tb.mailTo(t, "two")
	rcv.waitRequests(t, 2)
	if got := tb.hookInfo(t, "alice", "laptop"); got.State != wire.WebhookStateActive {
		t.Errorf("state = %q", got.State)
	}
}

func TestMCPFacade_WebhookAcrossRestarts(t *testing.T) {
	tb := hookFacadeBroker(t)
	rcv := newReceiver(t)
	stop := tb.runBackground(t)
	in := tb.facadeSignIn(t)
	tb.setFacadeHook(t, in.tokens.AccessToken, rcv.hookURL())
	tb.mailTo(t, "before")
	rcv.waitRequests(t, 1)
	stop()
	url := tb.publicURL()

	opts := func(more ...brokerOption) []brokerOption {
		return append([]brokerOption{
			rebuiltFrom(tb), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive), withFastBackoff(),
		}, more...)
	}
	// With the public URL gone the webhook stays inactive and nothing is written.
	off := newTestBroker(t, opts()...)
	stopOff := off.runBackground(t)
	if n := off.hookSinks(); n != 0 {
		t.Fatalf("%d webhook sinks without the facade", n)
	}
	if log := off.log.String(); !strings.Contains(log, "webhook inactive") || !strings.Contains(log, "oauth_off") {
		t.Errorf("log: %s", log)
	}
	if row := off.hookRow(t, "alice", "laptop"); !row.Disabled.IsZero() {
		t.Errorf("the webhook was disabled: %+v", row)
	}
	stopOff()

	// With it back it delivers again, as the same grant.
	on := newTestBroker(t, opts(withOAuth(url))...)
	on.runBackground(t)
	before := len(rcv.requests())
	on.mailTo(t, "after")
	waitUntil(t, "a delivery after the restart", func() bool { return len(rcv.requests()) > before })
}

// switchProvider is a static provider whose name a test can switch to
// "github", as a deployment that changed its identity provider. It admits
// every login.
type switchProvider struct{ github atomic.Bool }

func (p *switchProvider) Name() string {
	if p.github.Load() {
		return identity.ProviderGitHub
	}
	return identity.ProviderStatic
}

func (p *switchProvider) Allowed(identity.Identity) error { return nil }

// TestMCPFacade_WebhookDisabledWithItsGrant: a webhook set through a facade
// access token is bound to its grant, so whatever makes the grant unusable
// disables it: a revocation, a policy that denies the login (403), another
// provider, the grant's expiry, another public URL, and the grant row gone.
// Once the worker has left nothing more is delivered.
func TestMCPFacade_WebhookDisabledWithItsGrant(t *testing.T) {
	var denied atomic.Bool
	deny := stubProvider{name: identity.ProviderStatic, allowed: func(id identity.Identity) error {
		if denied.Load() && id.Login == "alice" {
			return identity.ErrNotAllowed
		}
		return nil
	}}
	switching := &switchProvider{}
	tests := []struct {
		name string
		opts []brokerOption
		// end makes the grant unusable and returns the broker that runs from
		// then on; restore, when set, lifts what end did for bob's send once
		// the webhook is disabled for good.
		end     func(t *testing.T, tb *testBroker, grant store.Grant, stop func()) *testBroker
		restore func()
	}{
		{"revoked", nil, func(t *testing.T, tb *testBroker, grant store.Grant, _ func()) *testBroker {
			if ok, err := tb.store.RevokeGrant(grant.ID, store.RevokedClient); err != nil || !ok {
				t.Fatalf("RevokeGrant: %v %v", ok, err)
			}
			return tb
		}, nil},
		{"the policy denies the login", []brokerOption{withProvider(deny)}, func(_ *testing.T, tb *testBroker, _ store.Grant, _ func()) *testBroker {
			denied.Store(true)
			return tb
		}, nil},
		{"another provider", []brokerOption{withProvider(switching)}, func(_ *testing.T, tb *testBroker, _ store.Grant, _ func()) *testBroker {
			switching.github.Store(true)
			return tb
		}, func() { switching.github.Store(false) }},
		{
			"the grant expires",
			[]brokerOption{withConfig(func(c *Config) { c.TokenTTL = time.Hour })},
			func(_ *testing.T, tb *testBroker, _ store.Grant, _ func()) *testBroker {
				tb.clock.Advance(time.Hour + time.Second)
				return tb
			}, nil,
		},
		{"another public URL", nil, func(t *testing.T, tb *testBroker, _ store.Grant, stop func()) *testBroker {
			stop()
			again := newTestBroker(t, rebuiltFrom(tb), withLoopbackWebhooks(), withKeepAlive(shortKeepAlive),
				withFastBackoff(), withOAuth("https://other.example"))
			again.runBackground(t)
			return again
		}, nil},
		{"the grant row is gone", nil, func(t *testing.T, tb *testBroker, grant store.Grant, _ func()) *testBroker {
			db := rawDB(t, tb)
			for _, q := range []string{`DELETE FROM oauth_tokens WHERE grant_id = ?`, `DELETE FROM oauth_grants WHERE id = ?`} {
				if _, err := db.Exec(q, grant.ID); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			return tb
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			denied.Store(false)
			switching.github.Store(false)
			tb := hookFacadeBroker(t, tt.opts...)
			rcv := newReceiver(t)
			stop := tb.runBackground(t)
			in := tb.facadeSignIn(t)
			grant := tb.grantOf(t, in.tokens.AccessToken)
			tb.setFacadeHook(t, in.tokens.AccessToken, rcv.hookURL())
			tb.mailTo(t, "one")
			rcv.waitRequests(t, 1)

			tb = tt.end(t, tb, grant, stop)
			waitUntil(t, "the webhook to be disabled", func() bool {
				return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero()
			})
			if got := tb.hookRow(t, "alice", "laptop").DisabledReason; got != reasonTokenGone {
				t.Errorf("disabled reason = %q", got)
			}
			key := store.SessionKey{Login: "alice", Name: "laptop"}
			waitUntil(t, "the sink to go", func() bool { return tb.svc.hub.sink(key) == "" })
			// The worker has returned, so nothing can post what comes next.
			waitWorkersGone(t, tb)
			if tt.restore != nil {
				tt.restore()
			}
			tb.mailTo(t, "two")
			if n := len(rcv.requests()); n != 1 {
				t.Errorf("%d deliveries, want the one before the grant stopped", n)
			}
		})
	}
}

// TestRecheckGrant_AnotherLogin: a caller whose grant names another login
// than the one it was held for is refused, for a webhook owner and for an
// access token alike. Nothing of the API makes such a caller: the check is
// the last fence of recheckGrant.
func TestRecheckGrant_AnotherLogin(t *testing.T) {
	tb := newTestBroker(t, withOAuth(""))
	in := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	hash := identity.HashToken(in.tokens.AccessToken)

	for name, caller := range map[string]Caller{
		"webhook owner": {Login: "bob", TokenHash: ownerPrefix + grant.ID, Grant: grant.ID},
		"access token":  {Login: "bob", TokenHash: hash, Grant: grant.ID},
	} {
		err := tb.svc.recheckGrant(caller)
		if !wire.IsCode(err, wire.CodeUnauthorized) || !strings.Contains(err.Error(), "another login") {
			t.Errorf("%s: recheckGrant = %v, want unauthorized for another login", name, err)
		}
		caller.Login = "alice"
		if err := tb.svc.recheckGrant(caller); err != nil {
			t.Errorf("%s: the right login: %v", name, err)
		}
	}
	// An access token checked for another grant than its own.
	err := tb.svc.recheckGrant(Caller{Login: "alice", TokenHash: hash, Grant: "pbgr_other"})
	if !wire.IsCode(err, wire.CodeUnauthorized) || !strings.Contains(err.Error(), "another grant") {
		t.Errorf("recheckGrant of another grant = %v", err)
	}
	// A webhook owner whose grant row is gone.
	err = tb.svc.recheckGrant(Caller{Login: "alice", TokenHash: ownerPrefix + "pbgr_gone", Grant: "pbgr_gone"})
	if !wire.IsCode(err, wire.CodeUnauthorized) || !strings.Contains(err.Error(), "grant is gone") {
		t.Errorf("recheckGrant of a gone grant = %v", err)
	}
}
