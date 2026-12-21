package broker

import (
	"net/http"
	"slices"
	"strings"
	"testing"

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

func TestMCPFacade_WebhookDisabledWithItsGrant(t *testing.T) {
	tb := hookFacadeBroker(t)
	rcv := newReceiver(t)
	tb.runBackground(t)
	in := tb.facadeSignIn(t)
	grant := tb.grantOf(t, in.tokens.AccessToken)
	tb.setFacadeHook(t, in.tokens.AccessToken, rcv.hookURL())
	tb.mailTo(t, "one")
	rcv.waitRequests(t, 1)

	if ok, err := tb.store.RevokeGrant(grant.ID, store.RevokedClient); err != nil || !ok {
		t.Fatalf("RevokeGrant: %v %v", ok, err)
	}
	waitUntil(t, "the webhook to be disabled", func() bool {
		return !tb.hookRow(t, "alice", "laptop").Disabled.IsZero()
	})
	tb.mailTo(t, "two")
	if n := len(rcv.requests()); n != 1 {
		t.Errorf("%d deliveries, want the one before the revocation", n)
	}
}
