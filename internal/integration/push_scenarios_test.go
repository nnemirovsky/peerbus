package integration

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The scenarios of the broker-push surfaces: the webhook and the remote MCP.

// hookFixture is a broker with webhooks on for the loopback network and a
// short pause after a failed delivery.
func hookFixture(t testing.TB, opts ...brokertest.Option) *fixture {
	t.Helper()
	all := append([]brokertest.Option{brokertest.WithWebhooks(), brokertest.WithDeliveryBackoff(2 * time.Millisecond)}, opts...)
	return newFixture(t, all...)
}

// webhookRow reads the stored webhook of bob's session.
func webhookRow(t testing.TB, f *fixture, login, session string) store.Webhook {
	t.Helper()
	row, err := f.b.Store().GetWebhook(store.SessionKey{Login: login, Name: session})
	if err != nil {
		t.Fatalf("read the webhook of %s/%s: %v", login, session, err)
	}
	return row
}

// sinkOf returns the push sink the session list names for a peer.
func sinkOf(t testing.TB, f *fixture, peer string) string {
	t.Helper()
	list, err := f.client("alice").SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Sessions {
		if p.Name == peer {
			return p.Sink
		}
	}
	return ""
}

// waitSink waits until the session has the sink.
func waitSink(t testing.TB, f *fixture, peer, want string) {
	t.Helper()
	brokertest.Eventually(t, testTimeout, peer+" to have the sink "+want, func() bool { return sinkOf(t, f, peer) == want })
}

// TestPushScenarioSinkExclusivity: a session has one push sink. Setting a
// webhook ends the stream of a follower, which says why; no stream attaches
// while the webhook is active, with the error a follower treats as final;
// clearing the webhook lets one attach again.
func TestPushScenarioSinkExclusivity(t *testing.T) {
	rcvURL := func(t *testing.T, f *fixture, rcv *hookReceiver) {
		t.Helper()
		_, err := f.client("bob").WebhookSet(context.Background(), wire.WebhookSetRequest{
			Session: "desk", URL: rcv.URL(), Secret: rcv.secret,
		})
		if err != nil {
			t.Fatalf("set the webhook: %v", err)
		}
	}
	t.Run("cc adapter", func(t *testing.T) {
		f := hookFixture(t)
		cc := startCCDriver(t, f.b, driverConfig{login: "bob", session: "desk"})
		f.b.WaitAttached("bob/desk", true)
		rcvURL(t, f, newHookReceiver(t, webhook.FormatGitHub))
		brokertest.Eventually(t, testTimeout, "the adapter to say it stopped for the webhook", func() bool {
			for _, n := range cc.systemNotices() {
				if n.Meta[channel.MetaEvent] == channel.EventStopped && strings.Contains(n.Content, "pushes to a webhook") {
					return true
				}
			}
			return false
		})
		// the sink is the webhook, so no stream of the adapter came back
		waitSink(t, f, "bob/desk", wire.SinkWebhook)
	})
	t.Run("pull --follow", func(t *testing.T) {
		f := hookFixture(t)
		follow := startCLIFollow(t, f.b, driverConfig{login: "bob", session: "desk"}).(*cliFollowDriver)
		f.b.WaitAttached("bob/desk", true)
		rcvURL(t, f, newHookReceiver(t, webhook.FormatGitHub))
		select {
		case code := <-follow.done:
			follow.done <- code // the cleanup of the driver waits for it too
			if code == cli.ExitOK || !strings.Contains(follow.stderr, "pushes to a webhook") {
				t.Fatalf("pull --follow ended with %d (%q), want a failure that says the session pushes to a webhook", code, follow.stderr)
			}
		case <-time.After(testTimeout):
			t.Fatal("pull --follow kept following a session that pushes to a webhook")
		}
		waitSink(t, f, "bob/desk", wire.SinkWebhook)
	})
	t.Run("attach and clear", func(t *testing.T) {
		f := hookFixture(t)
		alice := sender(t, f)
		hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatGitHub)
		bob := f.client("bob")
		ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
		defer cancel()

		_, err := bob.Stream(ctx, "desk")
		var we *wire.Error
		if !errors.As(err, &we) || we.Code != wire.CodeWebhookActive {
			t.Fatalf("attaching a stream to a session with a webhook returned %v, want %s", err, wire.CodeWebhookActive)
		}
		// the messages go to the webhook, and pull keeps working
		if err := alice.Direct("bob/desk", text("to the webhook")); err != nil {
			t.Fatal(err)
		}
		wantBodies(t, "the webhook", hook.Receive(testTimeout), "to the webhook")
		if _, err := bob.Pull(ctx, wire.PullRequest{Session: "desk"}); err != nil {
			t.Fatalf("pull while a webhook is active: %v", err)
		}

		if err := bob.WebhookClear(ctx, wire.SessionRequest{Session: "desk"}); err != nil {
			t.Fatal(err)
		}
		stream, err := bob.Stream(ctx, "desk")
		if err != nil {
			t.Fatalf("attaching a stream after the webhook was cleared: %v", err)
		}
		_ = stream.Close()
	})
}

// TestPushScenarioWebhookOutageThenRecovery: a receiver that answers 5xx gets
// the same delivery again, in order, one at a time; when it recovers it
// receives every message exactly once, and a retry carried the delivery id of
// the first try.
func TestPushScenarioWebhookOutageThenRecovery(t *testing.T) {
	f := hookFixture(t)
	alice := sender(t, f)
	hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatGitHub)
	mustSubscribe(t, hook, scenarioTopic, "")

	hook.rcv.setStatus(http.StatusServiceUnavailable)
	postAll(t, alice, scenarioTopic, "m1", "m2", "m3")
	brokertest.Eventually(t, testTimeout, "three failed tries", func() bool { return len(hook.rcv.messageDeliveries()) >= 3 })
	if got := hook.rcv.take(); len(got) != 0 {
		t.Fatalf("the receiver accepted %d messages during the outage", len(got))
	}
	if n := f.b.Unread("bob", "desk"); n != 3 {
		t.Fatalf("unread during the outage = %d, want 3: nothing is acked without a 2xx", n)
	}

	hook.rcv.setStatus(http.StatusOK)
	wantBodies(t, "after the recovery", hook.Receive(testTimeout), "m1", "m2", "m3")
	wantBodies(t, "a second read", hook.Receive(testTimeout))

	first := ""
	ids := map[string]bool{}
	for _, a := range hook.rcv.messageDeliveries() {
		if a.status/100 == 2 {
			ids[a.deliveryID] = true
		}
		if first == "" {
			first = a.deliveryID
		}
	}
	if len(ids) != 3 {
		t.Fatalf("%d distinct delivery ids were accepted, want 3: %v", len(ids), ids)
	}
	// head of line: every failed try was of the first message, under its one id
	for _, a := range hook.rcv.messageDeliveries() {
		if a.status/100 != 2 && a.deliveryID != first {
			t.Fatalf("a retry carried %s, the first try %s", a.deliveryID, first)
		}
	}
}

// TestPushScenarioWebhookDisableAndReenable: a receiver that never answers
// well gets the webhook disabled after sustained failure, the messages stay
// in the log, and setting the webhook again delivers them.
func TestPushScenarioWebhookDisableAndReenable(t *testing.T) {
	f := hookFixture(t)
	alice := sender(t, f)
	hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatGitHub)
	hook.rcv.setStatus(http.StatusInternalServerError)
	if err := alice.Direct("bob/desk", text("kept")); err != nil {
		t.Fatal(err)
	}

	// Twenty failures in a row do not disable it while they span no time.
	brokertest.Eventually(t, testTimeout, "25 failed tries", func() bool { return len(hook.rcv.log()) >= 25 })
	if row := webhookRow(t, f, "bob", "desk"); !row.Disabled.IsZero() {
		t.Fatalf("disabled after %d failures within one instant", row.Failures)
	}
	f.b.Advance(time.Hour)
	brokertest.Eventually(t, testTimeout, "the webhook to be disabled", func() bool {
		return !webhookRow(t, f, "bob", "desk").Disabled.IsZero()
	})
	info, err := f.client("bob").WebhookShow(context.Background(), wire.SessionRequest{Session: "desk"})
	if err != nil {
		t.Fatal(err)
	}
	if info.Webhook.State != wire.WebhookStateDisabled || info.Webhook.DisabledReason != "status 500" {
		t.Fatalf("webhook = %+v, want disabled with the class of the failures", info.Webhook)
	}
	waitSink(t, f, "bob/desk", "")
	if n := f.b.Unread("bob", "desk"); n != 1 {
		t.Fatalf("unread = %d, want the message to wait in the log", n)
	}

	hook.rcv.setStatus(http.StatusOK)
	hook.register()
	wantBodies(t, "after the webhook is set again", hook.Receive(testTimeout), "kept")
	if row := webhookRow(t, f, "bob", "desk"); !row.Disabled.IsZero() || row.Failures != 0 {
		t.Fatalf("webhook after set = %+v, want it enabled with no failures", row)
	}
}

// TestPushScenarioWebhookRewindRedelivers: a rewind delivers the same
// messages again to the webhook, each under a new delivery id, so a receiver
// that dedupes by it shows the replay.
func TestPushScenarioWebhookRewindRedelivers(t *testing.T) {
	f := hookFixture(t)
	alice := sender(t, f)
	hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatGitHub)
	mustSubscribe(t, hook, scenarioTopic, "")
	postAll(t, alice, scenarioTopic, "m1", "m2")
	first := hook.Receive(testTimeout)
	wantBodies(t, "the first delivery", first, "m1", "m2")

	mustSubscribe(t, hook, scenarioTopic, "start")
	replay := hook.Receive(testTimeout)
	wantBodies(t, "the replay", replay, "m1", "m2")
	for i := range first {
		if first[i].ID != replay[i].ID {
			t.Fatalf("message %d has the id %s, the replay %s", i, first[i].ID, replay[i].ID)
		}
	}
	seen := map[string]bool{}
	for _, a := range hook.rcv.messageDeliveries() {
		if seen[a.deliveryID] {
			t.Fatalf("delivery id %s was used twice: a replay must carry a new one", a.deliveryID)
		}
		seen[a.deliveryID] = true
	}
	if len(seen) != 4 {
		t.Fatalf("%d delivery ids, want 4", len(seen))
	}
}

// TestPushScenarioWebhookStopsWhenTheTokenStops: a webhook works as the token
// that set it. When that token is logged out or its tokens are revoked, the
// webhook is disabled and nothing more is posted; the messages wait in the log.
func TestPushScenarioWebhookStopsWhenTheTokenStops(t *testing.T) {
	stops := []struct {
		name string
		stop func(t *testing.T, f *fixture)
	}{
		{"logout", func(t *testing.T, f *fixture) {
			if err := f.client("bob").Logout(context.Background()); err != nil {
				t.Fatalf("logout: %v", err)
			}
		}},
		{"tokens revoked", func(t *testing.T, f *fixture) {
			if revoked, err := f.b.Store().RevokeTokensFor("bob"); err != nil || revoked.Tokens == 0 {
				t.Fatalf("revoke the tokens of bob: revoked %+v, %v", revoked, err)
			}
		}},
	}
	for _, tt := range stops {
		t.Run(tt.name, func(t *testing.T) {
			// a GitHub broker: a static token cannot be logged out or revoked
			f := githubBroker(t, []string{"alice", "bob"}, brokertest.WithWebhooks(), brokertest.WithDeliveryBackoff(2*time.Millisecond))
			alice := sender(t, f)
			hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatGitHub)
			if err := alice.Direct("bob/desk", text("before")); err != nil {
				t.Fatal(err)
			}
			wantBodies(t, "before", hook.Receive(testTimeout), "before")
			attempts := len(hook.rcv.log())

			tt.stop(t, f)
			brokertest.Eventually(t, testTimeout, "the webhook to be disabled", func() bool {
				return !webhookRow(t, f, "bob", "desk").Disabled.IsZero()
			})
			if got := webhookRow(t, f, "bob", "desk").DisabledReason; got != "token no longer works" {
				t.Errorf("disabled reason = %q", got)
			}
			waitSink(t, f, "bob/desk", "")
			if err := alice.Direct("bob/desk", text("after")); err != nil {
				t.Fatal(err)
			}
			if n := f.b.Unread("bob", "desk"); n != 1 {
				t.Errorf("unread = %d, want the message to wait in the log", n)
			}
			// A worker that went on would post the message at its next step,
			// a few delivery backoffs at most: watch for a while.
			quietFor(t, quietWindow, "the receiver after the token stopped", func() int { return len(hook.rcv.log()) - attempts })
		})
	}
}

// TestPushScenarioWebhookTamperedBodyFailsTheSignature: both signature
// formats cover the body, and the standard one the id and timestamp too. A
// receiver that verifies refuses a delivery changed on the way and accepts the
// original.
func TestPushScenarioWebhookTamperedBodyFailsTheSignature(t *testing.T) {
	for _, format := range []string{webhook.FormatGitHub, webhook.FormatStandard} {
		t.Run(format, func(t *testing.T) {
			f := hookFixture(t)
			alice := sender(t, f)
			hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, format)
			if err := alice.Direct("bob/desk", text("pay 10")); err != nil {
				t.Fatal(err)
			}
			wantBodies(t, "the delivery", hook.Receive(testTimeout), "pay 10")
			orig := hook.rcv.messageDeliveries()[0]
			if orig.sigErr != nil {
				t.Fatalf("the real delivery did not verify: %v", orig.sigErr)
			}

			resend := func(header http.Header, body []byte) int {
				t.Helper()
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, hook.rcv.URL(), bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header = header.Clone()
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			// What follows checks the documented recipe (the receiver's own
			// verification, as the guide gives it) against a delivery the
			// broker signed: only the check of the original above depends on
			// the broker.
			tampered := bytes.Replace(orig.body, []byte("pay 10"), []byte("pay 99"), 1)
			if bytes.Equal(tampered, orig.body) {
				t.Fatal("the body does not hold the text to change")
			}
			if got := resend(orig.header, tampered); got != http.StatusUnauthorized {
				t.Errorf("a changed body was answered %d, want 401", got)
			}
			if format == webhook.FormatStandard {
				header := orig.header.Clone()
				header.Set("webhook-timestamp", "1")
				if got := resend(header, orig.body); got != http.StatusUnauthorized {
					t.Errorf("a changed timestamp was answered %d, want 401", got)
				}
			}
			if got := hook.rcv.take(); len(got) != 0 {
				t.Errorf("the receiver accepted %d tampered deliveries", len(got))
			}
			if got := resend(orig.header, orig.body); got != http.StatusOK {
				t.Errorf("the original was answered %d, want 200", got)
			}
		})
	}
}

// TestPushScenarioWebhookStandardFormatAndTest: the standard format delivers
// every kind of message, and webhook test signs a test delivery the receiver
// verifies and that carries no message.
func TestPushScenarioWebhookStandardFormatAndTest(t *testing.T) {
	f := hookFixture(t)
	alice := sender(t, f)
	hook := startWebhook(t, f.b, driverConfig{login: "bob", session: "desk"}, webhook.FormatStandard)
	mustSubscribe(t, hook, scenarioTopic, "")
	if err := alice.Direct("bob/desk", text("direct")); err != nil {
		t.Fatal(err)
	}
	postAll(t, alice, scenarioTopic, "topic")
	if err := alice.Broadcast(text("broadcast")); err != nil {
		t.Fatal(err)
	}
	got := hook.Receive(testTimeout)
	bodies := bodiesOf(got)
	slices.Sort(bodies)
	if want := []string{"broadcast", "direct", "topic"}; !slices.Equal(bodies, want) {
		t.Fatalf("bodies = %q, want %q", bodies, want)
	}

	reply, err := f.client("bob").WebhookTest(context.Background(), wire.SessionRequest{Session: "desk"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Status != http.StatusOK || reply.Error != "" {
		t.Fatalf("webhook test = %+v", reply)
	}
	var tests int
	for _, a := range hook.rcv.log() {
		if a.kind == "test" {
			tests++
			if a.sigErr != nil || !strings.HasPrefix(a.deliveryID, "test_") {
				t.Errorf("the test delivery = %+v", a)
			}
		}
	}
	if tests != 1 {
		t.Fatalf("the receiver got %d test deliveries, want 1", tests)
	}
	if got := hook.rcv.take(); len(got) != 0 {
		t.Fatalf("a test delivery was shown as a message: %+v", got)
	}
}

// TestPushScenarioBrokerCheckSurfacesDropInvalid: the broker is the receiver
// on the webhook and the remote MCP, so it drops a record that fails rule 1
// (a record no API call could have made) before it shows it, and acks it.
func TestPushScenarioBrokerCheckSurfacesDropInvalid(t *testing.T) {
	for _, rf := range append([]factory{webhookFactory}, remoteFactories...) {
		t.Run(rf.name, func(t *testing.T) {
			f := hookFixture(t, facadeFor(rf)...)
			f.wantFacade(t, usesFacade(rf))
			alice := sender(t, f)
			r := bobSession(t, f, rf, "recv")
			mustSubscribe(t, r, scenarioTopic, "")
			// a record with no valid payload, straight into the log
			_, err := f.b.Store().Append(store.MessageRow{
				ID: "forged-record-000001", Log: wire.LogRef{Kind: wire.KindTopic, Name: scenarioTopic},
				Sender: "alice/s1", Payload: []byte(`{"n":1}`),
			}, true)
			if err != nil {
				t.Fatal(err)
			}
			postAll(t, alice, scenarioTopic, "fine")

			got := r.Receive(testTimeout)
			wantBodies(t, "the messages shown", got, "fine")
			for _, m := range got {
				if m.ID == "forged-record-000001" {
					t.Fatalf("the invalid record was shown: %+v", m)
				}
			}
			// the remote MCP acks with the next drain
			wantBodies(t, "a second read", r.Receive(testTimeout))
			brokertest.Eventually(t, testTimeout, "the invalid record to be acked", func() bool {
				return f.b.Unread("bob", "recv") == 0
			})
		})
	}
}

// TestPushScenarioRemoteMCPDrainIsAtLeastOnce: a drain that leaves the ack out
// returns the same messages again, and the one that passes it moves on, in
// both protocol shapes.
func TestPushScenarioRemoteMCPDrainIsAtLeastOnce(t *testing.T) {
	for _, rf := range remoteFactories {
		t.Run(rf.name, func(t *testing.T) {
			f := hookFixture(t, facadeFor(rf)...)
			f.wantFacade(t, usesFacade(rf))
			alice := sender(t, f)
			r := bobSession(t, f, rf, "recv").(*mcpDriver)
			if err := alice.Direct("bob/recv", text("once")); err != nil {
				t.Fatal(err)
			}
			wantBodies(t, "the first drain", r.Receive(testTimeout), "once")
			r.ack = "" // the host lost the ack: nothing is acknowledged
			wantBodies(t, "the drain without the ack", r.Receive(testTimeout), "once")
			wantBodies(t, "the drain with the ack", r.Receive(testTimeout))
			if n := f.b.Unread("bob", "recv"); n != 0 {
				t.Fatalf("unread = %d after the ack", n)
			}
		})
	}
}

// TestPushScenarioRemoteMCPSendsUnsigned: what the remote MCP sends is
// unsigned, and every other surface shows it as attested.
func TestPushScenarioRemoteMCPSendsUnsigned(t *testing.T) {
	for _, sf := range remoteFactories {
		t.Run(sf.name, func(t *testing.T) {
			f := hookFixture(t, facadeFor(sf)...)
			f.wantFacade(t, usesFacade(sf))
			s := sf.start(t, f.b, driverConfig{login: "alice", session: "send"})
			r := apiFactory.start(t, f.b, driverConfig{login: "bob", session: "recv"})
			if err := s.Direct("bob/recv", text("from the remote mcp")); err != nil {
				t.Fatal(err)
			}
			got := r.Receive(testTimeout)
			wantBodies(t, "the api", got, "from the remote mcp")
			if got[0].From != "alice/send" || got[0].Tier != "attested" {
				t.Fatalf("message = %+v, want attested from alice/send", got[0])
			}
		})
	}
}

// TestPushScenarioRemoteMCPStopsWithTheToken: a revoked token is refused on
// the next call to the remote MCP, in both protocol shapes.
func TestPushScenarioRemoteMCPStopsWithTheToken(t *testing.T) {
	for _, rf := range remoteFactories {
		t.Run(rf.name, func(t *testing.T) {
			f := hookFixture(t, facadeFor(rf)...)
			f.wantFacade(t, usesFacade(rf))
			d := rf.start(t, f.b, driverConfig{login: "alice", session: "s"}).(*mcpDriver)
			if err := d.Post(scenarioTopic, text("before")); err != nil {
				t.Fatalf("a post before the revocation: %v", err)
			}
			if _, err := f.b.Store().RevokeToken(identity.HashToken(f.b.Token("alice"))); err != nil {
				t.Fatal(err)
			}
			for name, call := range map[string]func() error{
				"post":      func() error { return d.Post(scenarioTopic, text("after")) },
				"subscribe": func() error { return d.Subscribe(scenarioTopic, "") },
				"drain": func() error {
					_, _, err := d.drain()
					return err
				},
			} {
				if err := call(); err == nil || !strings.Contains(err.Error(), wire.CodeUnauthorized) {
					t.Errorf("%s after the revocation returned %v, want %s", name, err, wire.CodeUnauthorized)
				}
			}
			if head := head(t, f.client("bob"), scenarioTopic); head != 1 {
				t.Errorf("the topic has %d messages, want the one from before the revocation", head)
			}
		})
	}
}

// Compile-time checks that the drivers are drivers.
var (
	_ Driver = (*webhookDriver)(nil)
	_ Driver = (*mcpDriver)(nil)
)

// quietWindow is how long quietFor watches. It is a bound on a negative
// check, not a wait for a result: it is many delivery backoffs of the
// fixtures (2 ms) long.
const quietWindow = 200 * time.Millisecond

// quietFor fails the test when count reports anything during the window.
func quietFor(t *testing.T, window time.Duration, what string, count func() int) {
	t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if n := count(); n != 0 {
			t.Errorf("%s: %d requests, want none", what, n)
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestPushScenarioOAuthDriverRefreshesAnExpiredToken: the OAuth drivers of
// the remote MCP refresh on a 401 invalid_token and retry, as a host does, so
// a fixture that moves the clock by hours keeps working in both shapes.
func TestPushScenarioOAuthDriverRefreshesAnExpiredToken(t *testing.T) {
	for _, rf := range []factory{mcpOAuthClassicFactory, mcpOAuthStatelessFactory} {
		t.Run(rf.name, func(t *testing.T) {
			f := hookFixture(t, facadeFor(rf)...)
			f.wantFacade(t, usesFacade(rf))
			d := rf.start(t, f.b, driverConfig{login: "alice", session: "s"}).(*mcpDriver)
			before := d.oc.Tokens().AccessToken
			f.b.Advance(2 * time.Hour)
			if err := d.Post(scenarioTopic, text("after the expiry")); err != nil {
				t.Fatalf("a post after the access token expired: %v", err)
			}
			if after := d.oc.Tokens().AccessToken; after == before || after == "" {
				t.Fatalf("the access token was not refreshed")
			}
		})
	}
}
