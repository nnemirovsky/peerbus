package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/claudeplugin"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// healthy is a report of a logged-in, reachable broker with an existing
// session and no sink, not under the plugin.
func healthy() statusReport {
	return statusReport{
		Versions: statusVersions{Plugin: statusVersion{State: versionNone}},
		Broker:   statusBroker{URL: "http://broker.example", Reachable: true},
		Identity: statusIdentity{LoggedIn: true, Login: "alice", TokenFrom: SourceFile},
		Session:  statusSession{Name: "laptop", Peer: "alice/laptop", Exists: true},
	}
}

func TestModeOf(t *testing.T) {
	plugin := statusVersion{Version: "1.0.0", State: versionOK}
	tests := []struct {
		name   string
		change func(*statusReport)
		want   string
	}{
		{"pull", func(*statusReport) {}, modePull},
		{"follow", func(r *statusReport) { r.Session.Sink = wire.SinkStream }, modeFollow},
		{"webhook", func(r *statusReport) { r.Session.Sink = wire.SinkWebhook }, modeWebhook},
		{"webhook beats the plugin", func(r *statusReport) {
			r.Session.Sink, r.Versions.Plugin = wire.SinkWebhook, plugin
		}, modeWebhook},
		{"cc-drain", func(r *statusReport) { r.Versions.Plugin = plugin }, modeCCDrain},
		{"cc-drain for a dev plugin", func(r *statusReport) {
			r.Versions.Plugin = statusVersion{Version: "1.0.0", State: versionDev}
		}, modeCCDrain},
		{"cc-push", func(r *statusReport) {
			r.Versions.Plugin, r.Session.Sink = plugin, wire.SinkStream
		}, modeCCPush},
		{"no broker address", func(r *statusReport) { r.Broker = statusBroker{} }, modeSetupNeeded},
		{"no token", func(r *statusReport) { r.Identity = statusIdentity{} }, modeSetupNeeded},
		{"unreachable", func(r *statusReport) { r.Broker.Reachable = false }, modeBrokerUnreachable},
		{"no address beats unreachable", func(r *statusReport) {
			r.Broker = statusBroker{}
		}, modeSetupNeeded},
		{"incompatible", func(r *statusReport) { r.Broker.Incompatible = true }, modeBrokerIncompat},
		{"incompatible beats a refused token", func(r *statusReport) {
			r.Broker.Incompatible, r.Identity = true, statusIdentity{TokenFrom: SourceFile, Refused: true}
		}, modeBrokerIncompat},
		{"refused token", func(r *statusReport) {
			r.Identity = statusIdentity{TokenFrom: SourceFile, Refused: true}
		}, modeSetupNeeded},
		{"whoami timeout is not setup", func(r *statusReport) {
			r.Identity = statusIdentity{TokenFrom: SourceFile, CheckFailed: true}
			r.Session = statusSession{Name: "laptop", Error: "cannot look the session up without a working login"}
		}, modeBrokerUnreachable},
		{"failed session list is not no-session", func(r *statusReport) {
			r.Session = statusSession{Name: "laptop", LookupFailed: true}
		}, modeBrokerUnreachable},
		{"lookup failure beats the missing session name", func(r *statusReport) {
			r.Session = statusSession{LookupFailed: true}
		}, modeBrokerUnreachable},
		{"not logged in without a reason", func(r *statusReport) { r.Identity.LoggedIn = false }, modeSetupNeeded},
		{"no session name", func(r *statusReport) { r.Session = statusSession{} }, modeNoSession},
		{"session not on the broker", func(r *statusReport) { r.Session.Exists = false }, modeNoSession},
		{"no session under the plugin", func(r *statusReport) {
			r.Versions.Plugin, r.Session = plugin, statusSession{}
		}, modeNoSession},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := healthy()
			tt.change(&rep)
			if got := modeOf(rep); got != tt.want {
				t.Fatalf("modeOf = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestModeOfCoversEveryValue: the table above reaches all nine modes.
func TestModeOfCoversEveryValue(t *testing.T) {
	seen := map[string]bool{}
	for _, mut := range []func(*statusReport){
		func(r *statusReport) { r.Broker = statusBroker{} },
		func(r *statusReport) { r.Broker.Reachable = false },
		func(r *statusReport) { r.Broker.Incompatible = true },
		func(r *statusReport) { r.Session = statusSession{} },
		func(r *statusReport) { r.Session.Sink = wire.SinkWebhook },
		func(r *statusReport) {
			r.Versions.Plugin, r.Session.Sink = statusVersion{State: versionOK}, wire.SinkStream
		},
		func(r *statusReport) { r.Versions.Plugin = statusVersion{State: versionOK} },
		func(r *statusReport) { r.Session.Sink = wire.SinkStream },
		func(*statusReport) {},
	} {
		rep := healthy()
		mut(&rep)
		seen[modeOf(rep)] = true
	}
	if len(seen) != 9 {
		t.Fatalf("reached %d modes: %v", len(seen), seen)
	}
}

// statusPaths lists the JSON paths of every value of v, with [] for an array
// element and .name for a member.
func statusPaths(t *testing.T, raw []byte) map[string]bool {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				out[p] = true
				walk(p, e)
			}
		case []any:
			for _, e := range x {
				out[prefix+"[]"] = true
				walk(prefix+"[]", e)
			}
		}
	}
	walk("", v)
	return out
}

// contractPaths are the names the skills read (see "The --json contract").
var contractPaths = []string{
	"mode", "problems[]", "version",
	"versions.plugin.version", "versions.plugin.state", "versions.plugin.note",
	"versions.binary.version", "versions.binary.state", "versions.binary.note",
	"versions.broker.version", "versions.broker.state", "versions.broker.note",
	"broker.url", "broker.reachable", "broker.incompatible", "broker.error", "broker.mismatch", "broker.require_signed",
	"identity.logged_in", "identity.refused", "identity.check_failed", "identity.login", "identity.error",
	"session.name", "session.peer", "session.exists", "session.sink", "session.lookup_failed", "session.error",
	"session.webhook.state", "session.webhook.url", "session.webhook.failures", "session.webhook.last_ok_at",
	"session.webhook.last_error", "session.webhook.disabled_at", "session.webhook.disabled_reason",
	"session.webhook.inactive_reason",
	"subscriptions[].log", "subscriptions[].unread",
	"signing.ssh_fingerprint", "signing.ssh_published", "signing.ssh_error", "signing.accept", "signing.sender_keys",
	"signing.pins.keys", "signing.pins.logins",
}

// mayBeAbsent are the contract paths an empty report leaves out; every other
// path is always present.
var mayBeAbsent = map[string]bool{
	"problems[]": true, "versions.plugin.version": true, "versions.plugin.note": true,
	"versions.binary.note": true, "versions.broker.version": true, "versions.broker.note": true,
	"broker.incompatible": true, "broker.error": true, "broker.mismatch": true, "broker.require_signed": true,
	"identity.refused": true, "identity.check_failed": true, "identity.login": true, "identity.error": true,
	"session.name": true, "session.peer": true, "session.lookup_failed": true, "session.error": true,
	"session.webhook.state": true, "session.webhook.url": true, "session.webhook.failures": true,
	"session.webhook.last_ok_at": true, "session.webhook.last_error": true, "session.webhook.disabled_at": true,
	"session.webhook.disabled_reason": true, "session.webhook.inactive_reason": true,
	"subscriptions[].log": true, "subscriptions[].unread": true,
	"signing.ssh_fingerprint": true, "signing.ssh_published": true, "signing.ssh_error": true,
	"signing.pins.keys": true, "signing.pins.logins": true,
}

// filledReport is a report with every field set.
func filledReport() statusReport {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	yes := true
	return statusReport{
		Version: "1.0.0", Mode: modeWebhook, Problems: []string{"a problem"},
		Versions: statusVersions{
			Plugin: statusVersion{Version: "1.0.0", State: versionOK, Note: "n"},
			Binary: statusVersion{Version: "1.0.0", State: versionOK, Note: "n"},
			Broker: statusVersion{Version: "1.0.0", State: versionOK, Note: "n"},
		},
		Broker:   statusBroker{URL: "http://broker.example", Reachable: true, Incompatible: true, Error: "e", Mismatch: "m", RequireSigned: &yes},
		Identity: statusIdentity{LoggedIn: true, Refused: true, CheckFailed: true, Login: "alice", Error: "e"},
		Session: statusSession{
			Name: "laptop", Peer: "alice/laptop", Exists: true, LookupFailed: true, Sink: wire.SinkWebhook, Error: "e",
			Webhook: &wire.WebhookInfo{
				URL: "https://hooks.example/x", State: wire.WebhookStateFailing, InactiveReason: "key", Failures: 2,
				LastOKAt: &now, LastError: "timeout", DisabledAt: &now, DisabledReason: "unauthorized",
			},
		},
		Subscriptions: []wire.Subscription{{Log: wire.LogRef{Kind: wire.KindDirect}, Unread: 1}},
		Signing: statusSigning{
			SSHFingerprint: "SHA256:x", SSHPublished: "yes", SSHError: "e", Accept: "any", SenderKeys: "pins",
			Pins: statusPins{Keys: 2, Logins: []string{"alice", "bob"}},
		},
	}
}

func TestStatusJSONContract(t *testing.T) {
	filled := filledReport()
	raw, err := json.Marshal(filled)
	if err != nil {
		t.Fatal(err)
	}
	got := statusPaths(t, raw)
	for _, p := range contractPaths {
		if !got[p] {
			t.Errorf("a filled report lacks the contract path %q", p)
		}
	}

	// an empty report: nothing configured
	env := newCLIEnv(t)
	empty := statusPaths(t, []byte(runCLI(t, env, "status", "--json").wantCode(t, 0).stdout))
	for _, p := range contractPaths {
		if !empty[p] && !mayBeAbsent[p] {
			t.Errorf("an empty report leaves out %q, which is not allowed to be absent", p)
		}
	}
	for p := range mayBeAbsent {
		found := false
		for _, c := range contractPaths {
			found = found || c == p
		}
		if !found {
			t.Errorf("%q is allowed to be absent but is no contract path", p)
		}
	}
}

func TestWebhookHealthLine(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name string
		info wire.WebhookInfo
		want string
	}{
		{
			"fresh",
			wire.WebhookInfo{URL: "https://hooks.example/a", State: wire.WebhookStateActive},
			"https://hooks.example/a, active: last ok never",
		},
		{
			"healthy",
			wire.WebhookInfo{URL: "https://hooks.example/a", State: wire.WebhookStateActive, LastOKAt: &at},
			"https://hooks.example/a, active: last ok 2026-01-02T03:04:05Z",
		},
		{"every part", wire.WebhookInfo{
			URL: "https://hooks.example/a", State: wire.WebhookStateDisabled, Failures: 7, LastOKAt: &at,
			LastError: "timeout", DisabledAt: &at, DisabledReason: "unauthorized",
		}, "https://hooks.example/a, disabled: 7 failures, last ok 2026-01-02T03:04:05Z, last error timeout, " +
			"disabled 2026-01-02T03:04:05Z (unauthorized)"},
		{
			"disabled without a reason",
			wire.WebhookInfo{URL: "u", State: wire.WebhookStateDisabled, DisabledAt: &at},
			"u, disabled: last ok never, disabled 2026-01-02T03:04:05Z",
		},
		{
			"disabled at a time the broker did not give",
			wire.WebhookInfo{URL: "u", State: wire.WebhookStateDisabled},
			"u, disabled: last ok never, disabled at an unknown time",
		},
		{
			// the state decides, as in `webhook show`
			"a disable time on a webhook that is not disabled",
			wire.WebhookInfo{URL: "u", State: wire.WebhookStateActive, DisabledAt: &at, DisabledReason: "unauthorized"},
			"u, active: last ok never",
		},
		{
			"inactive",
			wire.WebhookInfo{URL: "u", State: wire.WebhookStateInactive, InactiveReason: wire.InactiveKey},
			"u, inactive: this broker's key cannot open the stored webhook, last ok never",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := webhookHealth(tt.info); got != tt.want {
				t.Fatalf("webhookHealth = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPinsText(t *testing.T) {
	for _, tt := range []struct {
		pins statusPins
		want string
	}{
		{statusPins{}, "none"},
		{statusPins{Keys: 1, Logins: []string{"alice"}}, "1 key for alice"},
		{statusPins{Keys: 3, Logins: []string{"alice", "bob"}}, "3 keys for alice, bob"},
	} {
		if got := pinsText(tt.pins); got != tt.want {
			t.Errorf("pinsText(%+v) = %q, want %q", tt.pins, got, tt.want)
		}
	}
}

// pinKey pins a fresh key for login on the broker env talks to.
func pinSeededKey(t *testing.T, env *cliEnv, brokerURL, login string, seed byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := authLine(sshPub, "test")
	err = UpdatePins(t.Context(), env.configDir(), func(p *keys.Pins) (bool, error) {
		_, err := p.Add(brokerKey(brokerURL), login, line)
		return true, err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestStatusPins(t *testing.T) {
	b := brokertest.New(t)
	env := loggedInEnv(t, b)
	rep := statusJSON(t, env)
	if rep.Signing.Pins.Keys != 0 || len(rep.Signing.Pins.Logins) != 0 {
		t.Fatalf("pins = %+v", rep.Signing.Pins)
	}
	if out := runCLI(t, env, "status").wantCode(t, 0).stdout; !strings.Contains(out, "\npins:     none\n") {
		t.Fatalf("human output:\n%s", out)
	}

	pinSeededKey(t, env, b.URL(), "alice", 1)
	if out := runCLI(t, env, "status").wantCode(t, 0).stdout; !strings.Contains(out, "\npins:     1 key for alice\n") {
		t.Fatalf("one login:\n%s", out)
	}

	pinSeededKey(t, env, b.URL(), "bob", 2)
	pinSeededKey(t, env, b.URL(), "bob", 3)
	// a pin of another broker is invisible
	pinSeededKey(t, env, "http://other.example", "carol", 4)
	rep = statusJSON(t, env)
	if rep.Signing.Pins.Keys != 3 || strings.Join(rep.Signing.Pins.Logins, ",") != "alice,bob" {
		t.Fatalf("pins = %+v", rep.Signing.Pins)
	}
	if out := runCLI(t, env, "status").wantCode(t, 0).stdout; !strings.Contains(out, "\npins:     3 keys for alice, bob\n") {
		t.Fatalf("several logins:\n%s", out)
	}
}

func TestStatusCorruptPinsIsAProblem(t *testing.T) {
	b := brokertest.New(t)
	env := loggedInEnv(t, b)
	if err := writeFile(env.configDir(), pinsFile, "{not json"); err != nil {
		t.Fatal(err)
	}
	rep := statusJSON(t, env)
	if len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], pinsFile) {
		t.Fatalf("problems = %q", rep.Problems)
	}
}

// loggedInEnv is a logged-in env with the session laptop.
func loggedInEnv(t *testing.T, b *brokertest.Broker) *cliEnv {
	t.Helper()
	return userWithSession(t, b, "alice", "laptop")
}

// TestStatusModeAgainstABroker: the mode of a real status run.
func TestStatusModeAgainstABroker(t *testing.T) {
	t.Run("pull", func(t *testing.T) {
		b := brokertest.New(t)
		env := loggedInEnv(t, b)
		if rep := statusJSON(t, env); rep.Mode != modePull {
			t.Fatalf("mode = %q", rep.Mode)
		}
		if out := runCLI(t, env, "status", "--json").wantCode(t, 0).stdout; !strings.Contains(out, `"mode":"pull"`) {
			t.Fatalf("output %s", out)
		}
	})
	t.Run("follow", func(t *testing.T) {
		b := brokertest.New(t)
		env := loggedInEnv(t, b)
		out := newFollowOutput()
		cancel, done := runFollow(t, env, out)
		b.WaitAttached("alice/laptop", true)
		rep := statusJSON(t, env)
		cancel()
		waitDone(t, done)
		if rep.Mode != modeFollow || rep.Session.Sink != wire.SinkStream {
			t.Fatalf("mode = %q, session = %+v", rep.Mode, rep.Session)
		}
	})
	t.Run("webhook", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		t.Cleanup(srv.Close)
		_, env := webhookUser(t, srv.URL)
		setHook(t, env, srv.URL+hookPath).wantCode(t, 0)
		rep := statusJSON(t, env)
		if rep.Mode != modeWebhook {
			t.Fatalf("mode = %q", rep.Mode)
		}
		out := runCLI(t, env, "status").wantCode(t, 0).stdout
		if !strings.Contains(out, ", active: last ok ") {
			t.Fatalf("webhook line:\n%s", out)
		}
	})
	t.Run("cc-drain", func(t *testing.T) {
		b := brokertest.New(t)
		env := loggedInEnv(t, b)
		withBinaryVersion(t, "1.0.0")
		env.set(version.EnvPluginVersion, "1.0.0")
		if rep := statusJSON(t, env); rep.Mode != modeCCDrain || rep.Versions.Plugin.State != versionOK {
			t.Fatalf("mode = %q, versions = %+v", rep.Mode, rep.Versions)
		}
	})
	t.Run("setup-needed with a token the broker refuses", func(t *testing.T) {
		b := brokertest.New(t)
		env := newCLIEnv(t)
		env.set(EnvURL, b.URL())
		env.set(EnvToken, "a-token-this-broker-never-issued-0123456789")
		env.set(EnvSession, "laptop")
		rep := statusJSON(t, env)
		if rep.Mode != modeSetupNeeded || !rep.Identity.Refused || rep.Identity.CheckFailed || rep.Session.LookupFailed {
			t.Fatalf("mode = %q, identity = %+v, session = %+v", rep.Mode, rep.Identity, rep.Session)
		}
	})
	t.Run("setup-needed without anything", func(t *testing.T) {
		if rep := statusJSON(t, newCLIEnv(t)); rep.Mode != modeSetupNeeded {
			t.Fatalf("mode = %q", rep.Mode)
		}
	})
	t.Run("broker-unreachable", func(t *testing.T) {
		env := newCLIEnv(t)
		if err := SaveCredentials(env.configDir(), Credentials{URL: deadURL(t), Token: "t0k3n", Login: "alice"}); err != nil {
			t.Fatal(err)
		}
		env.set(EnvSession, "laptop")
		rep := statusJSON(t, env)
		if rep.Mode != modeBrokerUnreachable || rep.Broker.Incompatible {
			t.Fatalf("mode = %q, broker = %+v", rep.Mode, rep.Broker)
		}
	})
	t.Run("no-session", func(t *testing.T) {
		b := brokertest.New(t)
		env := user(t, b, "alice")
		if rep := statusJSON(t, env); rep.Mode != modeNoSession {
			t.Fatalf("mode = %q", rep.Mode)
		}
	})
}

// TestStatusNoSessionUnderThePlugin: the plugin's adapter names its own
// session, and status says how to pass it.
func TestStatusNoSessionUnderThePlugin(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")
	withBinaryVersion(t, "1.0.0")
	env.set(version.EnvPluginVersion, "1.0.0")
	rep := statusJSON(t, env)
	if rep.Mode != modeNoSession || !strings.Contains(rep.Session.Error, EnvSession) || !strings.Contains(rep.Session.Error, "bus_peers") {
		t.Fatalf("mode = %q, session = %+v", rep.Mode, rep.Session)
	}
	env.vars[version.EnvPluginVersion] = ""
	if rep := statusJSON(t, env); rep.Session.Error != hintNoSession {
		t.Fatalf("outside the plugin: %q", rep.Session.Error)
	}
}

// brokerStub answers every request with the given status, the body of a
// plain page, and the same for the other paths.
func brokerStub(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestStatusIncompatibleBroker(t *testing.T) {
	t.Run("info 404 is no v2 broker", func(t *testing.T) {
		srv := brokerStub(t, http.NotFound)
		env := newCLIEnv(t)
		env.set(EnvURL, srv.URL)
		env.set(EnvToken, "a-token-this-broker-never-issued-0123456789")
		env.set(EnvSession, "laptop")
		rep := statusJSON(t, env)
		if !rep.Broker.Reachable || !rep.Broker.Incompatible || rep.Mode != modeBrokerIncompat {
			t.Fatalf("mode = %q, broker = %+v", rep.Mode, rep.Broker)
		}
		out := runCLI(t, env, "status").wantCode(t, 0).stdout
		if !strings.Contains(out, "answered, but is not a peerbus v2 broker") || !strings.Contains(out, "not a peerbus v2 broker\n") {
			t.Fatalf("human output:\n%s", out)
		}
	})
	t.Run("info 500 is unreachable", func(t *testing.T) {
		srv := brokerStub(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
		env := newCLIEnv(t)
		env.set(EnvURL, srv.URL)
		env.set(EnvToken, "t0k3n")
		rep := statusJSON(t, env)
		if rep.Broker.Reachable || rep.Broker.Incompatible || rep.Mode != modeBrokerUnreachable {
			t.Fatalf("mode = %q, broker = %+v", rep.Mode, rep.Broker)
		}
	})
	t.Run("another protocol", func(t *testing.T) {
		env := newCLIEnv(t)
		env.set(EnvURL, infoServer(t, version.Version, "v3").URL)
		env.set(EnvToken, "t0k3n")
		rep := statusJSON(t, env)
		if !rep.Broker.Incompatible || rep.Mode != modeBrokerIncompat {
			t.Fatalf("mode = %q, broker = %+v", rep.Mode, rep.Broker)
		}
	})
}

// TestStatusLookupFailures: an answer that may pass is no reason to set
// anything up. A whoami that fails so is the identity's failure; the session
// is then not looked up, so its lookup did not fail.
func TestStatusLookupFailures(t *testing.T) {
	b := brokertest.New(t)
	ensureSession(t, b, "laptop")
	tests := []struct {
		name string
		fail string // the path that answers 503
	}{
		{"whoami", wire.PathWhoAmI},
		{"session list", wire.PathSessionList},
		{"subscriptions", wire.PathSubscriptions},
		{"webhook show", wire.PathWebhookShow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := failingProxy(t, b.URL(), tt.fail)
			e := newCLIEnv(t)
			e.set(EnvURL, srv.URL)
			e.set(EnvToken, b.Token("alice"))
			e.set(EnvSession, "laptop")
			rep := statusJSON(t, e)
			whoami := tt.fail == wire.PathWhoAmI
			if rep.Identity.CheckFailed != whoami || rep.Session.LookupFailed == whoami || rep.Mode != modeBrokerUnreachable {
				t.Fatalf("mode = %q, identity = %+v, session = %+v", rep.Mode, rep.Identity, rep.Session)
			}
			if rep.Identity.Refused {
				t.Fatalf("identity = %+v", rep.Identity)
			}
		})
	}
}

// TestStatusDisabledWebhookIsNoSink: a real status run after the broker
// disabled a session's webhook reports no sink, so the mode reads pull (or
// cc-drain under the plugin), and the webhook's state says why push stopped.
func TestStatusDisabledWebhookIsNoSink(t *testing.T) {
	gone := receiverServer(t, http.StatusGone)
	b, env := webhookUser(t, gone.URL)
	setHook(t, env, gone.URL+hookPath).wantCode(t, 0)
	if rep := statusJSON(t, env); rep.Mode != modeWebhook {
		t.Fatalf("before the disable: mode = %q", rep.Mode)
	}
	bob := userWithSession(t, b, "bob", "desk")
	runCLI(t, bob, "send", "--to", "alice/laptop", "hello").wantCode(t, 0)
	brokertest.Eventually(t, 10*time.Second, "the webhook to be disabled", func() bool {
		rep := statusJSON(t, env)
		return rep.Session.Webhook != nil && rep.Session.Webhook.State == wire.WebhookStateDisabled
	})

	rep := statusJSON(t, env)
	if rep.Mode != modePull || rep.Session.Sink != "" {
		t.Fatalf("mode = %q, session = %+v", rep.Mode, rep.Session)
	}
	withBinaryVersion(t, "1.0.0")
	env.set(version.EnvPluginVersion, "1.0.0")
	if rep := statusJSON(t, env); rep.Mode != modeCCDrain || rep.Session.Webhook.State != wire.WebhookStateDisabled {
		t.Fatalf("under the plugin: mode = %q, session = %+v", rep.Mode, rep.Session)
	}
}

// failingProxy forwards to target and answers 503 for one path.
func failingProxy(t *testing.T, target, path string) *httptest.Server {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestSkillsNameOnlyStatusPaths: every status --json path that the skills
// and the agents snippet name (a code span such as `session.webhook.state`)
// is in a filled report and in the contract.
func TestSkillsNameOnlyStatusPaths(t *testing.T) {
	raw, err := json.Marshal(filledReport())
	if err != nil {
		t.Fatal(err)
	}
	paths := statusPaths(t, raw)
	pathRE := regexp.MustCompile("`([a-z_]+(?:\\.[a-z_]+)+)`")
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, "skills", "*", "SKILL.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no skills found: %v", err)
	}
	files = append(files, filepath.Join(root, filepath.FromSlash(claudeplugin.AgentsSnippet)))
	named := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pathRE.FindAllStringSubmatch(string(b), -1) {
			p := m[1]
			top, _, _ := strings.Cut(p, ".")
			if !paths[top] {
				continue // not a status path, such as body.type of a webhook
			}
			named++
			if !paths[p] {
				t.Errorf("%s names %q, which status --json does not have", f, p)
			}
			if !slices.Contains(contractPaths, p) {
				t.Errorf("%s names %q, which is no contract path", f, p)
			}
		}
	}
	if named == 0 {
		t.Fatal("the skills name no status path: the extraction is broken")
	}
}
