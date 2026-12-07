package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// loggedIn logs alice in to b in env.
func loggedIn(t *testing.T, env *cliEnv, b *brokertest.Broker) {
	t.Helper()
	env.stdin = b.Token("alice")
	runCLI(t, env, "login", "--url", b.URL()).wantCode(t, 0)
}

// ensureSession creates alice's session on the broker.
func ensureSession(t *testing.T, b *brokertest.Broker, name string) {
	t.Helper()
	c := client.New(b.URL(), b.Token("alice"))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: name}); err != nil {
		t.Fatal(err)
	}
}

func statusJSON(t *testing.T, env *cliEnv, args ...string) statusReport {
	t.Helper()
	r := runCLI(t, env, append([]string{"status", "--json"}, args...)...).wantCode(t, 0)
	var rep statusReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("status --json printed %q: %v", r.stdout, err)
	}
	return rep
}

// TestStatusFullyConfigured: broker, identity, session, subscriptions and
// signing are all reported.
func TestStatusFullyConfigured(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	ensureSession(t, b, "laptop")
	env.set(EnvSession, "laptop")
	env.stdin = secret32
	runCLI(t, env, "hmac", "set").wantCode(t, 0)

	r := runCLI(t, env, "status").wantCode(t, 0)
	for _, want := range []string{
		"peerbus " + version.Version,
		"broker:   " + b.URL() + " (credentials file), protocol v2, version " + version.Version + ", static provider",
		"identity: alice (static, admitted via static; token from the credentials file, never expires)",
		"session:  alice/laptop (environment), no stream attached",
		"subscriptions:",
		"inbox",
		"broadcast",
		"signing:  hmac-sha256 (secret from the credentials file)",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "mismatch") || strings.Contains(r.stdout, "problem") {
		t.Errorf("status reports a problem that is not there:\n%s", r.stdout)
	}
}

// TestStatusJSONShape: the JSON object has the documented members and the
// subscriptions are an array even when empty.
func TestStatusJSONShape(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	ensureSession(t, b, "laptop")
	env.set(EnvSession, "laptop")

	r := runCLI(t, env, "status", "--json").wantCode(t, 0)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &raw); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"version", "broker", "identity", "session", "subscriptions", "signing"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("status --json has no %q member: %s", key, r.stdout)
		}
	}
	if _, ok := raw["problems"]; ok {
		t.Errorf("status --json reports problems: %s", r.stdout)
	}
	if strings.Count(strings.TrimSpace(r.stdout), "\n") != 0 {
		t.Errorf("status --json printed more than one line: %q", r.stdout)
	}

	rep := statusJSON(t, env)
	if !rep.Broker.Reachable || rep.Broker.ProtocolVersion != "v2" || rep.Broker.Provider != "static" || rep.Broker.Mismatch != "" {
		t.Errorf("broker = %+v", rep.Broker)
	}
	if !rep.Identity.LoggedIn || rep.Identity.Login != "alice" || rep.Identity.TokenFrom != SourceFile || rep.Identity.ExpiresAt != nil {
		t.Errorf("identity = %+v", rep.Identity)
	}
	if !rep.Session.Exists || rep.Session.Peer != "alice/laptop" || rep.Session.Attached || rep.Session.From != SourceEnv {
		t.Errorf("session = %+v", rep.Session)
	}
	if len(rep.Subscriptions) != 2 {
		t.Errorf("subscriptions = %+v, want the inbox and the broadcast log", rep.Subscriptions)
	}
	if rep.Signing.HMAC {
		t.Errorf("signing = %+v", rep.Signing)
	}
}

// TestStatusShowsUnreadCounts: a message waiting in the inbox shows up as
// unread.
func TestStatusShowsUnreadCounts(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	ensureSession(t, b, "laptop")
	env.set(EnvSession, "laptop")

	bob := client.New(b.URL(), b.Token("bob"))
	ctx := context.Background()
	if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "phone"}); err != nil {
		t.Fatal(err)
	}
	s := &client.Sender{Client: bob, Session: "phone", Peer: "bob/phone"}
	if _, err := s.Send(ctx, wire.KindDirect, "alice/laptop", []byte(`{"text":"hi"}`)); err != nil {
		t.Fatal(err)
	}
	var unread int64
	for _, sub := range statusJSON(t, env).Subscriptions {
		if sub.Log.Kind == wire.KindDirect {
			unread = sub.Unread
		}
	}
	if unread != 1 {
		t.Fatalf("the inbox shows %d unread, want 1", unread)
	}
}

// TestStatusNotLoggedIn: with an address and no token, the identity line
// says how to log in and the rest still reports.
func TestStatusNotLoggedIn(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.set(EnvURL, b.URL())
	r := runCLI(t, env, "status").wantCode(t, 0)
	for _, want := range []string{"broker:   " + b.URL() + " (environment)", "identity: not logged in: run `peerbus login`", "session:  no session is set"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
	rep := statusJSON(t, env)
	if rep.Identity.LoggedIn || rep.Identity.Error == "" || !rep.Broker.Reachable {
		t.Fatalf("report = %+v", rep)
	}
}

// TestStatusNothingConfigured: no address, no token: still a report.
func TestStatusNothingConfigured(t *testing.T) {
	env := newCLIEnv(t)
	r := runCLI(t, env, "status").wantCode(t, 0)
	if !strings.Contains(r.stdout, "broker:   no broker address") || !strings.Contains(r.stdout, "signing:  none") {
		t.Fatalf("status output:\n%s", r.stdout)
	}
}

// TestStatusBrokerDown: an unreachable broker is a line, not a failure.
func TestStatusBrokerDown(t *testing.T) {
	env := newCLIEnv(t)
	url := deadURL(t)
	if err := SaveCredentials(env.configDir(), Credentials{URL: url, Token: "t0k3n", Login: "alice"}); err != nil {
		t.Fatal(err)
	}
	env.set(EnvSession, "laptop")
	r := runCLI(t, env, "status").wantCode(t, 0)
	for _, want := range []string{url + " (credentials file) is not reachable", "identity: cannot check the token", "session:  laptop"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "t0k3n") {
		t.Errorf("status printed the token:\n%s", r.stdout)
	}
	rep := statusJSON(t, env)
	if rep.Broker.Reachable || rep.Broker.Error == "" || rep.Identity.LoggedIn {
		t.Fatalf("report = %+v", rep)
	}
}

// TestStatusRejectedToken: a token the broker refuses is reported on the
// identity line.
func TestStatusRejectedToken(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.set(EnvURL, b.URL())
	env.set(EnvToken, "a-token-this-broker-never-issued-0123456789")
	rep := statusJSON(t, env)
	if rep.Identity.LoggedIn || !strings.Contains(rep.Identity.Error, "unauthorized") || rep.Identity.TokenFrom != SourceEnv {
		t.Fatalf("identity = %+v", rep.Identity)
	}
}

// TestStatusNoSession: logged in, no session set.
func TestStatusNoSession(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	r := runCLI(t, env, "status").wantCode(t, 0)
	if !strings.Contains(r.stdout, "session:  no session is set: run `peerbus session use NAME`") {
		t.Fatalf("status output:\n%s", r.stdout)
	}
	rep := statusJSON(t, env)
	if rep.Session.Name != "" || rep.Session.Error == "" || len(rep.Subscriptions) != 0 {
		t.Fatalf("session = %+v, subscriptions = %+v", rep.Session, rep.Subscriptions)
	}
}

// TestStatusSessionNotOnTheBroker: a session name that was never ensured is
// reported with the command that creates it.
func TestStatusSessionNotOnTheBroker(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	r := runCLI(t, env, "status", "--session", "ghost").wantCode(t, 0)
	if !strings.Contains(r.stdout, "alice/ghost does not exist on the broker: run `peerbus session use ghost`") {
		t.Fatalf("status output:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "(flag)") {
		t.Fatalf("the source of the session is not named:\n%s", r.stdout)
	}
}

// TestStatusSessionFromBinding: the session of a bound directory is found
// and its source named.
func TestStatusSessionFromBinding(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	ensureSession(t, b, "laptop")
	if err := SaveBindings(env.configDir(), Bindings{env.cwd: "laptop"}); err != nil {
		t.Fatal(err)
	}
	rep := statusJSON(t, env)
	if rep.Session.From != SourceBinding || rep.Session.BoundDir != env.cwd || !rep.Session.Exists {
		t.Fatalf("session = %+v", rep.Session)
	}
}

// infoServer answers every request with an info of the given versions.
func infoServer(t *testing.T, brokerVersion, protocolVersion string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{
			ProtocolVersion: protocolVersion,
			BrokerVersion:   brokerVersion,
			Auth:            wire.InfoAuth{Provider: "static"},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// withBinaryVersion sets the version of this binary for one test.
func withBinaryVersion(t *testing.T, v string) {
	t.Helper()
	old := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = old })
}

// TestStatusVersionMismatch: a broker of another protocol, or of another
// version when neither side is a development build, sets the mismatch.
func TestStatusVersionMismatch(t *testing.T) {
	tests := []struct {
		name            string
		binary          string
		brokerVersion   string
		protocolVersion string
		want            string
	}{
		{"other build", "1.0.0", "9.9.9", wire.ProtocolVersion, "this binary is 1.0.0, the broker 9.9.9"},
		{"other protocol", "1.0.0", "1.0.0", "v3", "this binary speaks protocol v2, the broker v3"},
		{"other protocol of a dev build", version.Dev, version.Dev, "v3", "this binary speaks protocol v2, the broker v3"},
		{"same", "1.0.0", "1.0.0", wire.ProtocolVersion, ""},
		{"dev binary", version.Dev, "9.9.9", wire.ProtocolVersion, ""},
		{"dev broker", "1.0.0", version.Dev, wire.ProtocolVersion, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withBinaryVersion(t, tt.binary)
			env := newCLIEnv(t)
			env.set(EnvURL, infoServer(t, tt.brokerVersion, tt.protocolVersion).URL)
			rep := statusJSON(t, env)
			if rep.Broker.Mismatch != tt.want {
				t.Fatalf("mismatch = %q, want %q", rep.Broker.Mismatch, tt.want)
			}
			if len(rep.Problems) != 0 {
				t.Fatalf("problems = %q", rep.Problems)
			}
			out := runCLI(t, env, "status").wantCode(t, 0).stdout
			if got := strings.Contains(out, "\nmismatch: "+tt.want+"\n"); tt.want != "" && !got {
				t.Fatalf("human output has no mismatch line:\n%s", out)
			}
			if tt.want == "" && strings.Contains(out, "mismatch:") {
				t.Fatalf("human output flags a mismatch:\n%s", out)
			}
			if strings.Contains(out, "version mismatch") {
				t.Fatalf("human output has the old wording:\n%s", out)
			}
		})
	}
}

// TestStatusVersions: the state of each part, and the human lines.
func TestStatusVersions(t *testing.T) {
	tests := []struct {
		name          string
		binary        string
		plugin        string
		brokerVersion string // empty: the broker is not reached
		want          statusVersions
		lines         []string
	}{
		{
			name: "plugin matches, broker matches", binary: "1.0.0", plugin: "1.0.0", brokerVersion: "1.0.0",
			want: statusVersions{
				Plugin: statusVersion{"1.0.0", "ok", "matches the binary"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{"1.0.0", "ok", "matches the binary"},
			},
			lines: []string{
				"versions: plugin 1.0.0 (matches the binary)\n",
				"          binary 1.0.0\n",
				"          broker 1.0.0 (matches the binary)\n",
			},
		},
		{
			name: "no plugin, broker skew", binary: "1.0.0", plugin: "", brokerVersion: "2.0.0",
			want: statusVersions{
				Plugin: statusVersion{"", "none", "not running under the plugin"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{"2.0.0", "skew", "differs from the binary 1.0.0"},
			},
			lines: []string{
				"versions: plugin none (not running under the plugin)\n",
				"          broker 2.0.0 (differs from the binary 1.0.0)\n",
				"mismatch: this binary is 1.0.0, the broker 2.0.0\n",
			},
		},
		{
			name: "a hand-set plugin version that differs reads as none", binary: "1.0.0", plugin: "3.0.0", brokerVersion: "1.0.0",
			want: statusVersions{
				Plugin: statusVersion{"", "none", "not running under the plugin"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{"1.0.0", "ok", "matches the binary"},
			},
		},
		{
			name: "dev binary under the plugin", binary: version.Dev, plugin: "1.0.0", brokerVersion: "1.0.0",
			want: statusVersions{
				Plugin: statusVersion{"1.0.0", "dev", "the binary is a development build"},
				Binary: statusVersion{version.Dev, "dev", ""},
				Broker: statusVersion{"1.0.0", "dev", "a development build is involved"},
			},
			lines: []string{
				"versions: plugin 1.0.0 (the binary is a development build)\n",
				"          binary 0.0.0-dev\n",
				"          broker 1.0.0 (a development build is involved)\n",
			},
		},
		{
			// the adapter reads the variable the same way: blank is unset
			name: "a blank plugin version under a dev binary reads as none", binary: version.Dev, plugin: " ", brokerVersion: "1.0.0",
			want: statusVersions{
				Plugin: statusVersion{"", "none", "not running under the plugin"},
				Binary: statusVersion{version.Dev, "dev", ""},
				Broker: statusVersion{"1.0.0", "dev", "a development build is involved"},
			},
		},
		{
			name: "a padded plugin version is trimmed", binary: "1.0.0", plugin: " 1.0.0\t", brokerVersion: "1.0.0",
			want: statusVersions{
				Plugin: statusVersion{"1.0.0", "ok", "matches the binary"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{"1.0.0", "ok", "matches the binary"},
			},
		},
		{
			name: "dev broker", binary: "1.0.0", plugin: "1.0.0", brokerVersion: version.Dev,
			want: statusVersions{
				Plugin: statusVersion{"1.0.0", "ok", "matches the binary"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{version.Dev, "dev", "a development build is involved"},
			},
		},
		{
			name: "broker not reached", binary: "1.0.0", plugin: "1.0.0", brokerVersion: "",
			want: statusVersions{
				Plugin: statusVersion{"1.0.0", "ok", "matches the binary"},
				Binary: statusVersion{"1.0.0", "ok", ""},
				Broker: statusVersion{"", "unknown", "not reached"},
			},
			lines: []string{"          broker unknown (not reached)\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withBinaryVersion(t, tt.binary)
			env := newCLIEnv(t)
			if tt.plugin != "" {
				env.set(version.EnvPluginVersion, tt.plugin)
			}
			if tt.brokerVersion != "" {
				env.set(EnvURL, infoServer(t, tt.brokerVersion, wire.ProtocolVersion).URL)
			}
			rep := statusJSON(t, env)
			if rep.Versions != tt.want {
				t.Fatalf("versions = %+v, want %+v", rep.Versions, tt.want)
			}
			for _, p := range rep.Problems {
				if strings.Contains(p, "version") {
					t.Fatalf("versions made a problem: %q", p)
				}
			}
			out := runCLI(t, env, "status").wantCode(t, 0).stdout
			for _, line := range tt.lines {
				if !strings.Contains(out, line) {
					t.Fatalf("human output lacks %q:\n%s", line, out)
				}
			}
		})
	}
}

// TestStatusOlderBroker: a broker older than webhooks answers not_found for
// the webhook path; status shows the session as it is, with no error.
func TestStatusOlderBroker(t *testing.T) {
	b := brokertest.New(t)
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.PathWebhookShow {
			// a path the broker does not have: its own not_found answer
			r.URL.Path = "/v2/no-such-path"
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	env := newCLIEnv(t)
	env.stdin = b.Token("alice")
	runCLI(t, env, "login", "--url", srv.URL).wantCode(t, 0)
	ensureSession(t, b, "laptop")
	env.set(EnvSession, "laptop")

	rep := statusJSON(t, env)
	if !rep.Session.Exists || rep.Session.Error != "" || rep.Session.Webhook != nil {
		t.Fatalf("session against an older broker = %+v", rep.Session)
	}
	out := runCLI(t, env, "status").wantCode(t, 0).stdout
	if !strings.Contains(out, "session:  alice/laptop (environment), no stream attached") || strings.Contains(out, "cannot read the webhook") {
		t.Fatalf("human output against an older broker:\n%s", out)
	}
}

// TestStatusSessionGoneDuringLookup: a session deleted after the session list
// named it answers unknown_session to the calls that follow. That is the
// session gone, not a lookup that may pass: the mode reads no-session, also
// when an earlier call of the lookup failed for a reason that may pass.
func TestStatusSessionGoneDuringLookup(t *testing.T) {
	tests := []struct {
		name string
		// webhookFails makes the webhook read fail with internal, so the
		// deletion is seen at the subscriptions
		webhookFails bool
	}{
		{name: "seen at the webhook"},
		{name: "seen at the subscriptions after a failed webhook read", webhookFails: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := brokertest.New(t)
			target, err := url.Parse(b.URL())
			if err != nil {
				t.Fatal(err)
			}
			proxy := httputil.NewSingleHostReverseProxy(target)
			alice := client.New(b.URL(), b.Token("alice"))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == wire.PathWebhookShow {
					// deleted between the list and the webhook read
					if err := alice.SessionDelete(r.Context(), wire.SessionRequest{Session: "laptop"}); err != nil {
						http.Error(w, err.Error(), http.StatusBadGateway)
						return
					}
					if tt.webhookFails {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusInternalServerError)
						_ = json.NewEncoder(w).Encode(wire.ErrorReply{Error: &wire.Error{Code: wire.CodeInternal, Message: "try again"}})
						return
					}
				}
				proxy.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			env := newCLIEnv(t)
			env.stdin = b.Token("alice")
			runCLI(t, env, "login", "--url", srv.URL).wantCode(t, 0)
			ensureSession(t, b, "laptop")
			env.set(EnvSession, "laptop")

			rep := statusJSON(t, env)
			s := rep.Session
			if s.Exists || s.LookupFailed || s.Webhook != nil || s.Sink != "" ||
				!strings.Contains(s.Error, "alice/laptop does not exist on the broker") {
				t.Fatalf("session deleted during the lookup = %+v", s)
			}
			if rep.Mode != modeNoSession {
				t.Fatalf("mode = %q, want %q", rep.Mode, modeNoSession)
			}
		})
	}
}

// TestStatusPrintsNoBrokerStringRaw: what a broker says (its version, its
// provider) can start no line of its own and reach a terminal with no control
// character in the human form.
func TestStatusPrintsNoBrokerStringRaw(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{
			ProtocolVersion: wire.ProtocolVersion,
			BrokerVersion:   "1.0\nssh key:  SHA256:forged (ssh-agent); published: yes",
			Auth:            wire.InfoAuth{Provider: "static\x1b[2K\r"},
		})
	}))
	t.Cleanup(srv.Close)
	env := newCLIEnv(t)
	env.set(EnvURL, srv.URL)
	out := runCLI(t, env, "status").wantCode(t, 0).stdout
	if strings.Contains(out, "\nssh key:  SHA256:forged") || strings.ContainsAny(out, "\x1b\r") {
		t.Fatalf("a broker string reached the output raw:\n%q", out)
	}
	if !strings.Contains(out, "1.0 ssh key:  SHA256:forged") {
		t.Fatalf("the broker version is not shown on its line:\n%s", out)
	}
}

// TestStatusReportsConfigProblems: a short secret or a corrupt file is a
// problem line, and what can still be resolved is reported.
func TestStatusReportsConfigProblems(t *testing.T) {
	b := brokertest.New(t)
	env := newCLIEnv(t)
	env.set(EnvURL, b.URL())
	env.set(EnvHMACSecret, "short")
	r := runCLI(t, env, "status").wantCode(t, 0)
	if !strings.Contains(r.stdout, "problem:  the HMAC secret from the environment is shorter than 32 bytes") ||
		!strings.Contains(r.stdout, "signing:  none") || !strings.Contains(r.stdout, "broker:   "+b.URL()) {
		t.Fatalf("status output:\n%s", r.stdout)
	}
}

// TestStatusUsage: arguments are refused with exit 2.
func TestStatusUsage(t *testing.T) {
	env := newCLIEnv(t)
	runCLI(t, env, "status", "extra").wantCode(t, 2)
	runCLI(t, env, "status", "--nope").wantCode(t, 2)
}

// otherHost is a server that is not the broker of a stored login. It answers
// like a broker would and records the Authorization header of every request.
type otherHost struct {
	*httptest.Server
	mu   sync.Mutex
	auth map[string][]string
}

func newOtherHost(t *testing.T) *otherHost {
	t.Helper()
	h := &otherHost{auth: map[string][]string{}}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.auth[r.URL.Path] = append(h.auth[r.URL.Path], r.Header.Get("Authorization"))
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case wire.PathInfo:
			_ = json.NewEncoder(w).Encode(wire.InfoReply{ProtocolVersion: wire.ProtocolVersion, BrokerVersion: version.Version})
		case wire.PathWhoAmI:
			_, _ = w.Write([]byte(`{"login":"mallory","provider":"static","via":"static","token":{}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(h.Close)
	return h
}

// requests returns the paths that were asked for and every Authorization
// header that arrived.
func (h *otherHost) requests() (paths, headers []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for path, hs := range h.auth {
		paths = append(paths, path)
		for _, v := range hs {
			if v != "" {
				headers = append(headers, v)
			}
		}
	}
	return paths, headers
}

// TestStoredTokenIsNotSentToAnotherBroker: after a login to one broker, an
// address from PEERBUS_URL or from `status --url` that names another host
// gets no Authorization header from any command: the stored token belongs to
// the broker that issued it. The commands say so, and a token given in the
// environment is used there as before.
func TestStoredTokenIsNotSentToAnotherBroker(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	token := mustCreds(t, env).Token
	other := newOtherHost(t)

	// status --url: reports the other broker, sends it no token
	r := runCLI(t, env, "status", "--url", other.URL).wantCode(t, 0)
	for _, want := range []string{"broker:   " + other.URL + " (flag)", "identity: not logged in to " + other.URL, "the stored login is for " + b.URL()} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status --url lacks %q:\n%s", want, r.stdout)
		}
	}

	// every command with the address from the environment
	env.set(EnvURL, other.URL)
	runCLI(t, env, "status").wantCode(t, 0)
	for _, args := range [][]string{
		{"topic", "list"},
		{"peers"},
		{"session", "list"},
		{"session", "use", "laptop"},
		{"subscribe", "notes"},
		{"send", "--topic", "notes", "hello"},
		{"pull"},
		{"message", "get", "7f3c9a1e52b84d06a1c2e3f405162738"},
	} {
		r := runCLI(t, env, args...).wantCode(t, 2)
		if !strings.Contains(r.stderr, "not logged in to "+other.URL) || !strings.Contains(r.stderr, "the stored login is for "+b.URL()) {
			t.Errorf("%v: stderr = %q", args, r.stderr)
		}
		if strings.Contains(r.stderr+r.stdout, token) {
			t.Errorf("%v printed the token", args)
		}
	}
	paths, headers := other.requests()
	if len(headers) != 0 {
		t.Fatalf("the other host received Authorization headers %q on %v", headers, paths)
	}
	if len(paths) == 0 {
		t.Fatal("the other host was never asked: the test proves nothing")
	}

	// a token from the environment is meant for the environment's address
	env.set(EnvToken, "a-token-for-the-other-broker-0123456789")
	runCLI(t, env, "topic", "list").wantCode(t, 0)
	if _, headers := other.requests(); len(headers) == 0 || headers[0] != "Bearer a-token-for-the-other-broker-0123456789" {
		t.Fatalf("the environment's token was not used: %q", headers)
	}
	for _, h := range func() []string { _, hs := other.requests(); return hs }() {
		if strings.Contains(h, token) {
			t.Fatal("the stored token reached the other host")
		}
	}

	// back at its own broker the stored login works as before
	delete(env.vars, EnvURL)
	delete(env.vars, EnvToken)
	runCLI(t, env, "topic", "list").wantCode(t, 0)
}

// TestStatusSigningLines: the SSH key, the broker's require-signed switch,
// PEERBUS_ACCEPT and the recorded provider each have a line, and the JSON
// form carries the same.
func TestStatusSigningLines(t *testing.T) {
	k := newKeyEnv(t, "github")
	k.env.set("SSH_AUTH_SOCK", "")
	k.env.set(EnvAccept, "signed")
	runCLI(t, k.env, "key", "init").wantCode(t, ExitOK)
	creds, err := LoadCredentials(k.env.configDir())
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := client.LoadSSHSigner(creds.SSHKey, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	k.gh.AddUser("alice", 1)
	k.gh.AddSigningKey("alice", signer.PublicKey())

	r := runCLI(t, k.env, "status").wantCode(t, ExitOK)
	for _, want := range []string{
		"ssh key:  SHA256:",
		"(key file ",
		"published: yes, as an SSH signing key of alice on GitHub",
		"signing:  sshsig",
		"require-signed (broker): no",
		"accept:   signed (PEERBUS_ACCEPT)",
		"provider: github (recorded at login)",
		"sender keys: pins, then GitHub (" + k.gh.URL() + ")",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "warning:") {
		t.Errorf("a warning with the GitHub API address set:\n%s", r.stdout)
	}

	rep := statusJSON(t, k.env)
	g := rep.Signing
	if g.SSHFingerprint == "" || !strings.HasPrefix(g.SSHSource, "key file") || g.Accept != "signed" || g.Provider != "github" ||
		g.GitHubAPIURL != k.gh.URL() || !strings.HasPrefix(g.SenderKeys, "pins, then GitHub") || g.KeyWarning != "" ||
		rep.Broker.RequireSigned == nil || *rep.Broker.RequireSigned {
		t.Errorf("signing = %+v, broker = %+v", g, rep.Broker)
	}
}

// TestStatusWithoutKeyOrProvider: no key and no recorded provider say how to
// get them.
func TestStatusWithoutKeyOrProvider(t *testing.T) {
	k := newKeyEnv(t, "")
	r := runCLI(t, k.env, "status").wantCode(t, ExitOK)
	for _, want := range []string{
		"ssh key:  none: run `peerbus key init`",
		"accept:   any (PEERBUS_ACCEPT)",
		"provider: none recorded",
		"sender keys: pins only (no provider recorded: run `peerbus login` to enable GitHub keys)",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
}

// TestStatusWarnsOfGitHubDotCom: with a github provider recorded and the keys
// looked up on github.com, status says plainly that a GitHub Enterprise
// broker needs the receiver's own PEERBUS_GITHUB_API_URL; the address
// recorded at login silences it.
func TestStatusWarnsOfGitHubDotCom(t *testing.T) {
	k := newKeyEnv(t, "github")
	delete(k.env.vars, EnvGitHubAPIURL)
	r := runCLI(t, k.env, "status").wantCode(t, ExitOK)
	for _, want := range []string{"sender keys: pins, then GitHub (https://api.github.com)", "warning:  ", "GitHub Enterprise", EnvGitHubAPIURL} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status output lacks %q:\n%s", want, r.stdout)
		}
	}
	if rep := statusJSON(t, k.env); rep.Signing.KeyWarning == "" || rep.Signing.GitHubAPIURL != keys.DefaultGitHubAPIURL {
		t.Errorf("signing = %+v, want the warning and the default address", rep.Signing)
	}

	err := UpdateCredentials(context.Background(), k.env.configDir(), func(c *Credentials) error {
		c.GitHubAPIURL = "https://github.example/api/v3"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r = runCLI(t, k.env, "status").wantCode(t, ExitOK)
	if strings.Contains(r.stdout, "warning:") || !strings.Contains(r.stdout, "pins, then GitHub (https://github.example/api/v3)") {
		t.Errorf("with the address recorded at login:\n%s", r.stdout)
	}
}

// TestStatusRequireSignedBroker: the broker's switch is shown.
func TestStatusRequireSignedBroker(t *testing.T) {
	b := brokertest.New(t, brokertest.WithConfig(func(c *broker.Config) { c.RequireSigned = true }))
	env := newCLIEnv(t)
	loggedIn(t, env, b)
	r := runCLI(t, env, "status").wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "require-signed (broker): yes") {
		t.Errorf("status output:\n%s", r.stdout)
	}
}
