package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// hookSecret is a webhook secret of the tests, built so that no 32-character
// literal stands in the source.
var hookSecret = strings.Repeat("w", 18) + "-secret-value"

// hookSecretStandard is a secret of the standard format: whsec_ and the
// base64 of a 24-byte key.
var hookSecretStandard = "whsec_" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 24))

// hookPath is the part of the test URL that stands for a receiver's token.
const hookPath = "/hooks/x/TOKENINPATH"

// webhookUser logs alice in to a broker that runs webhooks, with a session.
func webhookUser(t *testing.T, _ string) (*brokertest.Broker, *cliEnv) {
	t.Helper()
	b := brokertest.New(t, brokertest.WithWebhooks())
	return b, userWithSession(t, b, "alice", "laptop")
}

func receiverServer(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func setHook(t *testing.T, env *cliEnv, url string, extra ...string) result {
	t.Helper()
	env.stdin = hookSecret + "\n"
	return runCLI(t, env, append([]string{"webhook", "set", url}, extra...)...)
}

func TestWebhookSetShowClear(t *testing.T) {
	srv := receiverServer(t, http.StatusNoContent)
	_, env := webhookUser(t, srv.URL)

	r := setHook(t, env, srv.URL+hookPath+"?x=1", "--format", "github", "--header", "X-Hook-Sig", "--prefix", "v1=", "--encoding", "base64").wantCode(t, 0)
	for _, want := range []string{"webhook set for session laptop", "format:   github", "header:   X-Hook-Sig", "prefix:   v1=", "encoding: base64", "state:    active"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("set output lacks %q:\n%s", want, r.stdout)
		}
	}
	for _, out := range []string{r.stdout, r.stderr} {
		if strings.Contains(out, hookSecret) || strings.Contains(out, "TOKENINPATH") {
			t.Fatalf("output shows the secret or the path token:\n%s", out)
		}
	}

	show := runCLI(t, env, "webhook", "show").wantCode(t, 0)
	if !strings.Contains(show.stdout, "state:    active") || strings.Contains(show.stdout, hookSecret) {
		t.Errorf("show = %s", show.stdout)
	}

	js := runCLI(t, env, "webhook", "show", "--json").wantCode(t, 0)
	var info wire.WebhookInfo
	if err := json.Unmarshal([]byte(js.stdout), &info); err != nil {
		t.Fatalf("show --json: %v: %s", err, js.stdout)
	}
	if info.State != wire.WebhookStateActive || info.Format != "github" || info.Header != "X-Hook-Sig" {
		t.Errorf("info = %+v", info)
	}
	if strings.Contains(js.stdout, hookSecret) || strings.Contains(js.stdout, "TOKENINPATH") {
		t.Errorf("show --json leaks: %s", js.stdout)
	}

	runCLI(t, env, "webhook", "clear").wantCode(t, 0)
	r = runCLI(t, env, "webhook", "show").wantCode(t, 1)
	if !strings.Contains(r.stderr, "no webhook") {
		t.Errorf("show after clear: %s", r.stderr)
	}
	// clearing again is fine
	runCLI(t, env, "webhook", "clear").wantCode(t, 0)
}

func TestWebhookSetStandardFormat(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)
	env.stdin = hookSecretStandard + "\n"
	r := runCLI(t, env, "webhook", "set", srv.URL+"/h", "--format", "standard").wantCode(t, 0)
	if !strings.Contains(r.stdout, "format:   standard") {
		t.Errorf("set output = %s", r.stdout)
	}
}

func TestWebhookSetRefusals(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)

	tests := []struct {
		name  string
		stdin string
		args  []string
		code  int
		want  string
	}{
		{"empty stdin", "", []string{srv.URL + "/h"}, 2, "no webhook secret"},
		{"blank stdin", "  \n", []string{srv.URL + "/h"}, 2, "no webhook secret"},
		{"two lines", hookSecret + "\nmore\n", []string{srv.URL + "/h"}, 2, "one line"},
		{"too long", strings.Repeat("a", 2000), []string{srv.URL + "/h"}, 2, "longer than"},
		{"short secret", "short\n", []string{srv.URL + "/h"}, 1, "secret"},
		{"no url", hookSecret, nil, 2, "usage"},
		{"bad scheme", hookSecret, []string{"ftp://127.0.0.1/h"}, 1, "url"},
		{"bad format", hookSecret, []string{srv.URL + "/h", "--format", "nope"}, 1, "format"},
		{"standard without whsec_", hookSecret, []string{srv.URL + "/h", "--format", "standard"}, 1, "whsec_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env.stdin = tt.stdin
			r := runCLI(t, env, append([]string{"webhook", "set"}, tt.args...)...).wantCode(t, tt.code)
			if !strings.Contains(strings.ToLower(r.stderr), tt.want) {
				t.Errorf("stderr = %q, want %q", r.stderr, tt.want)
			}
			if strings.Contains(r.stderr, hookSecret) || strings.Contains(r.stdout, hookSecret) {
				t.Errorf("the secret was printed: %s %s", r.stdout, r.stderr)
			}
		})
	}
}

func TestWebhookSecretNotAnArgument(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)
	// a second positional (a secret on the command line) is a usage error
	env.stdin = hookSecret
	runCLI(t, env, "webhook", "set", srv.URL+"/h", hookSecret).wantCode(t, 2)
}

func TestWebhookTest(t *testing.T) {
	ok := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, ok.URL)
	setHook(t, env, ok.URL+"/h").wantCode(t, 0)
	r := runCLI(t, env, "webhook", "test").wantCode(t, 0)
	if !strings.Contains(r.stdout, "accepted (status 200)") {
		t.Errorf("stdout = %s", r.stdout)
	}

	bad := receiverServer(t, http.StatusInternalServerError)
	setHook(t, env, bad.URL+hookPath).wantCode(t, 0)
	r = runCLI(t, env, "webhook", "test").wantCode(t, 1)
	if !strings.Contains(r.stderr, "status 500") || strings.Contains(r.stderr, "TOKENINPATH") {
		t.Errorf("stderr = %s", r.stderr)
	}
}

func TestWebhookWithoutOne(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)
	runCLI(t, env, "webhook", "test").wantCode(t, 1)
	runCLI(t, env, "webhook", "show", "--json").wantCode(t, 1)
}

func TestWebhookUsageAndSession(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)
	runCLI(t, env, "webhook").wantCode(t, 2)
	r := runCLI(t, env, "webhook", "nope").wantCode(t, 2)
	if !strings.Contains(r.stderr, "unknown webhook command") {
		t.Errorf("stderr = %s", r.stderr)
	}
	runCLI(t, env, "webhook", "show", "extra").wantCode(t, 2)

	// without a session nothing can be asked
	b := brokertest.New(t, brokertest.WithWebhooks())
	bare := user(t, b, "alice")
	bare.stdin = hookSecret
	r = runCLI(t, bare, "webhook", "set", srv.URL+"/h").wantCode(t, 2)
	if !strings.Contains(r.stderr, "no session") {
		t.Errorf("stderr = %s", r.stderr)
	}
}

func TestWebhookOnBrokerWithoutWebhooks(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	env.stdin = hookSecret
	r := runCLI(t, env, "webhook", "set", "http://127.0.0.1:9/h").wantCode(t, 1)
	if !strings.Contains(r.stderr, "webhooks_disabled") {
		t.Errorf("stderr = %s", r.stderr)
	}
	// status stays quiet about a webhook this broker cannot have
	rep := statusJSON(t, env)
	if rep.Session.Webhook != nil || rep.Session.Error != "" {
		t.Errorf("session = %+v", rep.Session)
	}
}

func TestStatusShowsTheSink(t *testing.T) {
	srv := receiverServer(t, http.StatusOK)
	_, env := webhookUser(t, srv.URL)

	rep := statusJSON(t, env)
	if rep.Session.Sink != "" || rep.Session.Webhook != nil {
		t.Errorf("before: %+v", rep.Session)
	}
	if out := runCLI(t, env, "status").wantCode(t, 0).stdout; !strings.Contains(out, "no stream attached") || strings.Contains(out, "webhook:") {
		t.Errorf("status before:\n%s", out)
	}

	setHook(t, env, srv.URL+hookPath).wantCode(t, 0)
	rep = statusJSON(t, env)
	if rep.Session.Sink != wire.SinkWebhook || !rep.Session.Attached || rep.Session.Webhook == nil || rep.Session.Webhook.State != wire.WebhookStateActive {
		t.Errorf("after: %+v", rep.Session)
	}
	out := runCLI(t, env, "status").wantCode(t, 0).stdout
	for _, want := range []string{"pushes to a webhook", "webhook:  ", "active"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TOKENINPATH") || strings.Contains(out, hookSecret) {
		t.Errorf("status leaks:\n%s", out)
	}
}

func TestWebhookStateWords(t *testing.T) {
	tests := []struct {
		info wire.WebhookInfo
		want string
	}{
		{wire.WebhookInfo{State: wire.WebhookStateActive}, "active"},
		{wire.WebhookInfo{State: wire.WebhookStateFailing, Failures: 3}, "3 consecutive failures"},
		{wire.WebhookInfo{State: wire.WebhookStateDisabled}, "disabled"},
		{wire.WebhookInfo{State: wire.WebhookStateInactive, InactiveReason: wire.InactiveWebhooksOff}, "turned off"},
		{wire.WebhookInfo{State: wire.WebhookStateInactive, InactiveReason: wire.InactiveKey}, "key cannot open"},
		{wire.WebhookInfo{State: wire.WebhookStateInactive, InactiveReason: wire.InactiveDestination}, "allowlist"},
		{wire.WebhookInfo{State: wire.WebhookStateInactive, InactiveReason: wire.InactiveOAuthOff}, "OAuth turned off"},
		{wire.WebhookInfo{State: wire.WebhookStateInactive, InactiveReason: "other"}, "other"},
	}
	for _, tt := range tests {
		if got := webhookState(tt.info); !strings.Contains(got, tt.want) {
			t.Errorf("webhookState(%+v) = %q, want %q", tt.info, got, tt.want)
		}
	}
}

// TestPrintWebhook: the human form of a disabled and of an inactive webhook
// says what happened and what to do.
func TestPrintWebhook(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		info wire.WebhookInfo
		want []string
	}{
		{"disabled with a time and a reason", wire.WebhookInfo{
			URL: "https://hooks.example/a/…", Format: "github", State: wire.WebhookStateDisabled,
			DisabledAt: &at, DisabledReason: "status 410", LastError: "status 410",
		}, []string{"state:    disabled", "last error: status 410", "disabled: 2026-12-01T10:00:00Z (status 410); run `peerbus webhook set` again to enable it"}},
		{
			"disabled at an unknown time",
			wire.WebhookInfo{Format: "github", State: wire.WebhookStateDisabled},
			[]string{"disabled: at an unknown time; run `peerbus webhook set` again"},
		},
		{
			"inactive",
			wire.WebhookInfo{Format: "standard", State: wire.WebhookStateInactive, InactiveReason: wire.InactiveKey},
			[]string{"state:    inactive (this broker's key cannot open the stored webhook)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			(&app{env: Env{Stdout: &out}}).printWebhook(tt.info)
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q:\n%s", want, out.String())
				}
			}
			if tt.info.State != wire.WebhookStateDisabled && strings.Contains(out.String(), "disabled:") {
				t.Errorf("a webhook that is not disabled says it is:\n%s", out.String())
			}
		})
	}
}

// TestWebhookClearFails: a clear the broker refuses exits 1 and says so.
func TestWebhookClearFails(t *testing.T) {
	b := brokertest.New(t, brokertest.WithWebhooks())
	env := user(t, b, "alice")
	env.set(EnvSession, "ghost")
	r := runCLI(t, env, "webhook", "clear").wantCode(t, 1)
	if !strings.Contains(r.stderr, "cannot clear the webhook") {
		t.Errorf("stderr = %s", r.stderr)
	}
}

// TestStatusWebhookReadError: a webhook the broker cannot show for another
// reason than "none" is an error of the session part.
func TestStatusWebhookReadError(t *testing.T) {
	b := brokertest.New(t, brokertest.WithWebhooks())
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.PathWebhookShow {
			w.Header().Set("Content-Type", wire.ContentTypeJSON)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(wire.ErrorReply{Error: wire.Internal("internal error")})
			return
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
	if !strings.HasPrefix(rep.Session.Error, "cannot read the webhook: ") {
		t.Errorf("session = %+v, want the webhook error", rep.Session)
	}
}
