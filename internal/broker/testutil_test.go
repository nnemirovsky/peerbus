package broker

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// requestTimeout bounds every request a test sends, so a broker that hangs
// fails the test instead of blocking it.
const requestTimeout = 30 * time.Second

// testClock is a clock a test moves by hand. The store, the service and the
// GitHub provider of a test broker all read it.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// logCapture collects everything a broker and its provider log, at every
// level.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *logCapture) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// stubProvider is a provider whose request-time policy a test writes itself.
// It has no device flow.
type stubProvider struct {
	name    string
	allowed func(identity.Identity) error
}

func (p stubProvider) Name() string                       { return p.name }
func (p stubProvider) Allowed(id identity.Identity) error { return p.allowed(id) }

// staticToken returns the token a test broker configures for a static login.
func staticToken(login string) string {
	return "static-token-of-" + login + "-0123456789abcdef0123456789"
}

// testBroker is a broker under test: a Service over a temp-file store behind
// an httptest server, with a hand-moved clock and a captured log.
type testBroker struct {
	svc *Service
	srv *httptest.Server
	// client sends the requests of the test, each with a timeout.
	client *http.Client
	store  *store.Store
	clock  *testClock
	log    *logCapture
	// gh is the fake GitHub of a broker that runs the GitHub provider, nil
	// for a static one.
	gh *githubfake.Server
	// tokens holds the token of every static login.
	tokens map[string]string
	// handovers is what SyncStaticTokens reported when the broker was built.
	handovers []store.Handover

	dbPath    string
	closeOnce sync.Once
}

// brokerOptions is what the options of newTestBroker fill in.
type brokerOptions struct {
	previous *testBroker
	static   []string
	policy   *identity.Policy
	provider identity.Provider
	noAudit  bool
	config   Config
}

type brokerOption func(*brokerOptions)

// withStatic makes the broker run the static provider with these logins. It
// is the default, with alice and bob.
func withStatic(logins ...string) brokerOption {
	return func(o *brokerOptions) { o.static, o.policy = logins, nil }
}

// withGitHub makes the broker run the GitHub provider against a fake GitHub,
// admitting by policy.
func withGitHub(policy identity.Policy) brokerOption {
	return func(o *brokerOptions) { o.policy, o.static = &policy, nil }
}

// withProvider replaces the provider of a static broker after its tokens
// were synced, so a test can put its own policy behind working tokens.
func withProvider(p identity.Provider) brokerOption {
	return func(o *brokerOptions) { o.provider = p }
}

// withConfig edits the configuration before the service is built.
func withConfig(edit func(*Config)) brokerOption {
	return func(o *brokerOptions) { edit(&o.config) }
}

// withoutAudit builds the service without an audit appender.
func withoutAudit() brokerOption {
	return func(o *brokerOptions) { o.noAudit = true }
}

// rebuiltFrom closes previous and builds the new broker over its database,
// with its clock and, for a GitHub broker, its fake GitHub: the same
// deployment, started again with another configuration.
func rebuiltFrom(previous *testBroker) brokerOption {
	return func(o *brokerOptions) { o.previous = previous }
}

// newTestBroker builds a broker and stops it when the test ends. Without
// options it runs the static provider with the logins alice and bob.
func newTestBroker(t *testing.T, opts ...brokerOption) *testBroker {
	t.Helper()
	o := brokerOptions{static: []string{"alice", "bob"}}
	for _, opt := range opts {
		opt(&o)
	}

	tb := &testBroker{
		log:    &logCapture{},
		tokens: make(map[string]string),
		client: &http.Client{Timeout: requestTimeout},
	}
	if o.previous != nil {
		o.previous.close()
		tb.dbPath, tb.clock, tb.gh = o.previous.dbPath, o.previous.clock, o.previous.gh
	} else {
		tb.dbPath, tb.clock = filepath.Join(t.TempDir(), "peerbus.db"), newTestClock()
	}

	st, err := store.Open(tb.dbPath, store.WithClock(tb.clock.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	tb.store = st
	t.Cleanup(tb.close)

	var provider identity.Provider
	if o.policy != nil {
		if tb.gh == nil {
			tb.gh = githubfake.New(t)
		}
		provider, err = identity.NewGitHub(identity.GitHubConfig{
			ClientID: githubfake.ClientID,
			BaseURL:  tb.gh.URL(),
			APIURL:   tb.gh.URL(),
			Policy:   *o.policy,
			Clock:    tb.clock.Now,
			Logger:   tb.log.logger(),
		})
		if err != nil {
			t.Fatalf("identity.NewGitHub: %v", err)
		}
	} else {
		for _, login := range o.static {
			tb.tokens[login] = staticToken(login)
		}
		static := identity.NewStatic(tb.tokens)
		tb.handovers, err = st.SyncStaticTokens(static.Hashes())
		if err != nil {
			t.Fatalf("SyncStaticTokens: %v", err)
		}
		provider = static
	}
	if o.provider != nil {
		provider = o.provider
	}

	var appender *audit.Appender
	if !o.noAudit {
		appender = audit.NewAppender(st)
	}
	tb.svc, err = NewService(o.config, st, provider, appender,
		WithClock(tb.clock.Now), WithLogger(tb.log.logger()))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	tb.srv = httptest.NewServer(tb.svc.Handler())
	return tb
}

// close stops the server and closes the store. It is safe to call twice.
func (tb *testBroker) close() {
	tb.closeOnce.Do(func() {
		if tb.srv != nil {
			tb.srv.Close()
		}
		_ = tb.store.Close()
	})
}

// token returns the token of a static login.
func (tb *testBroker) token(t *testing.T, login string) string {
	t.Helper()
	token, ok := tb.tokens[login]
	if !ok {
		t.Fatalf("no static token for %q", login)
	}
	return token
}

// reply is what the broker answered.
type reply struct {
	status int
	header http.Header
	body   []byte
}

// send sends one request with the given headers and body, and reads the
// whole answer.
func (tb *testBroker) send(t *testing.T, method, path string, header map[string]string, body []byte) reply {
	t.Helper()
	req, err := http.NewRequest(method, tb.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := tb.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: reading the reply: %v", method, path, err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: raw}
}

// post calls an operation the way a client does: a POST with a JSON body,
// and with the token as a bearer when it is not empty.
func (tb *testBroker) post(t *testing.T, path, token string, request any) reply {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	header := map[string]string{"Content-Type": "application/json"}
	if token != "" {
		header["Authorization"] = "Bearer " + token
	}
	return tb.send(t, http.MethodPost, path, header, body)
}

// decodeReply decodes the body of a reply that must be a 200.
func decodeReply[T any](t *testing.T, r reply) T {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", r.status, r.body)
	}
	var v T
	dec := json.NewDecoder(bytes.NewReader(r.body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode reply %s: %v", r.body, err)
	}
	return v
}

// errorOf checks that a reply is the error with the given code, sent with
// the HTTP status of that code, and returns it.
func errorOf(t *testing.T, r reply, code string) *wire.Error {
	t.Helper()
	var body wire.ErrorReply
	if err := json.Unmarshal(r.body, &body); err != nil || body.Error == nil {
		t.Fatalf("status %d: the body is no error reply: %s", r.status, r.body)
	}
	if body.Error.Code != code {
		t.Fatalf("error = %d %s (%s), want %s", r.status, body.Error.Code, body.Error.Message, code)
	}
	if want := wire.StatusOf(code); r.status != want {
		t.Fatalf("status of %s = %d, want %d", code, r.status, want)
	}
	if got := r.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type of the error = %q, want application/json", got)
	}
	return body.Error
}

// wantError checks that a reply is the error with the given code, as errorOf
// does, for a test that does not look at the message.
func wantError(t *testing.T, r reply, code string) {
	t.Helper()
	_ = errorOf(t, r, code)
}

// whoami calls auth/whoami with token.
func (tb *testBroker) whoami(t *testing.T, token string) reply {
	t.Helper()
	return tb.post(t, wire.PathWhoAmI, token, wire.Empty{})
}

// startLogin starts a device-flow login.
func (tb *testBroker) startLogin(t *testing.T) wire.DeviceStartReply {
	t.Helper()
	return decodeReply[wire.DeviceStartReply](t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}))
}

// poll polls a device-flow login.
func (tb *testBroker) poll(t *testing.T, handle string) reply {
	t.Helper()
	return tb.post(t, wire.PathDevicePoll, "", wire.DevicePollRequest{Handle: handle})
}

// login signs a user of the fake GitHub in through the device flow and
// returns the broker's token.
func (tb *testBroker) login(t *testing.T, login string) string {
	t.Helper()
	start := tb.startLogin(t)
	tb.gh.Approve(start.UserCode, login)
	got := decodeReply[wire.DevicePollReply](t, tb.poll(t, start.Handle))
	if got.Status != wire.DeviceStatusOK || got.Token == "" {
		t.Fatalf("login of %q: status %q, token set: %v", login, got.Status, got.Token != "")
	}
	return got.Token
}

// auditEvents returns the events of the audit log in order, after checking
// that the hash chain holds.
func (tb *testBroker) auditEvents(t *testing.T) []string {
	t.Helper()
	if brk, err := audit.Verify(tb.store); err != nil || brk != nil {
		t.Fatalf("audit chain: break %v, err %v", brk, err)
	}
	rows, err := tb.store.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	events := make([]string, 0, len(rows))
	for _, row := range rows {
		events = append(events, string(row.Event))
	}
	return events
}

// assertNoSecret fails the test when text holds one of the secrets.
func assertNoSecret(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret == "" {
			t.Fatalf("%s: an empty secret proves nothing", what)
		}
		if strings.Contains(text, secret) {
			t.Errorf("%s holds a secret (%d characters, starting %q)", what, len(secret), secret[:4])
		}
	}
}
