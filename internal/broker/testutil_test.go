package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// requestTimeout bounds every request a test sends, so a broker that hangs
// fails the test instead of blocking it.
const requestTimeout = 30 * time.Second

// streamTimeout bounds every wait of a test for something an event stream
// has to do.
const streamTimeout = 20 * time.Second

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
	// streams opens the event streams of the test. It has no timeout: a
	// stream lives until the test or the broker ends it.
	streams *http.Client
	store   *store.Store
	clock   *testClock
	log     *logCapture
	// gh is the fake GitHub of a broker that runs the GitHub provider, nil
	// for a static one.
	gh *githubfake.Server
	// idp is the fake issuer of a broker that runs the OIDC provider, nil for
	// any other.
	idp *oidcfake.Server
	// oidcKey is the key the broker seals the stored refresh tokens with.
	oidcKey string
	// tokens holds the token of every static login.
	tokens map[string]string
	// staticSync is what SyncStaticTokens reported when the broker was built.
	staticSync store.StaticSync

	dbPath    string
	closeOnce sync.Once
}

// brokerOptions is what the options of newTestBroker fill in.
type brokerOptions struct {
	previous *testBroker
	static   []string
	policy   *identity.Policy
	orgToken string
	provider identity.Provider
	noAudit  bool
	config   Config
	options  []Option
	// oauth is set by withOAuth: the public URL, "" for the address of the
	// test server itself.
	oauth *string
	// oidc is set by withOIDC.
	oidc *oidcOptions
}

// oidcOptions is what withOIDC and its companions fill in.
type oidcOptions struct {
	policy identity.OIDCPolicy
	// fake is the issuer to run against, nil for a new one.
	fake     *oidcfake.Server
	fakeOpts []oidcfake.Option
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

// withOIDC makes the broker run the OIDC provider against a fake issuer,
// admitting by policy. The issuer has the users alice and bob (subjects
// "sub-alice" and "sub-bob", groups eng and ops, a verified address at
// example.org) and refresh tokens; the re-check is on and the stored refresh
// tokens are sealed with a key built by the test. With withOAuth the broker
// has a public URL and so a browser login.
func withOIDC(policy identity.OIDCPolicy, opts ...oidcfake.Option) brokerOption {
	return func(o *brokerOptions) {
		o.oidc = &oidcOptions{policy: policy, fakeOpts: opts}
		o.policy, o.static = nil, nil
	}
}

// withOIDCFake runs the OIDC broker against this issuer instead of a new one.
func withOIDCFake(f *oidcfake.Server) brokerOption {
	return func(o *brokerOptions) { o.oidc.fake = f }
}

// withOrgToken gives the GitHub provider a token for the membership
// re-check, and makes the fake GitHub accept it as the token of a member of
// every org.
func withOrgToken(token string) brokerOption {
	return func(o *brokerOptions) { o.orgToken = token }
}

// withOption passes an option to NewService, after the clock and the logger
// of the test broker.
func withOption(opt Option) brokerOption {
	return func(o *brokerOptions) { o.options = append(o.options, opt) }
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

// withOAuth turns the OAuth facade on with the given public URL. An empty URL
// means the address of the test server itself: the server is created first,
// its listener's address becomes the public URL, the service is built and
// the server is started. The URL is the one of the Config, so a test that
// passes another one gets a facade whose issuer is not the server's address.
func withOAuth(publicURL string) brokerOption {
	return func(o *brokerOptions) { o.oauth = &publicURL }
}

// withoutAudit builds the service without an audit appender.
func withoutAudit() brokerOption {
	return func(o *brokerOptions) { o.noAudit = true }
}

// withStreamHooks lets the test watch the event streams of the broker from
// the inside.
func withStreamHooks(hooks streamHooks) brokerOption {
	return func(o *brokerOptions) {
		o.options = append(o.options, func(s *Service) { s.hooks = hooks })
	}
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
		log:     &logCapture{},
		tokens:  make(map[string]string),
		client:  &http.Client{Timeout: requestTimeout},
		streams: &http.Client{Transport: &http.Transport{}},
	}
	if o.previous != nil {
		o.previous.close()
		tb.dbPath, tb.clock, tb.gh = o.previous.dbPath, o.previous.clock, o.previous.gh
		tb.idp = o.previous.idp
	} else {
		tb.dbPath, tb.clock = filepath.Join(t.TempDir(), "peerbus.db"), newTestClock()
	}

	st, err := store.Open(tb.dbPath, store.WithClock(tb.clock.Now))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	tb.store = st
	t.Cleanup(tb.close)

	// The test server is created before the provider: with withOAuth its
	// address is the public URL, which the callback of the OIDC provider is
	// built from.
	var srv *httptest.Server
	if o.oauth != nil {
		o.config.PublicURL = *o.oauth
		if o.config.PublicURL == "" {
			srv = httptest.NewUnstartedServer(nil)
			o.config.PublicURL = "http://" + srv.Listener.Addr().String()
		}
	}

	var provider identity.Provider
	if o.oidc != nil {
		provider = tb.buildOIDC(t, &o)
	} else if o.policy != nil {
		if tb.gh == nil {
			tb.gh = githubfake.New(t)
		}
		provider, err = identity.NewGitHub(identity.GitHubConfig{
			ClientID: githubfake.ClientID,
			BaseURL:  tb.gh.URL(),
			APIURL:   tb.gh.URL(),
			Policy:   *o.policy,
			OrgToken: o.orgToken,
			Clock:    tb.clock.Now,
			Logger:   tb.log.logger(),
		})
		if err != nil {
			t.Fatalf("identity.NewGitHub: %v", err)
		}
		if o.orgToken != "" {
			tb.gh.SetOrgToken(o.orgToken, true)
		}
	} else {
		for _, login := range o.static {
			tb.tokens[login] = staticToken(login)
		}
		static := identity.NewStatic(tb.tokens)
		tb.staticSync, err = st.SyncStaticTokens(static.Hashes())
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
	if tb.gh != nil && o.config.GitHubAPIURL == "" {
		// The keys of an account come from the fake, never from github.com.
		o.config.GitHubAPIURL = tb.gh.URL()
	}
	tb.svc, err = NewService(o.config, st, provider, appender,
		append([]Option{WithClock(tb.clock.Now), WithLogger(tb.log.logger())}, o.options...)...)
	if err != nil {
		if srv != nil {
			srv.Close()
		}
		t.Fatalf("NewService: %v", err)
	}
	tb.svc.AuditStaticSync(tb.staticSync)
	if srv == nil {
		srv = httptest.NewUnstartedServer(nil)
	}
	srv.Config.Handler = tb.svc.Handler()
	srv.Start()
	tb.srv = srv
	return tb
}

// close ends the event streams, stops the server and closes the store. It is
// safe to call twice.
func (tb *testBroker) close() {
	tb.closeOnce.Do(func() {
		// The server waits for its handlers, and the handler of a stream
		// returns only when the stream ends.
		if tb.svc != nil {
			tb.svc.Shutdown()
		}
		if tb.srv != nil {
			tb.srv.Close()
		}
		tb.streams.CloseIdleConnections()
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

// sseEvent is one thing an event stream sent: an event with its name and
// data, or a comment line (then name is empty).
type sseEvent struct {
	name    string
	data    string
	comment string
}

// sseStream is the client end of an event stream under test. A goroutine
// reads the stream and hands over one sseEvent at a time, so a test that
// stops taking events stops the reading as well.
type sseStream struct {
	header http.Header
	// events is closed when the stream ends.
	events chan sseEvent
	// cancel makes the client drop the stream.
	cancel context.CancelFunc
}

// streamURL is the address of the event stream of a session.
func (tb *testBroker) streamURL(session string) string {
	return tb.srv.URL + wire.PathStream + "?" + wire.StreamSessionParam + "=" + url.QueryEscape(session)
}

// dialStream sends the request of an event stream and, once the header of a
// 200 arrived, returns the header and the body, which is the stream. The
// caller closes the body. Any other answer is an error that holds the status
// and the text. It fails no test, so it can run in a goroutine of its own.
func (tb *testBroker) dialStream(ctx context.Context, token, session string) (http.Header, io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tb.streamURL(session), nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := tb.streams.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		text, _ := io.ReadAll(resp.Body)
		return nil, nil, fmt.Errorf("status %d: %s", resp.StatusCode, text)
	}
	return resp.Header, resp.Body, nil
}

// readStream starts reading the events of an open stream until the stream
// ends or ctx does, and closes the body then.
func readStream(ctx context.Context, cancel context.CancelFunc, header http.Header, body io.ReadCloser) *sseStream {
	s := &sseStream{header: header, events: make(chan sseEvent), cancel: cancel}
	go func() {
		defer func() { _ = body.Close() }()
		s.read(ctx, body)
	}()
	return s
}

// attach opens the event stream of a session with a token, which has to
// work, and starts reading it. The test ends the stream at the latest.
func (tb *testBroker) attach(t *testing.T, token, session string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	header, body, err := tb.dialStream(ctx, token, session)
	if err != nil {
		t.Fatalf("GET stream of %q: %v", session, err)
	}
	return readStream(ctx, cancel, header, body)
}

// attachAs is attach for a session of a static login.
func (tb *testBroker) attachAs(t *testing.T, login, session string) *sseStream {
	t.Helper()
	return tb.attach(t, tb.token(t, login), session)
}

// streamError asks for an event stream that the broker has to refuse, and
// returns the refusal.
func (tb *testBroker) streamError(t *testing.T, token, session string) reply {
	t.Helper()
	header := map[string]string{}
	if token != "" {
		header = authHeader(token)
	}
	return tb.send(t, http.MethodGet, wire.PathStream+"?"+wire.StreamSessionParam+"="+url.QueryEscape(session), header, nil)
}

// read parses the stream line by line until it ends. A line that is neither
// a field this broker writes nor a comment is handed over as an event named
// "malformed", so no test passes over it.
func (s *sseStream) read(ctx context.Context, body io.Reader) {
	defer close(s.events)
	emit := func(ev sseEvent) bool {
		select {
		case s.events <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}
	r := bufio.NewReader(body)
	var ev sseEvent
	pending := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSuffix(line, "\n")
		switch {
		case line == "":
			if pending && !emit(ev) {
				return
			}
			ev, pending = sseEvent{}, false
		case strings.HasPrefix(line, ": "):
			if !emit(sseEvent{comment: strings.TrimPrefix(line, ": ")}) {
				return
			}
		case strings.HasPrefix(line, "event: ") && !pending:
			ev.name, pending = strings.TrimPrefix(line, "event: "), true
		case strings.HasPrefix(line, "data: ") && pending && ev.data == "":
			ev.data = strings.TrimPrefix(line, "data: ")
		default:
			if !emit(sseEvent{name: "malformed", data: line}) {
				return
			}
		}
	}
}

// next returns the next event or comment of the stream. ok is false when
// the stream ended instead.
func (s *sseStream) next(t *testing.T) (ev sseEvent, ok bool) {
	t.Helper()
	select {
	case ev, ok = <-s.events:
		return ev, ok
	case <-time.After(streamTimeout):
		t.Fatal("the stream sent nothing and did not end")
		return sseEvent{}, false
	}
}

// nextEvent returns the next event of the stream, passing over comments.
// The wait is bounded as a whole: the pings of a stream that never sends the
// event do not keep the test waiting.
func (s *sseStream) nextEvent(t *testing.T) sseEvent {
	t.Helper()
	deadline := time.After(streamTimeout)
	for {
		select {
		case ev, ok := <-s.events:
			if !ok {
				t.Fatal("the stream ended, want an event")
			}
			if ev.name != "" {
				return ev
			}
		case <-deadline:
			t.Fatal("the stream sent no event, only comments")
		}
	}
}

// expect returns the next event, which must have the given name.
func (s *sseStream) expect(t *testing.T, name string) sseEvent {
	t.Helper()
	ev := s.nextEvent(t)
	if ev.name != name {
		t.Fatalf("event = %q with data %.200s, want %q", ev.name, ev.data, name)
	}
	return ev
}

// message returns the record of the next event, which must be a message.
func (s *sseStream) message(t *testing.T) wire.Message {
	t.Helper()
	return decodeRecord(t, s.expect(t, wire.EventMessage).data)
}

// messages returns the records of the next n events, which must be
// messages.
func (s *sseStream) messages(t *testing.T, n int) []wire.Message {
	t.Helper()
	msgs := make([]wire.Message, 0, n)
	for range n {
		msgs = append(msgs, s.message(t))
	}
	return msgs
}

// backlog reads the start of a stream: hello, the unread records and
// caught-up. It returns the records.
func (s *sseStream) backlog(t *testing.T) []wire.Message {
	t.Helper()
	s.expect(t, wire.EventHello)
	var msgs []wire.Message
	for {
		ev := s.nextEvent(t)
		switch ev.name {
		case wire.EventMessage:
			msgs = append(msgs, decodeRecord(t, ev.data))
		case wire.EventCaughtUp:
			return msgs
		default:
			t.Fatalf("event = %q with data %.200s, want a message or caught-up", ev.name, ev.data)
		}
	}
}

// errorEvent returns the error of the next event, which must be an error
// with the given code, and checks that the stream ends behind it.
func (s *sseStream) errorEvent(t *testing.T, code string) *wire.Error {
	t.Helper()
	ev := s.expect(t, wire.EventError)
	var apiErr wire.Error
	if err := json.Unmarshal([]byte(ev.data), &apiErr); err != nil {
		t.Fatalf("data of the error event %s: %v", ev.data, err)
	}
	if apiErr.Code != code {
		t.Fatalf("error event = %s (%s), want %s", apiErr.Code, apiErr.Message, code)
	}
	s.ended(t)
	return &apiErr
}

// ended checks that the stream ends without another event. Like nextEvent
// it bounds the wait as a whole, so a stream that goes on pinging fails the
// test instead of holding it.
func (s *sseStream) ended(t *testing.T) {
	t.Helper()
	deadline := time.After(streamTimeout)
	for {
		select {
		case ev, ok := <-s.events:
			if !ok {
				return
			}
			if ev.name != "" {
				t.Fatalf("event %q with data %.200s, want the end of the stream", ev.name, ev.data)
			}
		case <-deadline:
			t.Fatal("the stream did not end")
		}
	}
}

// decodeRecord decodes the data of a message event.
func decodeRecord(t *testing.T, data string) wire.Message {
	t.Helper()
	var msg wire.Message
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&msg); err != nil {
		t.Fatalf("data of the message event %.200s: %v", data, err)
	}
	return msg
}

// idsOf returns the ids of records, in order.
func idsOf(msgs []wire.Message) []string {
	ids := make([]string, 0, len(msgs))
	for _, msg := range msgs {
		ids = append(ids, msg.ID)
	}
	return ids
}

// testOIDCKey returns the key a test broker seals refresh tokens with, in the
// form of PEERBUS_OIDC_KEY: 32 bytes that a test builds and never writes.
func testOIDCKey() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
}

// buildOIDC makes the OIDC provider of a test broker over a fake issuer: the
// one the options name, the one of the broker this one is rebuilt from, or a
// new one with the users alice and bob.
func (tb *testBroker) buildOIDC(t *testing.T, o *brokerOptions) identity.Provider {
	t.Helper()
	redirect := o.config.OIDCRedirectURL()
	switch {
	case o.oidc.fake != nil:
		tb.idp = o.oidc.fake
	case tb.idp == nil:
		opts := []oidcfake.Option{oidcfake.WithClock(tb.clock.Now)}
		if redirect != "" {
			opts = append(opts, oidcfake.WithRedirectURI(redirect))
		}
		tb.idp = oidcfake.New(t, append(opts, o.oidc.fakeOpts...)...)
		for _, name := range []string{"alice", "bob"} {
			tb.idp.AddUser("sub-"+name, oidcfake.Claims{
				"preferred_username": name,
				"groups":             []string{"eng", "ops"},
				"email":              name + "@example.org",
				"email_verified":     true,
			})
		}
	}
	if o.config.OIDCKey == "" {
		o.config.OIDCKey = testOIDCKey()
	}
	tb.oidcKey = o.config.OIDCKey
	o.config.OIDCIssuer = tb.idp.URL()
	authParams, err := o.config.OIDCAuthValues()
	if err != nil {
		t.Fatalf("OIDCAuthValues: %v", err)
	}
	cfg := identity.OIDCConfig{
		AuthParams:   authParams,
		Issuer:       tb.idp.URL(),
		ClientID:     tb.idp.ClientID(),
		ClientSecret: tb.idp.ClientSecret(),
		Scopes:       []string{"profile", "email"},
		Policy:       o.oidc.policy,
		RedirectURL:  redirect,
		Recheck:      o.config.OIDCRecheckOn(),
		Clock:        tb.clock.Now,
		Logger:       tb.log.logger(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	provider, err := identity.NewOIDC(ctx, cfg)
	if err != nil {
		t.Fatalf("identity.NewOIDC: %v", err)
	}
	return provider
}

// oidcLoginSub runs the device login of an account of the fake issuer through
// the broker's API and returns the poll reply.
func (tb *testBroker) oidcLoginSub(t *testing.T, sub string) reply {
	t.Helper()
	start := decodeReply[wire.DeviceStartReply](t, tb.post(t, wire.PathDeviceStart, "", wire.Empty{}))
	tb.idp.ApproveDevice(start.UserCode, sub)
	return tb.post(t, wire.PathDevicePoll, "", wire.DevicePollRequest{Handle: start.Handle})
}

// oidcToken logs the account "sub-<login>" of the fake issuer in and returns
// its token, which it also files as the token of the login, so the helpers of
// the static logins work for it.
func (tb *testBroker) oidcToken(t *testing.T, login string) string {
	t.Helper()
	r := decodeReply[wire.DevicePollReply](t, tb.oidcLoginSub(t, "sub-"+login))
	if r.Status != wire.DeviceStatusOK || r.Token == "" {
		t.Fatalf("login of %s: status %q", login, r.Status)
	}
	tb.tokens[r.Login] = r.Token
	return r.Token
}
