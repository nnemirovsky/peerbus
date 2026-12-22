package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const testTimeout = 10 * time.Second

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// loginClient returns a client of the broker with the token of login.
func loginClient(b *brokertest.Broker, login string) *client.Client {
	return client.New(b.URL(), b.Token(login))
}

// payloadFor builds a payload sent by from.
func payloadFor(t *testing.T, id, from string, kind wire.Kind, to string, body string) string {
	t.Helper()
	raw, err := wire.BuildPayload(wire.Payload{
		ID: id, From: from, To: to, Kind: kind,
		TS: "2026-11-27T10:00:00Z", Source: "peer-bus", Body: json.RawMessage(body),
	})
	if err != nil {
		t.Fatalf("build the payload: %v", err)
	}
	return string(raw)
}

func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	_ = asError(t, err, code)
}

// asError checks the code of err and returns the error.
func asError(t *testing.T, err error, code string) *wire.Error {
	t.Helper()
	var we *wire.Error
	if !errors.As(err, &we) {
		t.Fatalf("error = %v, want a *wire.Error with code %s", err, code)
	}
	if we.Code != code {
		t.Fatalf("code = %s (%v), want %s", we.Code, err, code)
	}
	return we
}

// TestMethods runs every operation of the API through the client against a
// real broker.
func TestMethods(t *testing.T) {
	ctx := testContext(t)
	b := brokertest.New(t)
	alice, bob := loginClient(b, "alice"), loginClient(b, "bob")
	const topic = "conflict/widgets/12+15"

	info, err := (&client.Client{BaseURL: b.URL()}).Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.ProtocolVersion != wire.ProtocolVersion || info.Limits.MaxMessageBytes != wire.DefaultMaxMessageBytes {
		t.Errorf("info = %+v", info)
	}

	who, err := alice.WhoAmI(ctx)
	if err != nil || who.Login != "alice" || who.Provider != identity.ProviderStatic {
		t.Fatalf("WhoAmI = %+v, %v", who, err)
	}

	created, err := alice.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "laptop"})
	if err != nil || !created.Created || created.Session.Name != "laptop" {
		t.Fatalf("SessionEnsure = %+v, %v", created, err)
	}
	if _, err := alice.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "laptop", CreateOnly: true}); err == nil {
		t.Error("SessionEnsure with create_only on an existing session succeeded")
	} else {
		requireCode(t, err, wire.CodeSessionExists)
	}
	if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
		t.Fatalf("SessionEnsure bob: %v", err)
	}
	list, err := alice.SessionList(ctx, wire.SessionListRequest{})
	if err != nil || len(list.Sessions) != 2 {
		t.Fatalf("SessionList = %+v, %v", list, err)
	}

	tp, err := alice.TopicEnsure(ctx, wire.TopicRequest{Topic: topic})
	if err != nil || !tp.Created || tp.Topic.Name != topic {
		t.Fatalf("TopicEnsure = %+v, %v", tp, err)
	}
	topics, err := alice.TopicList(ctx, wire.TopicListRequest{Prefix: "conflict/"})
	if err != nil || len(topics.Topics) != 1 {
		t.Fatalf("TopicList = %+v, %v", topics, err)
	}
	if _, err := alice.TopicInfo(ctx, wire.TopicRequest{Topic: "nope"}); err == nil {
		t.Error("TopicInfo of an unknown topic succeeded")
	} else {
		requireCode(t, err, wire.CodeUnknownTopic)
	}

	sub, err := bob.Subscribe(ctx, wire.SubscribeRequest{Session: "desk", Topic: topic})
	if err != nil || sub.Subscription.Log.Name != topic {
		t.Fatalf("Subscribe = %+v, %v", sub, err)
	}

	sent, err := alice.Send(ctx, wire.SendRequest{
		Session: "laptop",
		Payload: payloadFor(t, "msg-0000001", "alice/laptop", wire.KindTopic, topic, `{"text":"hello"}`),
	})
	if err != nil || sent.Seq != 1 || sent.ID != "msg-0000001" {
		t.Fatalf("Send payload form = %+v, %v", sent, err)
	}
	direct, err := alice.Send(ctx, wire.SendRequest{
		Session: "laptop",
		Message: &wire.SendMessage{Kind: wire.KindDirect, To: "bob/desk", Body: json.RawMessage(`"psst"`)},
	})
	if err != nil || direct.Log.Kind != wire.KindDirect {
		t.Fatalf("Send message form = %+v, %v", direct, err)
	}

	subs, err := bob.Subscriptions(ctx, wire.SessionRequest{Session: "desk"})
	if err != nil {
		t.Fatalf("Subscriptions: %v", err)
	}
	var unread int64
	for _, s := range subs.Subscriptions {
		unread += s.Unread
	}
	if unread != 2 {
		t.Errorf("unread = %d, want 2 (%+v)", unread, subs.Subscriptions)
	}

	page, err := bob.Pull(ctx, wire.PullRequest{Session: "desk"})
	if err != nil || len(page.Messages) != 2 || page.More {
		t.Fatalf("Pull = %d messages, more %v, %v", len(page.Messages), page.More, err)
	}
	acks := make([]wire.AckEntry, 0, len(page.Messages))
	for _, m := range page.Messages {
		acks = append(acks, wire.AckEntry{Log: m.Log, Seq: m.Seq})
	}
	if reply, err := bob.Ack(ctx, wire.AckRequest{Session: "desk", Acks: acks}); err != nil || reply.Acked != 2 {
		t.Fatalf("Ack = %+v, %v", reply, err)
	}
	if again, err := bob.Pull(ctx, wire.PullRequest{Session: "desk"}); err != nil || len(again.Messages) != 0 {
		t.Fatalf("Pull after the ack = %+v, %v", again, err)
	}

	msg, err := bob.MessageGet(ctx, wire.MessageGetRequest{ID: "msg-0000001"})
	if err != nil || msg.Seq != 1 || msg.Attestation.From != "alice/laptop" {
		t.Fatalf("MessageGet = %+v, %v", msg, err)
	}

	if err := bob.Unsubscribe(ctx, wire.UnsubscribeRequest{Session: "desk", Topic: topic}); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if err := bob.SessionDelete(ctx, wire.SessionRequest{Session: "desk"}); err != nil {
		t.Fatalf("SessionDelete: %v", err)
	}
	if _, err := bob.Pull(ctx, wire.PullRequest{Session: "desk"}); err == nil {
		t.Error("Pull on a deleted session succeeded")
	} else {
		requireCode(t, err, wire.CodeUnknownSession)
	}

	// A static token cannot be logged out, and a static broker has no
	// device flow.
	requireCode(t, alice.Logout(ctx), wire.CodeUnsupported)
	_, err = alice.DeviceStart(ctx)
	requireCode(t, err, wire.CodeUnsupported)
}

// TestDeviceFlowAndLogout runs the login calls against a broker with the
// GitHub provider.
func TestDeviceFlowAndLogout(t *testing.T) {
	ctx := testContext(t)
	b := brokertest.New(t, brokertest.WithGitHub(identity.Policy{AllowedUsers: []string{"alice"}}))
	b.GitHub().AddUser("alice", 1001)
	anon := &client.Client{BaseURL: b.URL()}

	start, err := anon.DeviceStart(ctx)
	if err != nil || start.Handle == "" || start.UserCode == "" {
		t.Fatalf("DeviceStart = %+v, %v", start, err)
	}
	b.GitHub().Approve(start.UserCode, "alice")
	done, err := anon.DevicePoll(ctx, wire.DevicePollRequest{Handle: start.Handle})
	if err != nil {
		t.Fatalf("DevicePoll: %v", err)
	}
	if done.Status != wire.DeviceStatusOK || done.Token == "" || done.Login != "alice" {
		t.Fatalf("DevicePoll after approval = %+v", done)
	}

	c := client.New(b.URL(), done.Token)
	if who, err := c.WhoAmI(ctx); err != nil || who.Login != "alice" {
		t.Fatalf("WhoAmI = %+v, %v", who, err)
	}
	if err := c.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	_, err = c.WhoAmI(ctx)
	requireCode(t, err, wire.CodeUnauthorized)
}

func TestBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		ok        bool
	}{
		{"http", "http://broker.example:47821", true},
		{"https with a path prefix", "https://broker.example/peerbus/", true},
		{"no scheme", "broker.example:47821", false},
		{"ftp", "ftp://broker.example", false},
		{"no host", "http://", false},
		{"empty", "", false},
		{"not a url", "http://[::1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&client.Client{BaseURL: tc.url}).Info(testContext(t))
			if tc.ok {
				// Nothing listens there; the address itself is fine.
				var we *wire.Error
				if err == nil || errors.As(err, &we) || strings.Contains(err.Error(), "must start with") {
					t.Errorf("err = %v, want a connection failure", err)
				}
				return
			}
			if err == nil {
				t.Fatal("a bad address was accepted")
			}
		})
	}
}

// replyServer answers every request with the given status, content type
// and body.
func replyServer(t *testing.T, status int, contentType, body string, headers ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func errorBody(code, message string, retry int) string {
	raw, _ := json.Marshal(wire.ErrorReply{Error: &wire.Error{Code: code, Message: message, RetryAfterSeconds: retry}})
	return string(raw)
}

const secretToken = "pbt_super-secret-token-value-0123456789"

func TestErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		code   string
		retry  int
	}{
		{"unauthorized", http.StatusUnauthorized, wire.CodeUnauthorized, 0},
		{"forbidden", http.StatusForbidden, wire.CodeForbidden, 0},
		{"not found", http.StatusNotFound, wire.CodeUnknownSession, 0},
		{"method not allowed", http.StatusMethodNotAllowed, wire.CodeMethodNotAllowed, 0},
		{"conflict", http.StatusConflict, wire.CodeIDConflict, 0},
		{"too large", http.StatusRequestEntityTooLarge, wire.CodeTooLarge, 0},
		{"unsupported media type", http.StatusUnsupportedMediaType, wire.CodeUnsupportedMediaType, 0},
		{"rate limited", http.StatusTooManyRequests, wire.CodeRateLimited, 42},
		{"internal", http.StatusInternalServerError, wire.CodeInternal, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, "application/json", errorBody(tc.code, "the broker says no", tc.retry))
			c := client.New(srv.URL, secretToken)
			_, err := c.Pull(testContext(t), wire.PullRequest{Session: "laptop"})
			we := asError(t, err, tc.code)
			if we.Status != tc.status || we.RetryAfterSeconds != tc.retry || we.Message != "the broker says no" {
				t.Errorf("error = %+v, want status %d retry %d", we, tc.status, tc.retry)
			}
		})
	}
}

func TestErrorBodiesThatAreNotErrors(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"html error page", "text/html", "<html><body>502 Bad Gateway</body></html>", http.StatusBadGateway},
		{"empty body", "", "", http.StatusServiceUnavailable},
		{"json without an error", "application/json", `{"hello":"world"}`, http.StatusBadGateway},
		{"json with the wrong content type", "text/plain", errorBody(wire.CodeForbidden, "x", 0), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, tc.contentType, tc.body)
			_, err := client.New(srv.URL, secretToken).WhoAmI(testContext(t))
			we := asError(t, err, wire.CodeInternal)
			if we.Status != tc.status || !strings.Contains(we.Message, "HTTP") {
				t.Errorf("error = %+v, want an internal error carrying status %d", we, tc.status)
			}
			if strings.Contains(we.Message, "<html>") {
				t.Errorf("the HTML body leaked into the message: %q", we.Message)
			}
		})
	}
}

func TestMalformedSuccessReply(t *testing.T) {
	srv := replyServer(t, http.StatusOK, "application/json", "not json")
	_, err := client.New(srv.URL, secretToken).WhoAmI(testContext(t))
	requireCode(t, err, wire.CodeInternal)
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	_, err = client.New("http://"+addr, secretToken).WhoAmI(testContext(t))
	if err == nil {
		t.Fatal("a refused connection succeeded")
	}
	var we *wire.Error
	if errors.As(err, &we) {
		t.Errorf("a network failure is a *wire.Error: %v", err)
	}
}

func TestContextCancellation(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	t.Run("caller cancels", func(t *testing.T) {
		ctx, cancel := context.WithCancel(testContext(t))
		errc := make(chan error, 1)
		go func() {
			_, err := client.New(srv.URL, secretToken).WhoAmI(ctx)
			errc <- err
		}()
		select {
		case <-started:
		case <-time.After(testTimeout):
			t.Fatal("the request never reached the server")
		}
		cancel()
		select {
		case err := <-errc:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v, want context.Canceled", err)
			}
		case <-time.After(testTimeout):
			t.Fatal("the call did not return after the cancellation")
		}
	})

	t.Run("call timeout", func(t *testing.T) {
		c := &client.Client{BaseURL: srv.URL, Token: secretToken, CallTimeout: 50 * time.Millisecond}
		_, err := c.WhoAmI(testContext(t))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want context.DeadlineExceeded", err)
		}
	})
}

// TestTokenNeverInErrors: whatever fails and whatever the server echoes, no
// error string carries the token.
func TestTokenNeverInErrors(t *testing.T) {
	echo := replyServer(t, http.StatusUnauthorized, "application/json",
		errorBody(wire.CodeUnauthorized, "the token "+secretToken+" is unknown", 0))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	hang := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		// Read the request first: the server notices a client that went away
		// only once the body is consumed.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(hang.Close)

	for name, c := range map[string]*client.Client{
		"echoing server":   client.New(echo.URL, secretToken),
		"refused":          client.New("http://"+dead, secretToken),
		"timeout":          {BaseURL: hang.URL, Token: secretToken, CallTimeout: 20 * time.Millisecond},
		"token in the url": client.New("http://"+secretToken+"@"+dead, secretToken),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.WhoAmI(testContext(t))
			if err == nil {
				t.Fatal("no error")
			}
			if strings.Contains(err.Error(), secretToken) {
				t.Errorf("the error carries the token: %v", err)
			}
		})
	}
}

// TestPullPageEndsEarly: the broker ends a page on its byte budget, so a pull
// with a large limit comes back short with More set, and paging with the
// after floors returns every record once.
func TestPullPageEndsEarly(t *testing.T) {
	ctx := testContext(t)
	const budget = 4096
	b := brokertest.New(t, brokertest.WithPageBytes(budget))
	alice, bob := loginClient(b, "alice"), loginClient(b, "bob")
	const topic = "paging"
	for _, c := range []struct {
		c       *client.Client
		session string
	}{{alice, "laptop"}, {bob, "desk"}} {
		if _, err := c.c.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: c.session}); err != nil {
			t.Fatalf("SessionEnsure: %v", err)
		}
	}
	if _, err := bob.Subscribe(ctx, wire.SubscribeRequest{Session: "desk", Topic: topic}); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	const total = 5
	filler := strings.Repeat("x", budget*3/4)
	for i := range total {
		id := "paged-message-" + string(rune('a'+i))
		body := `{"text":"` + filler + `"}`
		if _, err := alice.Send(ctx, wire.SendRequest{
			Session: "laptop",
			Payload: payloadFor(t, id, "alice/laptop", wire.KindTopic, topic, body),
		}); err != nil {
			t.Fatalf("Send %d: %v", i, err)
		}
	}

	first, err := bob.Pull(ctx, wire.PullRequest{Session: "desk", Limit: 500})
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if len(first.Messages) == 0 || len(first.Messages) >= total || !first.More {
		t.Fatalf("first page = %d records, more %v; want a short page with more", len(first.Messages), first.More)
	}

	// Page with floors, without acking, until the broker says it is done.
	var seen []string
	floors := map[wire.LogRef]int64{}
	for pages := 0; ; pages++ {
		if pages > total {
			t.Fatal("paging does not terminate")
		}
		req := wire.PullRequest{Session: "desk", Limit: 500}
		for log, seq := range floors {
			req.After = append(req.After, wire.PullFloor{Log: log, Seq: seq})
		}
		page, err := bob.Pull(ctx, req)
		if err != nil {
			t.Fatalf("Pull page %d: %v", pages, err)
		}
		for _, m := range page.Messages {
			seen = append(seen, m.ID)
			floors[m.Log] = m.Seq
		}
		if !page.More {
			break
		}
		if len(page.Messages) == 0 {
			t.Fatal("a page with more to come held no record")
		}
	}
	if len(seen) != total {
		t.Fatalf("paging returned %d records %v, want %d", len(seen), seen, total)
	}
	unique := map[string]bool{}
	for _, id := range seen {
		unique[id] = true
	}
	if len(unique) != total {
		t.Errorf("paging returned a record twice: %v", seen)
	}
}

// TestOpenCallsCarryNoToken: the three calls that take no token (info and
// the two device-flow calls) go out without one even when the client holds
// it, and so does the info call a stream starts with. Every other call
// carries it.
func TestOpenCallsCarryNoToken(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == wire.PathStream {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"unknown_session","message":"no"}}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	// sent returns the Authorization header the last request to path had.
	sent := func(path string) (header string, reached bool) {
		mu.Lock()
		defer mu.Unlock()
		header, reached = seen[path]
		return header, reached
	}
	ctx := testContext(t)
	c := client.New(srv.URL, secretToken)

	if _, err := c.Info(ctx); err != nil {
		t.Fatalf("Info: %v", err)
	}
	if _, err := c.DeviceStart(ctx); err != nil {
		t.Fatalf("DeviceStart: %v", err)
	}
	if _, err := c.DevicePoll(ctx, wire.DevicePollRequest{Handle: "h"}); err != nil {
		t.Fatalf("DevicePoll: %v", err)
	}
	if _, err := c.BrowserStart(ctx, wire.BrowserStartRequest{}); err != nil {
		t.Fatalf("BrowserStart: %v", err)
	}
	if _, err := c.BrowserFinish(ctx, wire.BrowserFinishRequest{}); err != nil {
		t.Fatalf("BrowserFinish: %v", err)
	}
	for _, path := range []string{wire.PathInfo, wire.PathDeviceStart, wire.PathDevicePoll, wire.PathBrowserStart, wire.PathBrowserFinish} {
		if got, ok := sent(path); !ok || got != "" {
			t.Errorf("%s was sent with Authorization %q (reached: %v), want none", path, got, ok)
		}
	}

	mu.Lock()
	delete(seen, wire.PathInfo)
	mu.Unlock()
	if _, err := c.Stream(ctx, "laptop"); err == nil {
		t.Fatal("Stream succeeded against a server without the session")
	}
	if got, ok := sent(wire.PathInfo); !ok || got != "" {
		t.Errorf("the info call of Stream was sent with Authorization %q (reached: %v), want none", got, ok)
	}
	if _, err := c.WhoAmI(ctx); err != nil {
		t.Fatalf("WhoAmI: %v", err)
	}
	for _, path := range []string{wire.PathStream, wire.PathWhoAmI} {
		if got, _ := sent(path); got != "Bearer "+secretToken {
			t.Errorf("%s was sent with Authorization %q, want the token", path, got)
		}
	}
}

// TestBrokerLogin: the login a client works as is the broker's answer, and a
// stored login that names somebody else is reported, in whatever case either
// is spelled.
func TestBrokerLogin(t *testing.T) {
	ctx := testContext(t)
	b := brokertest.New(t)
	alice := loginClient(b, "alice")
	for _, tc := range []struct {
		name, stored string
		differs      bool
	}{
		{"nothing stored", "", false},
		{"the same login", "alice", false},
		{"the same login in another case", "Alice", false},
		{"another login", "bob", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			login, differs, err := alice.BrokerLogin(ctx, tc.stored)
			if err != nil || login != "alice" || differs != tc.differs {
				t.Fatalf("BrokerLogin(%q) = %q, %v, %v, want alice, %v", tc.stored, login, differs, err, tc.differs)
			}
		})
	}
	if _, _, err := client.New(b.URL(), "no such token").BrokerLogin(ctx, "alice"); !wire.IsCode(err, wire.CodeUnauthorized) {
		t.Fatalf("BrokerLogin with a token the broker does not know = %v, want unauthorized", err)
	}
}

// TestEndpoint: a path goes under the broker's own path, the query and the
// fragment are dropped, and an address that is no http or https URL with a
// host is refused.
func TestEndpoint(t *testing.T) {
	for _, tc := range []struct{ base, want, err string }{
		{base: "https://broker.example", want: "https://broker.example/mcp"},
		{base: "https://broker.example/", want: "https://broker.example/mcp"},
		{base: "http://127.0.0.1:47821", want: "http://127.0.0.1:47821/mcp"},
		{base: "https://broker.example/peerbus", want: "https://broker.example/peerbus/mcp"},
		{base: "https://broker.example/peerbus//", want: "https://broker.example/peerbus/mcp"},
		{base: "https://broker.example/peerbus?view=1", want: "https://broker.example/peerbus/mcp"},
		{base: "https://broker.example/peerbus#overview", want: "https://broker.example/peerbus/mcp"},
		{base: "https://broker.example/peerbus?view=1#overview", want: "https://broker.example/peerbus/mcp"},
		{base: "https://broker.example/peerbus?", want: "https://broker.example/peerbus/mcp"},
		{base: "broker.example", err: "must start with http:// or https://"},
		{base: "ftp://broker.example", err: "must start with http:// or https://"},
		{base: "https:///peerbus", err: "has no host"},
		{base: "https://broker.example/%zz", err: "not a URL"},
	} {
		got, err := client.Endpoint(tc.base, wire.PathMCP)
		switch {
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("Endpoint(%q) = %q, %v, want an error with %q", tc.base, got, err, tc.err)
		case tc.err == "" && (err != nil || got != tc.want):
			t.Errorf("Endpoint(%q) = %q, %v, want %q", tc.base, got, err, tc.want)
		}
	}
}

// A client with an address that is no http or https URL fails before any
// request, and says it is the client's error.
func TestClientRefusesABadAddress(t *testing.T) {
	_, err := (&client.Client{BaseURL: "broker.example"}).Info(testContext(t))
	if err == nil || !strings.HasPrefix(err.Error(), "client: the broker address") {
		t.Fatalf("err = %v, want the client's address error", err)
	}
}
