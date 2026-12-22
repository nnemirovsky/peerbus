package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// jsonHeader is the header of a well-formed POST without a token.
func jsonHeader() map[string]string {
	return map[string]string{"Content-Type": "application/json"}
}

// authHeader is the header of a well-formed POST with a token.
func authHeader(token string) map[string]string {
	return map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token}
}

func TestHTTP_Info(t *testing.T) {
	tb := newTestBroker(t)
	r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil)
	got := decodeReply[wire.InfoReply](t, r)
	if !reflect.DeepEqual(got, tb.svc.Info()) {
		t.Errorf("GET info = %+v, want %+v", got, tb.svc.Info())
	}
	for name, want := range map[string]string{
		"Content-Type":           "application/json",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := r.header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	// The members a client reads, under their wire names.
	for _, member := range []string{
		`"protocol_version":"v2"`, `"broker_version":`, `"auth":{"provider":"static","device_flow":false,"browser_login":false}`,
		`"limits":{"max_message_bytes":262144,"rate_limit":30,"rate_window_seconds":600}`,
		`"retention_seconds":2592000`, `"session_ttl_seconds":2592000`, `"keepalive_seconds":20`,
	} {
		if !strings.Contains(string(r.body), member) {
			t.Errorf("info body %s does not hold %s", r.body, member)
		}
	}
	// It needs no token, and a bad one does no harm.
	r = tb.send(t, http.MethodGet, wire.PathInfo, map[string]string{"Authorization": "Bearer nonsense"}, nil)
	if r.status != http.StatusOK {
		t.Errorf("GET info with a bad token = %d, want 200", r.status)
	}
}

func TestHTTP_WrongMethod(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tests := []struct {
		method string
		path   string
		allow  string
	}{
		{http.MethodPost, wire.PathInfo, "GET"},
		{http.MethodHead, wire.PathInfo, "GET"},
		{http.MethodGet, wire.PathWhoAmI, "POST"},
		{http.MethodPut, wire.PathWhoAmI, "POST"},
		{http.MethodDelete, wire.PathLogout, "POST"},
		{http.MethodGet, wire.PathDeviceStart, "POST"},
		{http.MethodGet, wire.PathDevicePoll, "POST"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := tb.send(t, tc.method, tc.path, authHeader(token), []byte(`{}`))
			if got := r.header.Get("Allow"); got != tc.allow {
				t.Errorf("Allow = %q, want %q", got, tc.allow)
			}
			if tc.method == http.MethodHead {
				// A reply to HEAD has no body to check.
				if r.status != http.StatusMethodNotAllowed {
					t.Errorf("status = %d, want 405", r.status)
				}
				return
			}
			wantError(t, r, wire.CodeMethodNotAllowed)
		})
	}
	// The logout that was refused revoked nothing.
	if r := tb.whoami(t, token); r.status != http.StatusOK {
		t.Errorf("whoami = %d: %s", r.status, r.body)
	}
}

func TestHTTP_ContentType(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tests := []struct {
		contentType string // "" sends none
		ok          bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"", false},
		{"text/plain", false},
		{"application/x-www-form-urlencoded", false},
		{"application/json-seq", false},
		{"application/json; charset", false},
	}
	for _, tc := range tests {
		t.Run(tc.contentType, func(t *testing.T) {
			header := map[string]string{"Authorization": "Bearer " + token}
			if tc.contentType != "" {
				header["Content-Type"] = tc.contentType
			}
			r := tb.send(t, http.MethodPost, wire.PathWhoAmI, header, []byte(`{}`))
			if tc.ok {
				decodeReply[wire.WhoAmIReply](t, r)
				return
			}
			wantError(t, r, wire.CodeUnsupportedMediaType)
		})
	}
}

// TestHTTP_AckOfTheLargestPage: the ack of the largest page (one record from
// each of wire.MaxPullLimit topics of the longest name) is read on a broker
// whose payload limit is small: the acks do not grow with that limit, and a
// page the broker returned can always be acked.
func TestHTTP_AckOfTheLargestPage(t *testing.T) {
	tb := longTopicsFixture(t)
	page := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: wire.MaxPullLimit})
	if len(page.Messages) != wire.MaxPullLimit || page.More {
		t.Fatalf("pull = %d records, more %v; want the whole fixture in one page", len(page.Messages), page.More)
	}
	acks := make([]wire.AckEntry, 0, len(page.Messages))
	for _, m := range page.Messages {
		acks = append(acks, wire.AckEntry{Log: m.Log, Seq: m.Seq})
	}
	body, err := json.Marshal(wire.AckRequest{Session: "laptop", Acks: acks})
	if err != nil {
		t.Fatal(err)
	}
	if limit := wire.BodyLimit(longTopicsMaxMessage); len(body) <= limit {
		t.Fatalf("the ack body is %d bytes, within the send body limit %d: the fixture shows nothing", len(body), limit)
	}
	if got := decodeReply[wire.AckReply](t, tb.ackEntries(t, "alice", "laptop", acks...)); got.Acked != wire.MaxPullLimit {
		t.Errorf("acked = %d, want %d", got.Acked, wire.MaxPullLimit)
	}
	if left := tb.unread(t, "alice", "laptop"); len(left) != 0 {
		t.Errorf("%d records unread after the ack", len(left))
	}
}

// TestHTTP_BodyLimit: an operation that takes a token reads a body as large
// as a message needs, and one that takes none reads a few KiB, because that
// body is read for anybody who reaches the broker.
func TestHTTP_BodyLimit(t *testing.T) {
	const maxMessage = 1024
	tb := newTestBroker(t, withGitHub(allowAlice), withConfig(func(c *Config) { c.MaxMessageBytes = maxMessage }))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")

	// body returns a request of exactly n bytes whose one member is name.
	body := func(name string, n int) []byte {
		head, tail := `{"`+name+`":"`, `"}`
		return []byte(head + strings.Repeat("h", n-len(head)-len(tail)) + tail)
	}
	tests := []struct {
		name   string
		path   string
		header map[string]string
		member string
		limit  int
		// reached is the error of the operation itself: the body was read.
		reached string
	}{
		{"with a token", wire.PathMessageGet, authHeader(token), "id", apiBodyLimit(maxMessage), wire.CodeInvalidName},
		{"device poll", wire.PathDevicePoll, jsonHeader(), "handle", openBodyLimit, wire.CodeUnknownHandle},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A body of exactly the limit is read and reaches the operation.
			wantError(t, tb.send(t, http.MethodPost, tt.path, tt.header, body(tt.member, tt.limit)), tt.reached)

			r := tb.send(t, http.MethodPost, tt.path, tt.header, body(tt.member, tt.limit+1))
			apiErr := errorOf(t, r, wire.CodeTooLarge)
			if !strings.Contains(apiErr.Message, strconv.Itoa(tt.limit)) {
				t.Errorf("message %q does not name the limit of %d bytes", apiErr.Message, tt.limit)
			}
		})
	}
	if limit := apiBodyLimit(maxMessage); limit != 204680 || openBodyLimit != 4096 {
		t.Errorf("the limits are %d and %d bytes, want 204680 and 4096", limit, openBodyLimit)
	}

	// Starting a login takes no input at all, so its body is as small.
	before := len(tb.gh.Requests())
	r := tb.send(t, http.MethodPost, wire.PathDeviceStart, jsonHeader(), []byte("{"+strings.Repeat(" ", openBodyLimit)+"}"))
	wantError(t, r, wire.CodeTooLarge)
	if got := len(tb.gh.Requests()); got != before {
		t.Errorf("GitHub saw %d requests for the oversized start, want none", got-before)
	}

	// The broker keeps serving after it cut a request short.
	if r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil); r.status != http.StatusOK {
		t.Errorf("GET info after an oversized request = %d", r.status)
	}
}

// stalledRequest opens a connection to the broker and sends the header of a
// request that announces a body of 1000 bytes, and then only the first bytes
// of that body. It returns the connection, which the test closes.
func (tb *testBroker) stalledRequest(t *testing.T, method, path, token string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", tb.srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	head := method + " " + path + " HTTP/1.1\r\nHost: broker.example\r\n" +
		"Content-Type: application/json\r\nContent-Length: 1000\r\n"
	if token != "" {
		head += "Authorization: Bearer " + token + "\r\n"
	}
	if _, err := conn.Write([]byte(head + "\r\n" + `{"handle":"`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	return conn
}

// TestHTTP_StalledBody: a request body has a read deadline. A client that
// sends the header and part of a body and then nothing is answered when the
// deadline passes and loses its connection, on every path: where the broker
// reads the body, and where it answers without reading it and the HTTP
// server reads the rest before the reply goes out.
func TestHTTP_StalledBody(t *testing.T) {
	const readTimeout = 100 * time.Millisecond
	tb := twoPeers(t, withKeepAlive(2*readTimeout), withConfig(func(c *Config) { c.readTimeout = readTimeout }))
	token := tb.token(t, "alice")
	tests := []struct {
		name   string
		method string
		path   string
		token  string
		status int
		code   string
	}{
		{"an operation without a token", http.MethodPost, wire.PathDevicePoll, "", http.StatusBadRequest, wire.CodeBadRequest},
		{"an operation with a token", http.MethodPost, wire.PathPull, token, http.StatusBadRequest, wire.CodeBadRequest},
		{"a token the broker refuses", http.MethodPost, wire.PathPull, "pbt_nobody", http.StatusUnauthorized, wire.CodeUnauthorized},
		{"no token", http.MethodPost, wire.PathSend, "", http.StatusUnauthorized, wire.CodeUnauthorized},
		{"an unknown path", http.MethodPost, "/v2/nope", "", http.StatusNotFound, wire.CodeNotFound},
		{"a method the path does not take", http.MethodPut, wire.PathPull, token, http.StatusMethodNotAllowed, wire.CodeMethodNotAllowed},
		{"a stream the broker refuses", http.MethodGet, wire.PathStream, "pbt_nobody", http.StatusUnauthorized, wire.CodeUnauthorized},
		{"info with a body", http.MethodGet, wire.PathInfo, "", http.StatusOK, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := tb.stalledRequest(t, tt.method, tt.path, tt.token)
			// Without a read deadline in the broker the reply never comes.
			if err := conn.SetReadDeadline(time.Now().Add(streamTimeout)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			in := bufio.NewReader(conn)
			resp, err := http.ReadResponse(in, nil)
			if err != nil {
				t.Fatalf("no reply to a request whose body stalls: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("reading the reply: %v", err)
			}
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d, want %d; body: %s", resp.StatusCode, tt.status, body)
			}
			if tt.code != "" {
				apiErr := errorOf(t, reply{status: resp.StatusCode, header: resp.Header, body: body}, tt.code)
				if tt.status == http.StatusBadRequest && !strings.Contains(apiErr.Message, "did not arrive in time") {
					t.Errorf("message = %q, want it to say that the body did not arrive in time", apiErr.Message)
				}
			}
			// What is left of the body cannot be told from a next request,
			// so the broker closes the connection.
			var netErr net.Error
			if _, err := in.ReadByte(); err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
				t.Errorf("read after the reply = %v, want the connection closed", err)
			}
		})
	}

	// A stream the broker accepts leaves an announced body alone and runs on
	// when the read deadline of its request has passed.
	t.Run("a stream with a body", func(t *testing.T) {
		path := wire.PathStream + "?" + wire.StreamSessionParam + "=laptop"
		conn := tb.stalledRequest(t, http.MethodGet, path, token)
		if err := conn.SetReadDeadline(time.Now().Add(streamTimeout)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("the stream did not start: %v", err)
		}
		// The connection goes first: closing the body of a stream that is
		// still open would read the stream to its end.
		defer func() {
			_ = conn.Close()
			_ = resp.Body.Close()
		}()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the stream did not start: status %d", resp.StatusCode)
		}
		lines := bufio.NewScanner(resp.Body)
		var events []string
		pinged := false
		for len(events) < 3 && lines.Scan() {
			line := lines.Text()
			if name, ok := strings.CutPrefix(line, "event: "); ok {
				events = append(events, name)
			}
			// The first keep-alive comes two read deadlines after the
			// request, so the deadline is over when the message is sent.
			if line == ": "+pingComment && !pinged {
				pinged = true
				tb.sendDirect(t, "bob", "desk", "alice/laptop", "after the read deadline")
			}
		}
		if want := []string{wire.EventHello, wire.EventCaughtUp, wire.EventMessage}; !slices.Equal(events, want) {
			t.Errorf("events = %v (%v), want %v", events, lines.Err(), want)
		}
	})
}

// TestHTTP_BodyInTime: a body that arrives in time is read, and the deadline
// it was read under is gone afterwards (the HTTP server lifts it with the
// last byte of the body): an operation that takes longer than the deadline
// is not cut off, and its connection serves the next request.
func TestHTTP_BodyInTime(t *testing.T) {
	const readTimeout = 100 * time.Millisecond
	tb := newTestBroker(t, withConfig(func(c *Config) { c.readTimeout = readTimeout }))
	slow := handle(newAPI(tb.svc), false, func(ctx context.Context, _ Caller, _ wire.Empty) (wire.Empty, error) {
		// Nothing but time shows that a deadline did not fire.
		select {
		case <-ctx.Done():
			return wire.Empty{}, fmt.Errorf("the request was cancelled: %w", context.Cause(ctx))
		case <-time.After(3 * readTimeout):
			return wire.Empty{}, nil
		}
	})
	var connections atomic.Int64
	srv := httptest.NewUnstartedServer(slow)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)

	for i := range 2 {
		resp, err := tb.client.Post(srv.URL, wire.ContentTypeJSON, strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d: %s\n%s", i, resp.StatusCode, body, tb.log.String())
		}
		if resp.Close {
			t.Errorf("request %d: the broker closes the connection", i)
		}
	}
	if got := connections.Load(); got != 1 {
		t.Errorf("the two requests took %d connections, want one that is used again", got)
	}
}

// TestHTTP_BodyReadDeadline: the deadline of a body grows with what the
// client is to send, and a request without a body gets none: the server
// watches its connection from the start, and a deadline that fired there
// would cancel the request.
func TestHTTP_BodyReadDeadline(t *testing.T) {
	const readTimeout = 10 * time.Second
	tb := newTestBroker(t, withConfig(func(c *Config) { c.readTimeout = readTimeout }))
	tests := []struct {
		name   string
		length int64
		limit  int
		// want is the deadline, as a time from now; 0 means none.
		want time.Duration
	}{
		{"no body", 0, 4 << 20, 0},
		{"a small body", 100, 4 << 20, readTimeout},
		{"a body of a MiB", 1 << 20, 4 << 20, 2 * readTimeout},
		{"a body that announces more than the limit", 64 << 20, 4 << 20, 5 * readTimeout},
		{"a body of unknown length", -1, 4 << 20, 5 * readTimeout},
		{"a small limit", -1, openBodyLimit, readTimeout + readTimeout*4/1024},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest(http.MethodPost, wire.PathSend, strings.NewReader(`{}`))
			r.ContentLength = tt.length
			before := time.Now()
			body, err := newAPI(tb.svc).readBody(w, r, tt.limit)
			after := time.Now()
			if err != nil || string(body) != `{}` {
				t.Fatalf("readBody = %q, %v", body, err)
			}
			w.wantReadDeadline(t, before, after, tt.want)
		})
	}

	// Every request with a body is under a deadline before its path is
	// looked at, because a reply that leaves the body unread waits for it
	// too. An operation that reads its body then sets its own.
	for _, tt := range []struct {
		name, method, path, body string
		want                     []time.Duration
	}{
		{"an unknown path", http.MethodPost, "/v2/nope", `{}`, []time.Duration{readTimeout}},
		{"info with a body", http.MethodGet, wire.PathInfo, `{}`, []time.Duration{readTimeout}},
		{"info", http.MethodGet, wire.PathInfo, ``, nil},
		{"an operation without a body", http.MethodPost, wire.PathDevicePoll, ``, nil},
		{"an operation", http.MethodPost, wire.PathDevicePoll, `{}`, []time.Duration{readTimeout, readTimeout}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			r := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			r.Header.Set("Content-Type", wire.ContentTypeJSON)
			before := time.Now()
			tb.svc.Handler().ServeHTTP(w, r)
			after := time.Now()
			if len(w.read) != len(tt.want) {
				t.Fatalf("%d read deadlines, want %d", len(w.read), len(tt.want))
			}
			for i, want := range tt.want {
				if got := w.read[i]; got.Before(before.Add(want)) || got.After(after.Add(want)) {
					t.Errorf("deadline %d = now + %s, want now + %s", i, got.Sub(before), want)
				}
			}
		})
	}
}

// wantReadDeadline checks that the writer was given exactly one read
// deadline, want after a moment between before and after, or none at all
// when want is 0.
func (w *deadlineWriter) wantReadDeadline(t *testing.T, before, after time.Time, want time.Duration) {
	t.Helper()
	if want == 0 {
		if len(w.read) != 0 {
			t.Errorf("read deadlines = %v, want none", w.read)
		}
		return
	}
	if len(w.read) != 1 {
		t.Fatalf("read deadlines = %v, want one", w.read)
	}
	if got := w.read[0]; got.Before(before.Add(want)) || got.After(after.Add(want)) {
		t.Errorf("deadline = now + %s, want now + %s", got.Sub(before), want)
	}
}

// deadlineWriter is a response writer that records the deadlines it is
// given, in order.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	read  []time.Time
	write []time.Time
	// written is how many write deadlines were set when the first byte of
	// the body was written.
	written int
}

func (w *deadlineWriter) SetReadDeadline(t time.Time) error {
	w.read = append(w.read, t)
	return nil
}

func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.write = append(w.write, t)
	return nil
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	if w.Body.Len() == 0 {
		w.written = len(w.write)
	}
	return w.ResponseRecorder.Write(p)
}

// TestWriteJSON_Deadline: a reply is written under a deadline that grows
// with its size, so a client that does not read a reply does not hold it.
// TestPull_StalledClient shows the deadline at work.
func TestWriteJSON_Deadline(t *testing.T) {
	const writeTimeout = 10 * time.Second
	tb := newTestBroker(t, withConfig(func(c *Config) { c.writeTimeout = writeTimeout }))
	tests := []struct {
		name  string
		reply any
		want  time.Duration
	}{
		{"a small reply", wire.Empty{}, writeTimeout},
		{"a reply of two MiB", strings.Repeat("x", 2<<20), 3 * writeTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			before := time.Now()
			newAPI(tb.svc).writeJSON(w, http.StatusOK, tt.reply)
			after := time.Now()
			if len(w.write) != 1 || w.written != 1 {
				t.Fatalf("%d write deadlines, %d of them before the body, want one that is set before the body is written",
					len(w.write), w.written)
			}
			if got := w.write[0]; got.Before(before.Add(tt.want)) || got.After(after.Add(tt.want)) {
				t.Errorf("deadline = now + %s, want now + %s", got.Sub(before), tt.want)
			}
		})
	}
}

func TestTransferTimeout(t *testing.T) {
	const base = 30 * time.Second
	tests := []struct {
		size int
		want time.Duration
	}{
		{0, base},
		{1023, base},
		{openBodyLimit, base + base*4/1024},
		{1 << 20, 2 * base},
		{wire.BodyLimit(wire.DefaultMaxMessageBytes), base + base*1600/1024},
		{wire.BodyLimit(MaxMessageBytesLimit), base + base*393280/1024},
	}
	for _, tt := range tests {
		if got := transferTimeout(base, tt.size); got != tt.want {
			t.Errorf("transferTimeout(%s, %d) = %s, want %s", base, tt.size, got, tt.want)
		}
	}
	// The largest body a broker can be configured for has hours, not an
	// overflowed duration.
	if got := transferTimeout(base, wire.BodyLimit(MaxMessageBytesLimit)); got < time.Hour || got > 4*time.Hour {
		t.Errorf("the largest body has %s", got)
	}
}

func TestHTTP_UnknownPath(t *testing.T) {
	tb := newTestBroker(t)
	for _, path := range []string{
		"/", "/v2", "/v2/", "/v2/nope", "/v1/info", "/info",
		wire.PathInfo + "/", wire.PathWhoAmI + "/", wire.PathWhoAmI + "/extra", "/v2/auth", "/V2/INFO",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(method+" "+path, func(t *testing.T) {
				r := tb.send(t, method, path, authHeader(tb.token(t, "alice")), []byte(`{}`))
				wantError(t, r, wire.CodeNotFound)
			})
		}
	}
}

func TestHTTP_BadBody(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")

	tests := []struct {
		name string
		path string
		body string
		ok   bool
	}{
		{"an empty object", wire.PathWhoAmI, `{}`, true},
		{"whitespace around the object", wire.PathWhoAmI, " \r\n\t{ } \n", true},
		{"an unknown member", wire.PathWhoAmI, `{"session":"laptop"}`, false},
		{"an unknown member next to a known one", wire.PathDevicePoll, `{"handle":"h","extra":1}`, false},
		{"a member of the wrong type", wire.PathDevicePoll, `{"handle":7}`, false},
		{"no body", wire.PathWhoAmI, ``, false},
		{"only whitespace", wire.PathWhoAmI, "  \n", false},
		{"null", wire.PathWhoAmI, `null`, false},
		{"an array", wire.PathWhoAmI, `[]`, false},
		{"a string", wire.PathWhoAmI, `"{}"`, false},
		{"a number", wire.PathWhoAmI, `1`, false},
		{"an object cut short", wire.PathWhoAmI, `{`, false},
		{"not JSON", wire.PathWhoAmI, `{handle}`, false},
		{"two objects", wire.PathWhoAmI, `{} {}`, false},
		{"text after the object", wire.PathWhoAmI, `{} x`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tb.send(t, http.MethodPost, tc.path, authHeader(token), []byte(tc.body))
			if tc.ok {
				if r.status != http.StatusOK {
					t.Errorf("status = %d, want 200; body: %s", r.status, r.body)
				}
				return
			}
			wantError(t, r, wire.CodeBadRequest)
		})
	}

	t.Run("the token is checked before the body is read", func(t *testing.T) {
		r := tb.send(t, http.MethodPost, wire.PathWhoAmI, authHeader("pbt_wrong"), []byte(`not json`))
		wantError(t, r, wire.CodeUnauthorized)
	})
	t.Run("the content type is checked before the token", func(t *testing.T) {
		r := tb.send(t, http.MethodPost, wire.PathWhoAmI, map[string]string{"Content-Type": "text/plain"}, []byte(`{}`))
		wantError(t, r, wire.CodeUnsupportedMediaType)
	})
}

func TestHTTP_PanicIsRecovered(t *testing.T) {
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		panic("the policy blew up")
	}}
	tb := newTestBroker(t, withProvider(provider))

	apiErr := errorOf(t, tb.whoami(t, tb.token(t, "alice")), wire.CodeInternal)
	if apiErr.Message != "internal error" {
		t.Errorf("message = %q, want nothing but \"internal error\"", apiErr.Message)
	}
	log := tb.log.String()
	if !strings.Contains(log, "handler panicked") || !strings.Contains(log, "the policy blew up") {
		t.Errorf("the panic was not logged: %s", log)
	}
	assertNoSecret(t, "the log", log, tb.token(t, "alice"))

	// One handler that panicked does not take the broker down.
	if r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil); r.status != http.StatusOK {
		t.Errorf("GET info after a panic = %d", r.status)
	}
}

func TestHTTP_AbortIsNotSwallowed(t *testing.T) {
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		panic(http.ErrAbortHandler)
	}}
	tb := newTestBroker(t, withProvider(provider))

	req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tb.token(t, "alice"))
	rec := httptest.NewRecorder()

	defer func() {
		v := recover()
		if err, ok := v.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want http.ErrAbortHandler passed on", v)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("an aborted handler wrote a reply: %s", rec.Body)
		}
	}()
	tb.svc.Handler().ServeHTTP(rec, req)
}

func TestHTTP_InternalErrorSaysNothing(t *testing.T) {
	t.Run("a provider that fails", func(t *testing.T) {
		provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
			return errors.New("the directory at ldap.internal.example is down")
		}}
		tb := newTestBroker(t, withProvider(provider))
		r := tb.whoami(t, tb.token(t, "alice"))
		apiErr := errorOf(t, r, wire.CodeInternal)
		if apiErr.Message != "internal error" || strings.Contains(string(r.body), "ldap") {
			t.Errorf("body %s tells the caller what failed", r.body)
		}
		if !strings.Contains(tb.log.String(), "ldap.internal.example") {
			t.Errorf("the cause was not logged: %s", tb.log.String())
		}
	})

	t.Run("a store that fails", func(t *testing.T) {
		tb := newTestBroker(t)
		if err := tb.store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		r := tb.whoami(t, tb.token(t, "alice"))
		apiErr := errorOf(t, r, wire.CodeInternal)
		if apiErr.Message != "internal error" || strings.Contains(string(r.body), "store") {
			t.Errorf("body %s tells the caller what failed", r.body)
		}
		if !strings.Contains(tb.log.String(), "store: closed") {
			t.Errorf("the cause was not logged: %s", tb.log.String())
		}
	})
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{"", ""},
		{"Bearer abc", "abc"},
		{"bearer abc", "abc"},
		{"BEARER abc", "abc"},
		{"Bearer   abc  ", "abc"},
		{"Bearer a b", "a b"},
		{"Bearer", ""},
		{"Bearer ", ""},
		{"Basic abc", ""},
		{"abc", ""},
		{"Bearerabc", ""},
	}
	for _, tc := range tests {
		t.Run(tc.header, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			if got := bearerToken(req); got != tc.want {
				t.Errorf("bearerToken(%q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestWriteError_StatusFromCode(t *testing.T) {
	tb := newTestBroker(t)
	req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, nil)

	// An error built without a constructor has no status of its own.
	rec := httptest.NewRecorder()
	newAPI(tb.svc).writeError(rec, req, &wire.Error{Code: wire.CodeSessionExists, Message: "taken"})
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409 from the code", rec.Code)
	}
	if got := rec.Body.String(); got != `{"error":{"code":"session_exists","message":"taken"}}`+"\n" {
		t.Errorf("body = %s", got)
	}

	// A message is written as it is, without HTML escaping.
	rec = httptest.NewRecorder()
	newAPI(tb.svc).writeError(rec, req, wire.BadRequest(`<a> & "b"`))
	if got := rec.Body.String(); got != `{"error":{"code":"bad_request","message":"<a> & \"b\""}}`+"\n" {
		t.Errorf("body = %s", got)
	}
}
