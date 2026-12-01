package broker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// heldRequest is a request whose header the broker has taken and whose body
// the test still holds back.
type heldRequest struct {
	conn net.Conn
	r    *bufio.Reader
	req  *http.Request
	body []byte
}

// holdRequest sends the header of a POST with a token and stops there. It
// returns when the broker has asked for the body: the request announces
// "Expect: 100-continue", and the HTTP server answers that with "100
// Continue" at the first read of the body, which the broker makes after it
// has checked the token. So the broker has accepted the token of a held
// request and waits for the rest of it.
func (tb *testBroker) holdRequest(t *testing.T, path, token string, request any) *heldRequest {
	t.Helper()
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	conn, err := net.Dial("tcp", tb.srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	head := "POST " + path + " HTTP/1.1\r\nHost: broker.example\r\n" +
		"Authorization: Bearer " + token + "\r\n" +
		"Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n" +
		"Expect: 100-continue\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatalf("write the header: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, tb.srv.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	held := &heldRequest{conn: conn, r: bufio.NewReader(conn), req: req, body: body}
	resp, err := http.ReadResponse(held.r, req)
	if err != nil {
		t.Fatalf("waiting for 100 Continue: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusContinue {
		t.Fatalf("the broker answered %d before the body, want 100 Continue", resp.StatusCode)
	}
	return held
}

// finish sends the body that was held back and returns the answer.
func (h *heldRequest) finish(t *testing.T) reply {
	t.Helper()
	if _, err := h.conn.Write(h.body); err != nil {
		t.Fatalf("write the body: %v", err)
	}
	resp, err := http.ReadResponse(h.r, h.req)
	if err != nil {
		t.Fatalf("read the reply: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the reply: %v", err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: raw}
}

// handOverAlice gives the login alice of a GitHub broker to another account:
// the account that had it is renamed and a new one takes the name and signs
// in. It returns the token of the new holder.
func (tb *testBroker) handOverAlice(t *testing.T) string {
	t.Helper()
	tb.gh.Rename("alice", "alice-was-here")
	tb.gh.AddUser("alice", 9009)
	return tb.login(t, "alice")
}

// TestLoginReuse_RequestHeldAcrossTheHandover: the token of a request is
// checked when its header arrives, and the client decides when its body
// does. A former holder that holds the body back until the login is somebody
// else's must not have its request run under that login: the new holder has
// made the session the request names, and the request would read that inbox,
// post as that peer or delete that session.
func TestLoginReuse_RequestHeldAcrossTheHandover(t *testing.T) {
	const secret = "for the new holder only"
	tests := []struct {
		name    string
		path    string
		request any
		// intact checks, with the token of the new holder, that the request
		// changed nothing.
		intact func(t *testing.T, tb *testBroker, newToken string)
	}{
		{
			name:    "pull reads the inbox of the new holder",
			path:    wire.PathPull,
			request: wire.PullRequest{Session: "laptop"},
		},
		{
			name: "send posts as the new holder",
			path: wire.PathSend,
			request: wire.SendRequest{Session: "laptop", Message: &wire.SendMessage{
				Kind: wire.KindTopic, To: "conflict/widgets/12+15", Body: textBody("from the former holder"),
			}},
			intact: func(t *testing.T, tb *testBroker, _ string) {
				t.Helper()
				if head := tb.head(t, wire.LogRef{Kind: wire.KindTopic, Name: "conflict/widgets/12+15"}); head != 0 {
					t.Errorf("the former holder posted as alice/laptop: the topic has %d message(s)", head)
				}
			},
		},
		{
			name:    "ack moves a cursor of the new holder",
			path:    wire.PathAck,
			request: wire.AckRequest{Session: "laptop", Acks: []wire.AckEntry{{Log: wire.LogRef{Kind: wire.KindDirect, Name: "alice/laptop"}, Seq: 1}}},
		},
		{
			name:    "session/delete removes a session of the new holder",
			path:    wire.PathSessionDelete,
			request: wire.SessionRequest{Session: "laptop"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withGitHub(allowAlice))
			tb.gh.AddUser("alice", 1001)
			oldToken := tb.login(t, "alice")
			decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, oldToken,
				wire.SessionEnsureRequest{Session: "laptop"}))

			held := tb.holdRequest(t, tt.path, oldToken, tt.request)

			newToken := tb.handOverAlice(t)
			for _, session := range []string{"laptop", "desk"} {
				decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, newToken,
					wire.SessionEnsureRequest{Session: session}))
			}
			sent := decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, newToken, wire.SendRequest{
				Session: "desk",
				Message: &wire.SendMessage{Kind: wire.KindDirect, To: "alice/laptop", Body: textBody(secret)},
			}))

			got := held.finish(t)
			wantError(t, got, wire.CodeUnauthorized)
			if bytes.Contains(got.body, []byte(secret)) {
				t.Errorf("the former holder read a message of the new one: %s", got.body)
			}

			// The new holder still has the session and the unread message.
			pulled := decodeReply[wire.PullReply](t, tb.post(t, wire.PathPull, newToken, wire.PullRequest{Session: "laptop"}))
			if ids := idsOf(pulled.Messages); len(ids) != 1 || ids[0] != sent.ID {
				t.Errorf("the new holder pulls %v, want the one message %s", ids, sent.ID)
			}
			if tt.intact != nil {
				tt.intact(t, tb, newToken)
			}
		})
	}
}

// TestHeldRequest_SameHolder: a request whose body comes late is served when
// its caller still holds the login. Without this the test above would pass
// on a broker that refuses every request with a late body.
func TestHeldRequest_SameHolder(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token,
		wire.SessionEnsureRequest{Session: "laptop"}))

	held := tb.holdRequest(t, wire.PathPull, token, wire.PullRequest{Session: "laptop"})
	// Another login of the same holder changes nothing for it.
	again := tb.login(t, "alice")
	if got := decodeReply[wire.PullReply](t, held.finish(t)); len(got.Messages) != 0 {
		t.Errorf("pull = %+v, want an empty page", got)
	}
	if r := tb.whoami(t, again); r.status != http.StatusOK {
		t.Errorf("whoami with the second token = %d", r.status)
	}
}

// TestHeldRequest_TokenRevoked: the second check of the token is the check
// of Authenticate, so a token that was revoked while the body was held back
// is refused as well.
func TestHeldRequest_TokenRevoked(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token,
		wire.SessionEnsureRequest{Session: "laptop"}))

	held := tb.holdRequest(t, wire.PathSessionDelete, token, wire.SessionRequest{Session: "laptop"})
	if r := tb.post(t, wire.PathLogout, token, wire.Empty{}); r.status != http.StatusOK {
		t.Fatalf("logout = %d: %s", r.status, r.body)
	}
	wantError(t, held.finish(t), wire.CodeUnauthorized)
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil {
		t.Errorf("the session was deleted with a revoked token: %v", err)
	}
}

// TestLoginReuse_TwoLoginsAtOnce: two accounts complete a login under one
// name at the same moment, the one that had the name and the one that took
// it over. Whichever the broker records last holds the login, and the token
// the other one got must not work: it would be a token of the holder in the
// hands of somebody else.
//
// The second login runs inside the first one, at the moment the first reads
// the clock for the lifetime of its token. That is the one point between
// "the provider admitted the account" and "the token is returned" a test
// reaches without a hook in the broker.
func TestLoginReuse_TwoLoginsAtOnce(t *testing.T) {
	var (
		tb         *testBroker
		armed      atomic.Bool
		newToken   string
		newHandled atomic.Bool
	)
	// The service reads this clock; the store and the provider keep the one
	// of the test broker, which shows the same time.
	base := newTestClock()
	clock := func() time.Time {
		if armed.CompareAndSwap(true, false) {
			newToken = tb.handOverAlice(t)
			newHandled.Store(true)
		}
		return base.Now()
	}
	tb = newTestBroker(t, withGitHub(allowAlice),
		withConfig(func(c *Config) { c.TokenTTL = time.Hour }), withOption(WithClock(clock)))
	tb.gh.AddUser("alice", 1001)

	start := tb.startLogin(t)
	tb.gh.Approve(start.UserCode, "alice")
	armed.Store(true)
	first := decodeReply[wire.DevicePollReply](t, tb.poll(t, start.Handle))
	if !newHandled.Load() {
		t.Fatal("the second login did not run inside the first: the test proves nothing")
	}
	oldToken := first.Token

	id, err := tb.store.GetIdentity("alice")
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	holder, other := oldToken, newToken
	switch id.Subject {
	case "1001":
	case "9009":
		holder, other = newToken, oldToken
	default:
		t.Fatalf("the identity has subject %q, want one of the two accounts", id.Subject)
	}
	if r := tb.whoami(t, holder); r.status != http.StatusOK {
		t.Errorf("whoami with the token of the holder (subject %s) = %d: %s", id.Subject, r.status, r.body)
	}
	if r := tb.whoami(t, other); r.status != http.StatusUnauthorized {
		t.Errorf("whoami with the token of the account that does not hold the login = %d, want 401: %s", r.status, r.body)
	}
	tokens, err := tb.store.ListTokens("alice")
	if err != nil || len(tokens) != 1 {
		t.Errorf("ListTokens(alice) = %d token(s), %v; want the one of the holder", len(tokens), err)
	}
}

// TestHold: a hold is refused for a caller whose token stopped working, and
// a hand-over of a login waits for the holds there are.
func TestHold(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	caller, err := tb.svc.Authenticate(t.Context(), token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	release, err := tb.svc.hold(caller)
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	// A hand-over cannot start while the caller is held: the lock it needs
	// alone is taken.
	if tb.svc.holders.TryLock() {
		t.Fatal("the hand-over lock is free while a caller is held")
	}
	release()
	if !tb.svc.holders.TryLock() {
		t.Fatal("the hand-over lock is still taken after the release")
	}
	tb.svc.holders.Unlock()

	tb.handOverAlice(t)
	var apiErr *wire.Error
	if _, err := tb.svc.hold(caller); !errors.As(err, &apiErr) || apiErr.Code != wire.CodeUnauthorized {
		t.Fatalf("hold of the former holder = %v, want unauthorized", err)
	}
	// A refused hold leaves nothing behind.
	if !tb.svc.holders.TryLock() {
		t.Fatal("a refused hold kept the lock")
	}
	tb.svc.holders.Unlock()
}
