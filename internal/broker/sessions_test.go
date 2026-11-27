package broker

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ensureSession ensures a session of a static login through the API.
func (tb *testBroker) ensureSession(t *testing.T, login, session string) wire.SessionEnsureReply {
	t.Helper()
	return decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, tb.token(t, login),
		wire.SessionEnsureRequest{Session: session}))
}

// subscriptions returns what a session of a static login reads, through the
// API.
func (tb *testBroker) subscriptions(t *testing.T, login, session string) []wire.Subscription {
	t.Helper()
	return decodeReply[wire.SubscriptionsReply](t, tb.post(t, wire.PathSubscriptions, tb.token(t, login),
		wire.SessionRequest{Session: session})).Subscriptions
}

// messageCounter numbers the messages that tests append straight to a store.
var messageCounter atomic.Int64

// appendMessages appends n messages of sender to a log straight through the
// store and returns their ids. A topic that does not exist is created.
func (tb *testBroker) appendMessages(t *testing.T, ref wire.LogRef, sender string, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for range n {
		id := fmt.Sprintf("test-message-%06d", messageCounter.Add(1))
		_, err := tb.store.Append(store.MessageRow{
			ID: id, Log: ref, Sender: sender, Payload: []byte(`{"n":"` + id + `"}`),
		}, true)
		if err != nil {
			t.Fatalf("Append to %s %q: %v", ref.Kind, ref.Name, err)
		}
		ids = append(ids, id)
	}
	return ids
}

// eventsOf returns the audit events of one kind, in order.
func eventsOf(events []string, kind string) []string {
	var out []string
	for _, event := range events {
		if strings.HasPrefix(event, `{"event":"`+kind+`"`) {
			out = append(out, event)
		}
	}
	return out
}

// lastSeen reads the last_seen of a session from the store.
func (tb *testBroker) lastSeen(t *testing.T, login, session string) time.Time {
	t.Helper()
	sess, err := tb.store.GetSession(store.SessionKey{Login: login, Name: session})
	if err != nil {
		t.Fatalf("GetSession(%s, %s): %v", login, session, err)
	}
	return sess.LastSeen
}

var (
	topicLog     = func(name string) wire.LogRef { return wire.LogRef{Kind: wire.KindTopic, Name: name} }
	inboxLog     = func(peer string) wire.LogRef { return wire.LogRef{Kind: wire.KindDirect, Name: peer} }
	broadcastLog = wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}
)

func TestSessionEnsure(t *testing.T) {
	tb := newTestBroker(t)
	start := tb.clock.Now()

	r := tb.post(t, wire.PathSessionEnsure, tb.token(t, "alice"), wire.SessionEnsureRequest{Session: "laptop"})
	got := decodeReply[wire.SessionEnsureReply](t, r)
	want := wire.SessionEnsureReply{
		Session: wire.SessionInfo{Name: "laptop", CreatedAt: start, LastSeenAt: start},
		Created: true,
	}
	if got != want {
		t.Errorf("first ensure = %+v, want %+v", got, want)
	}
	wantBody := `{"session":{"name":"laptop","created_at":"2026-11-27T10:00:00Z",` +
		`"last_seen_at":"2026-11-27T10:00:00Z","attached":false},"created":true}`
	if body := strings.TrimSpace(string(r.body)); body != wantBody {
		t.Errorf("body = %s, want %s", body, wantBody)
	}

	// A new session reads its inbox and the broadcast log, nothing else.
	wantSubs := []wire.Subscription{{Log: inboxLog("alice/laptop")}, {Log: broadcastLog}}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, wantSubs) {
		t.Errorf("subscriptions of a new session = %+v, want %+v", subs, wantSubs)
	}

	// Ensuring it again creates nothing and records that it is in use.
	tb.clock.Advance(5 * time.Minute)
	again := tb.ensureSession(t, "alice", "laptop")
	want.Created, want.Session.LastSeenAt = false, start.Add(5*time.Minute)
	if again != want {
		t.Errorf("second ensure = %+v, want %+v", again, want)
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, wantSubs) {
		t.Errorf("subscriptions after the second ensure = %+v, want %+v", subs, wantSubs)
	}

	// The same name under another login is another session.
	if other := tb.ensureSession(t, "bob", "laptop"); !other.Created {
		t.Errorf("bob's session of the same name was not created: %+v", other)
	}

	wantAudit := []string{
		`{"event":"session_create","session":"alice/laptop"}`,
		`{"event":"session_create","session":"bob/laptop"}`,
	}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, wantAudit) {
		t.Errorf("audit = %v, want %v", events, wantAudit)
	}
}

// TestSessionEnsure_NoBroadcastBackfill: a session reads the broadcast log
// from the head it had when the session was created.
func TestSessionEnsure_NoBroadcastBackfill(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "bob", "desk")
	tb.appendMessages(t, broadcastLog, "bob/desk", 2)

	tb.ensureSession(t, "alice", "laptop")
	want := []wire.Subscription{
		{Log: broadcastLog, Cursor: 2, Head: 2},
		{Log: inboxLog("alice/laptop")},
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, want) {
		t.Errorf("subscriptions = %+v, want %+v", subs, want)
	}

	tb.appendMessages(t, broadcastLog, "bob/desk", 1)
	want[0].Head, want[0].Unread = 3, 1
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, want) {
		t.Errorf("subscriptions after a later broadcast = %+v, want %+v", subs, want)
	}
	// The sender does not count its own broadcasts as unread.
	wantBob := []wire.Subscription{{Log: inboxLog("bob/desk")}, {Log: broadcastLog, Head: 3}}
	if subs := tb.subscriptions(t, "bob", "desk"); !sameSubscriptions(subs, wantBob) {
		t.Errorf("subscriptions of the sender = %+v, want %+v", subs, wantBob)
	}
}

func TestSessionEnsure_CreateOnly(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	start := tb.clock.Now()
	createOnly := wire.SessionEnsureRequest{Session: "quiet-otter-x1z", CreateOnly: true}

	got := decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token, createOnly))
	if !got.Created || got.Session.Name != createOnly.Session {
		t.Errorf("create_only on a free name = %+v, want it created", got)
	}

	// The name is taken now: the call is refused and the session is not even
	// touched.
	tb.clock.Advance(time.Hour)
	apiErr := errorOf(t, tb.post(t, wire.PathSessionEnsure, token, createOnly), wire.CodeSessionExists)
	if !strings.Contains(apiErr.Message, createOnly.Session) {
		t.Errorf("message %q does not name the session", apiErr.Message)
	}
	if seen := tb.lastSeen(t, "alice", createOnly.Session); !seen.Equal(start) {
		t.Errorf("last_seen after a refused create_only = %v, want %v", seen, start)
	}

	// Another login is free to use the name.
	other := decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, tb.token(t, "bob"), createOnly))
	if !other.Created {
		t.Errorf("create_only under another login = %+v, want it created", other)
	}

	// Without create_only the existing session is returned.
	if again := tb.ensureSession(t, "alice", createOnly.Session); again.Created || !again.Session.CreatedAt.Equal(start) {
		t.Errorf("plain ensure of the existing session = %+v", again)
	}
	if created := eventsOf(tb.auditEvents(t), auditSessionCreate); len(created) != 2 {
		t.Errorf("session_create rows = %v, want one per session", created)
	}
}

func TestSession_InvalidNames(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tb.ensureSession(t, "alice", "laptop")
	before := tb.auditEvents(t)

	names := map[string]string{
		"empty":            "",
		"uppercase":        "Laptop",
		"leading hyphen":   "-laptop",
		"leading dot":      ".laptop",
		"a peer name":      "alice/laptop",
		"a space":          "lap top",
		"an angle bracket": "lap<top",
		"not ASCII":        "läptop",
		"too long":         strings.Repeat("a", wire.MaxSessionLen+1),
		"far too long":     strings.Repeat("A", 10000),
	}
	operations := map[string]func(name string) reply{
		"session/ensure": func(name string) reply {
			return tb.post(t, wire.PathSessionEnsure, token, wire.SessionEnsureRequest{Session: name})
		},
		"session/delete": func(name string) reply {
			return tb.post(t, wire.PathSessionDelete, token, wire.SessionRequest{Session: name})
		},
		"subscriptions": func(name string) reply {
			return tb.post(t, wire.PathSubscriptions, token, wire.SessionRequest{Session: name})
		},
		"subscribe": func(name string) reply {
			return tb.post(t, wire.PathSubscribe, token, wire.SubscribeRequest{Session: name, Topic: "notes"})
		},
		"unsubscribe": func(name string) reply {
			return tb.post(t, wire.PathUnsubscribe, token, wire.UnsubscribeRequest{Session: name, Topic: "notes"})
		},
		"subscribe from": func(name string) reply {
			return tb.post(t, wire.PathSubscribe, token,
				wire.SubscribeRequest{Session: "laptop", Topic: "notes", From: "session:" + name})
		},
	}
	for operation, call := range operations {
		for what, name := range names {
			t.Run(operation+"/"+what, func(t *testing.T) {
				apiErr := errorOf(t, call(name), wire.CodeInvalidName)
				if !strings.HasPrefix(apiErr.Message, "session name ") || len(apiErr.Message) > 300 {
					t.Errorf("message = %q", apiErr.Message)
				}
			})
		}
	}

	// Nothing came into being: no session, no topic, no audit row.
	sessions, err := tb.store.ListSessions(time.Time{})
	if err != nil || len(sessions) != 1 {
		t.Errorf("sessions = %+v, %v, want the one of the setup", sessions, err)
	}
	if _, err := tb.store.GetLog(topicLog("notes")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("a refused subscribe created the topic: %v", err)
	}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, before) {
		t.Errorf("audit = %v, want %v", events, before)
	}
}

func TestSessionList(t *testing.T) {
	tb := newTestBroker(t)
	bob := tb.token(t, "bob")
	list := func(t *testing.T, within int64) []wire.PeerInfo {
		t.Helper()
		return decodeReply[wire.SessionListReply](t, tb.post(t, wire.PathSessionList, bob,
			wire.SessionListRequest{ActiveWithinSeconds: within})).Sessions
	}

	// A broker without sessions answers an empty list, not null.
	r := tb.post(t, wire.PathSessionList, bob, wire.SessionListRequest{})
	if body := strings.TrimSpace(string(r.body)); r.status != http.StatusOK || body != `{"sessions":[]}` {
		t.Errorf("list on an empty broker = %d %s", r.status, body)
	}

	start := tb.clock.Now()
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(10 * time.Minute)
	tb.ensureSession(t, "bob", "desk")
	tb.clock.Advance(time.Minute)

	// Every identity's sessions, under their peer names, by login and name.
	all := []wire.PeerInfo{
		{Name: "alice/desk", LastSeenAt: start},
		{Name: "alice/laptop", LastSeenAt: start},
		{Name: "bob/desk", LastSeenAt: start.Add(10 * time.Minute)},
	}
	recent := all[2:]
	tests := []struct {
		name   string
		within int64
		want   []wire.PeerInfo
	}{
		{"no window lists everything", 0, all},
		{"a window that reaches the oldest session", 11 * 60, all},
		{"a window one second short of the oldest", 11*60 - 1, recent},
		{"a window that reaches the latest session", 60, recent},
		{"a window one second short of the latest", 59, []wire.PeerInfo{}},
		{"a window longer than a duration holds", math.MaxInt64, all},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := list(t, tc.within); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("list(%d) = %+v, want %+v", tc.within, got, tc.want)
			}
		})
	}

	t.Run("a negative window is refused", func(t *testing.T) {
		wantError(t, tb.post(t, wire.PathSessionList, bob, wire.SessionListRequest{ActiveWithinSeconds: -1}),
			wire.CodeBadRequest)
	})

	t.Run("listing touches nothing", func(t *testing.T) {
		if got := list(t, 0); !reflect.DeepEqual(got, all) {
			t.Errorf("list = %+v, want %+v", got, all)
		}
	})
}

// TestSession_UseKeepsItAlive: every operation that names a session records
// that the session is in use.
func TestSession_UseKeepsItAlive(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tb.ensureSession(t, "alice", "laptop")

	operations := []struct {
		name string
		call func() reply
	}{
		{"subscriptions", func() reply {
			return tb.post(t, wire.PathSubscriptions, token, wire.SessionRequest{Session: "laptop"})
		}},
		{"subscribe", func() reply {
			return tb.post(t, wire.PathSubscribe, token, wire.SubscribeRequest{Session: "laptop", Topic: "notes"})
		}},
		{"unsubscribe", func() reply {
			return tb.post(t, wire.PathUnsubscribe, token, wire.UnsubscribeRequest{Session: "laptop", Topic: "notes"})
		}},
		{"unsubscribe from a topic that does not exist", func() reply {
			return tb.post(t, wire.PathUnsubscribe, token, wire.UnsubscribeRequest{Session: "laptop", Topic: "nothing"})
		}},
	}
	for _, op := range operations {
		t.Run(op.name, func(t *testing.T) {
			tb.clock.Advance(time.Minute)
			if r := op.call(); r.status != http.StatusOK {
				t.Fatalf("status = %d: %s", r.status, r.body)
			}
			if seen := tb.lastSeen(t, "alice", "laptop"); !seen.Equal(tb.clock.Now()) {
				t.Errorf("last_seen = %v, want %v", seen, tb.clock.Now())
			}
		})
	}
}

func TestSessionDelete(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "bob", "desk")
	for _, session := range []string{"laptop", "desk"} {
		decodeReply[wire.SubscribeReply](t, tb.post(t, wire.PathSubscribe, token,
			wire.SubscribeRequest{Session: session, Topic: "notes"}))
	}
	tb.appendMessages(t, topicLog("notes"), "bob/desk", 2)
	direct := tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 1)
	notes, err := tb.store.GetLog(topicLog("notes"))
	if err != nil {
		t.Fatalf("GetLog: %v", err)
	}

	r := tb.post(t, wire.PathSessionDelete, token, wire.SessionRequest{Session: "laptop"})
	decodeReply[wire.Empty](t, r)
	if body := strings.TrimSpace(string(r.body)); body != `{}` {
		t.Errorf("body = %s, want {}", body)
	}

	// The session is gone with its cursors, its inbox and what waited there.
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); !errors.Is(err, store.ErrUnknownSession) {
		t.Errorf("GetSession = %v, want ErrUnknownSession", err)
	}
	if subs, err := tb.store.Subscriptions(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil || len(subs) != 0 {
		t.Errorf("subscriptions of the deleted session = %+v, %v", subs, err)
	}
	if _, err := tb.store.GetLog(inboxLog("alice/laptop")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("the inbox outlived its session: %v", err)
	}
	if _, err := tb.store.GetMessage(direct[0]); !errors.Is(err, store.ErrUnknownMessage) {
		t.Errorf("a direct message outlived the inbox: %v", err)
	}
	wantReaders := []store.SessionKey{{Login: "alice", Name: "desk"}}
	if readers, err := tb.store.Subscribers(notes.ID); err != nil || !reflect.DeepEqual(readers, wantReaders) {
		t.Errorf("subscribers of the topic = %+v, %v, want %+v", readers, err, wantReaders)
	}

	// The other session of the login, and the topic, are untouched.
	wantDesk := []wire.Subscription{
		{Log: inboxLog("alice/desk")},
		{Log: topicLog("notes"), Head: 2, Unread: 2},
		{Log: broadcastLog},
	}
	if subs := tb.subscriptions(t, "alice", "desk"); !sameSubscriptions(subs, wantDesk) {
		t.Errorf("subscriptions of the other session = %+v, want %+v", subs, wantDesk)
	}

	// For the API the session never existed now.
	for _, path := range []string{wire.PathSessionDelete, wire.PathSubscriptions} {
		apiErr := errorOf(t, tb.post(t, path, token, wire.SessionRequest{Session: "laptop"}), wire.CodeUnknownSession)
		if !strings.Contains(apiErr.Message, `"laptop"`) {
			t.Errorf("%s: message %q does not name the session", path, apiErr.Message)
		}
	}

	// A session created under the name again has nothing to read and no
	// topic. Its inbox goes on numbering where the deleted one stopped, so a
	// position in the old inbox is none in the new one.
	if again := tb.ensureSession(t, "alice", "laptop"); !again.Created {
		t.Errorf("ensure after delete = %+v, want a new session", again)
	}
	stopped := int64(len(direct))
	wantFresh := []wire.Subscription{{Log: inboxLog("alice/laptop"), Cursor: stopped, Head: stopped}, {Log: broadcastLog}}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, wantFresh) {
		t.Errorf("subscriptions of the new session = %+v, want %+v", subs, wantFresh)
	}

	events := tb.auditEvents(t)
	wantDeleted := []string{`{"event":"session_delete","session":"alice/laptop","reason":"requested"}`}
	if deleted := eventsOf(events, auditSessionDelete); !reflect.DeepEqual(deleted, wantDeleted) {
		t.Errorf("session_delete rows = %v, want %v", deleted, wantDeleted)
	}
	if created := eventsOf(events, auditSessionCreate); len(created) != 4 {
		t.Errorf("session_create rows = %v, want four", created)
	}
}

// sameSubscriptions compares two lists of subscriptions without regard to
// their order: a list comes back in the order the logs were created in.
func sameSubscriptions(got, want []wire.Subscription) bool {
	if len(got) != len(want) {
		return false
	}
	byLog := make(map[wire.LogRef]wire.Subscription, len(want))
	for _, sub := range want {
		byLog[sub.Log] = sub
	}
	for _, sub := range got {
		if w, ok := byLog[sub.Log]; !ok || w != sub {
			return false
		}
	}
	return len(byLog) == len(want)
}

// TestSession_OtherLogin: the owner of a session comes from the token, so a
// second login reaches nothing of the first one.
func TestSession_OtherLogin(t *testing.T) {
	tb := newTestBroker(t)
	bob := tb.token(t, "bob")
	start := tb.clock.Now()
	tb.ensureSession(t, "alice", "laptop")
	decodeReply[wire.SubscribeReply](t, tb.post(t, wire.PathSubscribe, tb.token(t, "alice"),
		wire.SubscribeRequest{Session: "laptop", Topic: "notes"}))
	tb.appendMessages(t, topicLog("notes"), "alice/laptop", 1)
	before := tb.subscriptions(t, "alice", "laptop")
	tb.clock.Advance(time.Hour)

	refused := []struct {
		name string
		path string
		req  any
	}{
		{"delete", wire.PathSessionDelete, wire.SessionRequest{Session: "laptop"}},
		{"subscriptions", wire.PathSubscriptions, wire.SessionRequest{Session: "laptop"}},
		{"subscribe", wire.PathSubscribe, wire.SubscribeRequest{Session: "laptop", Topic: "notes", From: "end"}},
		{"subscribe to a new topic", wire.PathSubscribe, wire.SubscribeRequest{Session: "laptop", Topic: "fresh"}},
		{"unsubscribe", wire.PathUnsubscribe, wire.UnsubscribeRequest{Session: "laptop", Topic: "notes"}},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			wantError(t, tb.post(t, tc.path, bob, tc.req), wire.CodeUnknownSession)
		})
	}

	if seen := tb.lastSeen(t, "alice", "laptop"); !seen.Equal(start) {
		t.Errorf("last_seen of alice's session = %v, want %v: another login touched it", seen, start)
	}
	if _, err := tb.store.GetLog(topicLog("fresh")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("a refused subscribe created the topic: %v", err)
	}
	if after := tb.subscriptions(t, "alice", "laptop"); !reflect.DeepEqual(after, before) {
		t.Errorf("subscriptions of alice's session = %+v, want %+v", after, before)
	}

	// The name is free for bob, and his session is not alice's.
	if own := tb.ensureSession(t, "bob", "laptop"); !own.Created {
		t.Errorf("bob's own session of that name = %+v, want it created", own)
	}
	decodeReply[wire.Empty](t, tb.post(t, wire.PathSessionDelete, bob, wire.SessionRequest{Session: "laptop"}))
	if _, err := tb.store.GetSession(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil {
		t.Errorf("deleting bob's session removed alice's: %v", err)
	}
	wantDeleted := []string{`{"event":"session_delete","session":"bob/laptop","reason":"requested"}`}
	if deleted := eventsOf(tb.auditEvents(t), auditSessionDelete); !reflect.DeepEqual(deleted, wantDeleted) {
		t.Errorf("session_delete rows = %v, want %v", deleted, wantDeleted)
	}
}

// TestSessionAndTopicRoutes checks what the HTTP layer enforces on every
// route of this file and of topics.go: a token and the POST method.
func TestSessionAndTopicRoutes(t *testing.T) {
	tb := newTestBroker(t)
	paths := []string{
		wire.PathSessionEnsure, wire.PathSessionList, wire.PathSessionDelete,
		wire.PathTopicEnsure, wire.PathTopicList, wire.PathTopicInfo,
		wire.PathSubscribe, wire.PathUnsubscribe, wire.PathSubscriptions,
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			wantError(t, tb.send(t, http.MethodPost, path, jsonHeader(), []byte(`{}`)), wire.CodeUnauthorized)
			wantError(t, tb.send(t, http.MethodPost, path, authHeader("pbt_unknown"), []byte(`{}`)), wire.CodeUnauthorized)
			r := tb.send(t, http.MethodGet, path, authHeader(tb.token(t, "alice")), nil)
			wantError(t, r, wire.CodeMethodNotAllowed)
			if got := r.header.Get("Allow"); got != http.MethodPost {
				t.Errorf("Allow = %q, want POST", got)
			}
			wantError(t, tb.send(t, http.MethodPost, path, authHeader(tb.token(t, "alice")),
				[]byte(`{"no_such_member":1}`)), wire.CodeBadRequest)
		})
	}
	if events := tb.auditEvents(t); len(events) != 0 {
		t.Errorf("audit = %v, want nothing", events)
	}
}

// TestSessionsAndTopics_StoreFailure: a store that fails is a failure of the
// broker, not an error of the API, so a transport answers "internal".
func TestSessionsAndTopics_StoreFailure(t *testing.T) {
	tb := newTestBroker(t)
	alice := Caller{Login: "alice"}
	if err := tb.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	calls := map[string]func() error{
		"SessionEnsure": func() error {
			_, err := tb.svc.SessionEnsure(alice, wire.SessionEnsureRequest{Session: "laptop"})
			return err
		},
		"SessionList": func() error {
			_, err := tb.svc.SessionList(alice, wire.SessionListRequest{})
			return err
		},
		"SessionDelete": func() error {
			_, err := tb.svc.SessionDelete(alice, wire.SessionRequest{Session: "laptop"})
			return err
		},
		"TopicEnsure": func() error {
			_, err := tb.svc.TopicEnsure(alice, wire.TopicRequest{Topic: "notes"})
			return err
		},
		"TopicList": func() error {
			_, err := tb.svc.TopicList(alice, wire.TopicListRequest{})
			return err
		},
		"TopicInfo": func() error {
			_, err := tb.svc.TopicInfo(alice, wire.TopicRequest{Topic: "notes"})
			return err
		},
		"Subscribe": func() error {
			_, err := tb.svc.Subscribe(alice, wire.SubscribeRequest{Session: "laptop", Topic: "notes"})
			return err
		},
		"Unsubscribe": func() error {
			_, err := tb.svc.Unsubscribe(alice, wire.UnsubscribeRequest{Session: "laptop", Topic: "notes"})
			return err
		},
		"Subscriptions": func() error {
			_, err := tb.svc.Subscriptions(alice, wire.SessionRequest{Session: "laptop"})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			var apiErr *wire.Error
			if !errors.Is(err, store.ErrClosed) || errors.As(err, &apiErr) {
				t.Errorf("%s on a closed store = %v, want store.ErrClosed and no API error", name, err)
			}
		})
	}

	// Over HTTP the caller learns only that the broker failed.
	r := tb.post(t, wire.PathSessionList, tb.token(t, "alice"), wire.SessionListRequest{})
	if apiErr := errorOf(t, r, wire.CodeInternal); apiErr.Message != "internal error" {
		t.Errorf("message = %q", apiErr.Message)
	}
}
