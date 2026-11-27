package broker

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// topicName is the topic most tests of this file use.
const topicName = "conflict/widgets/12+15"

// subscribe subscribes a session of a static login to a topic through the
// API and returns the reply.
func (tb *testBroker) subscribe(t *testing.T, login, session, topic, from string) reply {
	t.Helper()
	return tb.post(t, wire.PathSubscribe, tb.token(t, login),
		wire.SubscribeRequest{Session: session, Topic: topic, From: from})
}

// mustSubscribe is subscribe for a call that has to succeed.
func (tb *testBroker) mustSubscribe(t *testing.T, login, session, topic, from string) wire.Subscription {
	t.Helper()
	return decodeReply[wire.SubscribeReply](t, tb.subscribe(t, login, session, topic, from)).Subscription
}

// unsubscribe unsubscribes a session of a static login from a topic.
func (tb *testBroker) unsubscribe(t *testing.T, login, session, topic string) reply {
	t.Helper()
	return tb.post(t, wire.PathUnsubscribe, tb.token(t, login),
		wire.UnsubscribeRequest{Session: session, Topic: topic})
}

// ack moves the cursor of a session straight through the store, as a
// consumer that was handed the log up to seq: for a log that is being
// replayed to the session an ack counts only that far.
func (tb *testBroker) ack(t *testing.T, login, session string, ref wire.LogRef, seq int64) {
	t.Helper()
	key := store.SessionKey{Login: login, Name: session}
	if l, err := tb.store.GetLog(ref); err == nil && seq > 0 {
		if err := tb.store.Handed(key, l.ID, 1, seq); err != nil {
			t.Fatalf("Handed(%s/%s, %s %q, 1 to %d): %v", login, session, ref.Kind, ref.Name, seq, err)
		}
	}
	applied, err := tb.store.Ack(key, ref, seq)
	if err != nil {
		t.Fatalf("Ack(%s/%s, %s %q, %d): %v", login, session, ref.Kind, ref.Name, seq, err)
	}
	if !applied {
		t.Fatalf("Ack(%s/%s, %s %q, %d) was not applied", login, session, ref.Kind, ref.Name, seq)
	}
}

// topicSubscription returns the subscription a session has to a topic, as
// the subscriptions operation reports it, and whether it has one.
func (tb *testBroker) topicSubscription(t *testing.T, login, session, topic string) (wire.Subscription, bool) {
	t.Helper()
	for _, sub := range tb.subscriptions(t, login, session) {
		if sub.Log == topicLog(topic) {
			return sub, true
		}
	}
	return wire.Subscription{}, false
}

func TestTopicEnsure(t *testing.T) {
	tb := newTestBroker(t)
	start := tb.clock.Now()
	ensure := func(t *testing.T, login string) reply {
		t.Helper()
		return tb.post(t, wire.PathTopicEnsure, tb.token(t, login), wire.TopicRequest{Topic: topicName})
	}

	r := ensure(t, "alice")
	got := decodeReply[wire.TopicEnsureReply](t, r)
	want := wire.TopicEnsureReply{
		Topic:   wire.TopicInfo{Name: topicName, CreatedAt: start, CreatedBy: "alice", LastActivityAt: start},
		Created: true,
	}
	if got != want {
		t.Errorf("first ensure = %+v, want %+v", got, want)
	}
	wantBody := `{"topic":{"name":"conflict/widgets/12+15","created_at":"2026-11-27T10:00:00Z",` +
		`"created_by":"alice","head":0,"last_activity_at":"2026-11-27T10:00:00Z"},"created":true}`
	if body := strings.TrimSpace(string(r.body)); body != wantBody {
		t.Errorf("body = %s, want %s", body, wantBody)
	}

	// Anybody ensuring it again gets the same topic and creates nothing.
	tb.clock.Advance(time.Hour)
	want.Created = false
	for _, login := range []string{"alice", "bob"} {
		if again := decodeReply[wire.TopicEnsureReply](t, ensure(t, login)); again != want {
			t.Errorf("ensure again by %s = %+v, want %+v", login, again, want)
		}
	}

	wantAudit := []string{`{"event":"topic_create","topic":"conflict/widgets/12+15","by":"alice"}`}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, wantAudit) {
		t.Errorf("audit = %v, want %v", events, wantAudit)
	}
	if !strings.Contains(tb.log.String(), "topic created") {
		t.Errorf("the creation was not logged: %s", tb.log.String())
	}
}

func TestTopic_InvalidNames(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tb.ensureSession(t, "alice", "laptop")
	before := tb.auditEvents(t)

	names := map[string]string{
		"empty":             "",
		"the broadcast log": wire.BroadcastTo,
		"leading slash":     "/widgets",
		"leading hyphen":    "-widgets",
		"leading space":     " widgets",
		"a space":           "wid gets",
		"an angle bracket":  "wid<gets",
		"a quote":           `wid"gets`,
		"a line break":      "wid\ngets",
		"not ASCII":         "wídgets",
		"too long":          strings.Repeat("a", wire.MaxTopicLen+1),
		"far too long":      strings.Repeat("a", 10000),
	}
	operations := map[string]func(name string) reply{
		"topic/ensure": func(name string) reply {
			return tb.post(t, wire.PathTopicEnsure, token, wire.TopicRequest{Topic: name})
		},
		"topic/info": func(name string) reply {
			return tb.post(t, wire.PathTopicInfo, token, wire.TopicRequest{Topic: name})
		},
		"subscribe": func(name string) reply {
			return tb.post(t, wire.PathSubscribe, token, wire.SubscribeRequest{Session: "laptop", Topic: name})
		},
		"unsubscribe": func(name string) reply {
			return tb.post(t, wire.PathUnsubscribe, token, wire.UnsubscribeRequest{Session: "laptop", Topic: name})
		},
	}
	for operation, call := range operations {
		for what, name := range names {
			t.Run(operation+"/"+what, func(t *testing.T) {
				apiErr := errorOf(t, call(name), wire.CodeInvalidName)
				if !strings.HasPrefix(apiErr.Message, "topic ") || len(apiErr.Message) > 300 {
					t.Errorf("message = %q", apiErr.Message)
				}
			})
		}
	}

	t.Run("the longest name is accepted", func(t *testing.T) {
		longest := strings.Repeat("a", wire.MaxTopicLen)
		if got := tb.mustSubscribe(t, "alice", "laptop", longest, ""); got.Log != topicLog(longest) {
			t.Errorf("subscription = %+v", got)
		}
		decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", longest))
	})

	// Nothing but the one valid topic came into being.
	topics, err := tb.store.ListTopics("")
	if err != nil || len(topics) != 1 {
		t.Errorf("topics = %+v, %v, want the one valid topic", topics, err)
	}
	if created := eventsOf(tb.auditEvents(t), auditTopicCreate); len(created) != 1 {
		t.Errorf("topic_create rows = %v, want one", created)
	}
	if rest := len(tb.auditEvents(t)) - len(before); rest != 1 {
		t.Errorf("%d audit rows were written, want 1", rest)
	}
}

func TestTopicList(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	list := func(t *testing.T, prefix string) []string {
		t.Helper()
		topics := decodeReply[wire.TopicListReply](t, tb.post(t, wire.PathTopicList, token,
			wire.TopicListRequest{Prefix: prefix})).Topics
		names := make([]string, 0, len(topics))
		for _, topic := range topics {
			names = append(names, topic.Name)
		}
		return names
	}

	// A broker without topics answers an empty list, not null.
	r := tb.post(t, wire.PathTopicList, token, wire.TopicListRequest{})
	if body := strings.TrimSpace(string(r.body)); r.status != http.StatusOK || body != `{"topics":[]}` {
		t.Errorf("list on an empty broker = %d %s", r.status, body)
	}

	for _, name := range []string{"notes", "conflict/widgets/12+15", "conflict/gears", "con_flict", "Conflict/caps"} {
		decodeReply[wire.TopicEnsureReply](t, tb.post(t, wire.PathTopicEnsure, token, wire.TopicRequest{Topic: name}))
	}
	// A session and its inbox are no topic, and neither is the broadcast log.
	tb.ensureSession(t, "alice", "conflict")
	tb.appendMessages(t, broadcastLog, "alice/conflict", 1)

	tests := []struct {
		name   string
		prefix string
		want   []string
	}{
		{"no prefix lists every topic by name", "", []string{"Conflict/caps", "con_flict", "conflict/gears", "conflict/widgets/12+15", "notes"}},
		{"a prefix", "conflict/", []string{"conflict/gears", "conflict/widgets/12+15"}},
		{"a prefix that ends inside a name", "con", []string{"con_flict", "conflict/gears", "conflict/widgets/12+15"}},
		{"a whole name", "notes", []string{"notes"}},
		{"the prefix is case-sensitive", "Con", []string{"Conflict/caps"}},
		{"an underscore matches only itself", "con_", []string{"con_flict"}},
		{"a percent sign matches only itself", "con%", []string{}},
		{"no topic starts with it", "zebra", []string{}},
		{"a prefix no topic name can have", "*", []string{}},
		{"a peer name is no topic", "alice/", []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := list(t, tc.prefix); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("list(%q) = %v, want %v", tc.prefix, got, tc.want)
			}
		})
	}

	t.Run("an entry describes the topic", func(t *testing.T) {
		tb.clock.Advance(time.Minute)
		tb.appendMessages(t, topicLog("notes"), "alice/conflict", 3)
		topics := decodeReply[wire.TopicListReply](t, tb.post(t, wire.PathTopicList, token,
			wire.TopicListRequest{Prefix: "notes"})).Topics
		want := []wire.TopicInfo{{
			Name: "notes", CreatedAt: tb.clock.Now().Add(-time.Minute), CreatedBy: "alice",
			Head: 3, LastActivityAt: tb.clock.Now(),
		}}
		if !reflect.DeepEqual(topics, want) {
			t.Errorf("list = %+v, want %+v", topics, want)
		}
	})
}

func TestTopicInfo(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "bob")
	start := tb.clock.Now()
	info := func(t *testing.T, topic string) reply {
		t.Helper()
		return tb.post(t, wire.PathTopicInfo, token, wire.TopicRequest{Topic: topic})
	}

	apiErr := errorOf(t, info(t, topicName), wire.CodeUnknownTopic)
	if !strings.Contains(apiErr.Message, topicName) {
		t.Errorf("message %q does not name the topic", apiErr.Message)
	}
	// Asking creates nothing.
	if _, err := tb.store.GetLog(topicLog(topicName)); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("topic/info created the topic: %v", err)
	}

	// A topic created by a subscribe records the subscribing peer.
	tb.ensureSession(t, "alice", "laptop")
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	want := wire.TopicInfo{Name: topicName, CreatedAt: start, CreatedBy: "alice/laptop", LastActivityAt: start}
	if got := decodeReply[wire.TopicInfoReply](t, info(t, topicName)).Topic; got != want {
		t.Errorf("info = %+v, want %+v", got, want)
	}

	// A post moves the head and the activity time, and so does a subscribe.
	tb.clock.Advance(time.Minute)
	tb.appendMessages(t, topicLog(topicName), "alice/laptop", 2)
	want.Head, want.LastActivityAt = 2, start.Add(time.Minute)
	if got := decodeReply[wire.TopicInfoReply](t, info(t, topicName)).Topic; got != want {
		t.Errorf("info after two posts = %+v, want %+v", got, want)
	}
	tb.clock.Advance(time.Minute)
	tb.ensureSession(t, "bob", "desk")
	tb.mustSubscribe(t, "bob", "desk", topicName, "")
	want.LastActivityAt = start.Add(2 * time.Minute)
	if got := decodeReply[wire.TopicInfoReply](t, info(t, topicName)).Topic; got != want {
		t.Errorf("info after a subscribe = %+v, want %+v", got, want)
	}

	// The inbox of a session is not a topic of the same name.
	wantError(t, info(t, "alice/laptop"), wire.CodeUnknownTopic)
}

// TestSubscribe_From covers where each form of "from" puts the cursor of a
// new subscription, on a topic that holds three messages of another peer.
func TestSubscribe_From(t *testing.T) {
	tests := []struct {
		name   string
		from   string
		cursor int64
		unread int64
	}{
		{"without from a new subscription replays everything", "", 0, 3},
		{"start", "start", 0, 3},
		{"end", "end", 3, 0},
		{"seq:0", "seq:0", 0, 3},
		{"seq:1", "seq:1", 1, 2},
		{"seq at the head", "seq:3", 3, 0},
		{"seq beyond the head is clamped to the head", "seq:4", 3, 0},
		{"seq far beyond the head", "seq:9223372036854775807", 3, 0},
		{"seq with leading zeros", "seq:002", 2, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tb := newTestBroker(t)
			tb.ensureSession(t, "alice", "laptop")
			tb.ensureSession(t, "bob", "desk")
			tb.appendMessages(t, topicLog(topicName), "bob/desk", 3)

			r := tb.subscribe(t, "alice", "laptop", topicName, tc.from)
			want := wire.Subscription{Log: topicLog(topicName), Cursor: tc.cursor, Head: 3, Unread: tc.unread}
			if got := decodeReply[wire.SubscribeReply](t, r).Subscription; got != want {
				t.Errorf("subscribe from %q = %+v, want %+v", tc.from, got, want)
			}
			if got, ok := tb.topicSubscription(t, "alice", "laptop", topicName); !ok || got != want {
				t.Errorf("subscriptions report %+v (found %v), want %+v", got, ok, want)
			}
			// The topic existed, so the subscribe created none.
			if created := eventsOf(tb.auditEvents(t), auditTopicCreate); len(created) != 0 {
				t.Errorf("topic_create rows = %v, want none", created)
			}
		})
	}

	t.Run("the reply is written under the wire names", func(t *testing.T) {
		tb := newTestBroker(t)
		tb.ensureSession(t, "alice", "laptop")
		tb.appendMessages(t, topicLog(topicName), "bob/desk", 3)
		r := tb.subscribe(t, "alice", "laptop", topicName, "seq:1")
		want := `{"subscription":{"log":{"kind":"topic","name":"conflict/widgets/12+15"},"cursor":1,"head":3,"unread":2}}`
		if body := strings.TrimSpace(string(r.body)); r.status != http.StatusOK || body != want {
			t.Errorf("reply = %d %s, want %s", r.status, body, want)
		}
	})
}

func TestSubscribe_BadFrom(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	before := tb.auditEvents(t)

	tests := []struct {
		from string
		code string
	}{
		{"middle", wire.CodeBadRequest},
		{"START", wire.CodeBadRequest},
		{" start", wire.CodeBadRequest},
		{"start ", wire.CodeBadRequest},
		{"seq", wire.CodeBadRequest},
		{"seq:", wire.CodeBadRequest},
		{"seq:-1", wire.CodeBadRequest},
		{"seq:+1", wire.CodeBadRequest},
		{"seq:1.5", wire.CodeBadRequest},
		{"seq:0x10", wire.CodeBadRequest},
		{"seq:1_000", wire.CodeBadRequest},
		{"seq: 1", wire.CodeBadRequest},
		{"seq:one", wire.CodeBadRequest},
		{"seq:9223372036854775808", wire.CodeBadRequest},
		{"Seq:1", wire.CodeBadRequest},
		{"session", wire.CodeBadRequest},
		{"session:", wire.CodeInvalidName},
		{"session:Desk", wire.CodeInvalidName},
		{"session:bob/desk", wire.CodeInvalidName},
		{"session: desk", wire.CodeInvalidName},
	}
	for _, tc := range tests {
		t.Run(tc.from, func(t *testing.T) {
			wantError(t, tb.subscribe(t, "alice", "laptop", topicName, tc.from), tc.code)
		})
	}

	// A refused subscribe creates neither the topic nor a subscription.
	if _, err := tb.store.GetLog(topicLog(topicName)); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("a refused subscribe created the topic: %v", err)
	}
	if _, ok := tb.topicSubscription(t, "alice", "laptop", topicName); ok {
		t.Error("a refused subscribe left a subscription")
	}
	if events := tb.auditEvents(t); !reflect.DeepEqual(events, before) {
		t.Errorf("audit = %v, want %v", events, before)
	}
}

func TestParseFrom(t *testing.T) {
	tests := []struct {
		from string
		want store.From
	}{
		{"", store.From{Mode: store.FromKeep}},
		{"start", store.From{Mode: store.FromStart}},
		{"end", store.From{Mode: store.FromEnd}},
		{"seq:0", store.From{Mode: store.FromSeq}},
		{"seq:42", store.From{Mode: store.FromSeq, Seq: 42}},
		{"seq:9223372036854775807", store.From{Mode: store.FromSeq, Seq: 9223372036854775807}},
		{"session:desk", store.From{Mode: store.FromSession, Session: "desk"}},
		{"session:quiet-otter-x1z", store.From{Mode: store.FromSession, Session: "quiet-otter-x1z"}},
		{"session:seq", store.From{Mode: store.FromSession, Session: "seq"}},
	}
	for _, tc := range tests {
		t.Run(tc.from, func(t *testing.T) {
			if got, err := parseFrom(tc.from); err != nil || got != tc.want {
				t.Errorf("parseFrom(%q) = %+v, %v, want %+v", tc.from, got, err, tc.want)
			}
		})
	}
}

// TestSubscribe_CreatesTopic: a subscribe to a topic that does not exist
// creates it, with one audit row that names the subscribing peer.
func TestSubscribe_CreatesTopic(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")

	want := wire.Subscription{Log: topicLog(topicName)}
	if got := tb.mustSubscribe(t, "alice", "laptop", topicName, "end"); got != want {
		t.Errorf("subscribe to a new topic = %+v, want %+v", got, want)
	}
	if got := tb.mustSubscribe(t, "bob", "desk", topicName, ""); got != want {
		t.Errorf("a second subscriber = %+v, want %+v", got, want)
	}
	topic, err := tb.store.GetLog(topicLog(topicName))
	if err != nil || topic.CreatedBy != "alice/laptop" {
		t.Fatalf("topic = %+v, %v, want it created by alice/laptop", topic, err)
	}
	wantReaders := []store.SessionKey{{Login: "alice", Name: "laptop"}, {Login: "bob", Name: "desk"}}
	if readers, err := tb.store.Subscribers(topic.ID); err != nil || !reflect.DeepEqual(readers, wantReaders) {
		t.Errorf("subscribers = %+v, %v, want %+v", readers, err, wantReaders)
	}
	wantAudit := []string{`{"event":"topic_create","topic":"conflict/widgets/12+15","by":"alice/laptop"}`}
	if created := eventsOf(tb.auditEvents(t), auditTopicCreate); !reflect.DeepEqual(created, wantAudit) {
		t.Errorf("topic_create rows = %v, want %v", created, wantAudit)
	}

	// A message posted later reaches both, and the poster does not count it.
	tb.appendMessages(t, topicLog(topicName), "alice/laptop", 1)
	if got, _ := tb.topicSubscription(t, "bob", "desk", topicName); got.Unread != 1 || got.Head != 1 {
		t.Errorf("the reader's subscription = %+v, want one unread", got)
	}
	if got, _ := tb.topicSubscription(t, "alice", "laptop", topicName); got.Unread != 0 || got.Head != 1 {
		t.Errorf("the poster's subscription = %+v, want nothing unread", got)
	}
}

// TestSubscribe_FromSession covers "session:<name>", which hands the place a
// session of the same login has reached in a topic to another session.
func TestSubscribe_FromSession(t *testing.T) {
	tb := newTestBroker(t)
	for _, session := range []string{"laptop", "desk", "phone"} {
		tb.ensureSession(t, "alice", session)
	}
	tb.ensureSession(t, "bob", "tablet")
	tb.ensureSession(t, "bob", "phone")
	tb.appendMessages(t, topicLog(topicName), "bob/tablet", 3)

	// laptop has read two of the three messages.
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	tb.ack(t, "alice", "laptop", topicLog(topicName), 2)
	// bob's phone has read all three.
	tb.mustSubscribe(t, "bob", "phone", topicName, "end")

	t.Run("it copies the cursor of the named session", func(t *testing.T) {
		want := wire.Subscription{Log: topicLog(topicName), Cursor: 2, Head: 3, Unread: 1}
		if got := tb.mustSubscribe(t, "alice", "desk", topicName, "session:laptop"); got != want {
			t.Errorf("subscribe from session:laptop = %+v, want %+v", got, want)
		}
		// The source keeps its own cursor.
		if got, _ := tb.topicSubscription(t, "alice", "laptop", topicName); got != want {
			t.Errorf("the source session = %+v, want %+v", got, want)
		}
	})

	t.Run("a session without that subscription behaves as start", func(t *testing.T) {
		// alice/phone does not read the topic; bob/phone, which does, is not
		// the session that is meant.
		want := wire.Subscription{Log: topicLog(topicName), Head: 3, Unread: 3}
		if got := tb.mustSubscribe(t, "alice", "desk", topicName, "session:phone"); got != want {
			t.Errorf("subscribe from session:phone = %+v, want %+v", got, want)
		}
		if _, ok := tb.topicSubscription(t, "alice", "phone", topicName); ok {
			t.Error("the source session was subscribed as a side effect")
		}
	})

	t.Run("a session of another login is refused", func(t *testing.T) {
		before, _ := tb.topicSubscription(t, "alice", "desk", topicName)
		apiErr := errorOf(t, tb.subscribe(t, "alice", "desk", topicName, "session:tablet"), wire.CodeUnknownSession)
		if !strings.Contains(apiErr.Message, `"tablet"`) {
			t.Errorf("message %q does not name the session that is missing", apiErr.Message)
		}
		if after, _ := tb.topicSubscription(t, "alice", "desk", topicName); after != before {
			t.Errorf("a refused subscribe moved the cursor: %+v, was %+v", after, before)
		}
		// On a topic that does not exist the refusal creates nothing.
		wantError(t, tb.subscribe(t, "alice", "desk", "fresh", "session:tablet"), wire.CodeUnknownSession)
		if _, err := tb.store.GetLog(topicLog("fresh")); !errors.Is(err, store.ErrUnknownLog) {
			t.Errorf("a refused subscribe created the topic: %v", err)
		}
		if _, ok := tb.topicSubscription(t, "alice", "desk", "fresh"); ok {
			t.Error("a refused subscribe left a subscription")
		}
	})

	t.Run("a session can name itself", func(t *testing.T) {
		before, _ := tb.topicSubscription(t, "alice", "laptop", topicName)
		if got := tb.mustSubscribe(t, "alice", "laptop", topicName, "session:laptop"); got != before {
			t.Errorf("subscribe from the session itself = %+v, want %+v", got, before)
		}
	})
}

// TestSubscribe_Again covers a subscribe to a topic the session reads
// already: without "from" the cursor stays, with it the cursor moves.
func TestSubscribe_Again(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	tb.appendMessages(t, topicLog(topicName), "bob/desk", 3)
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	tb.ack(t, "alice", "laptop", topicLog(topicName), 2)

	steps := []struct {
		name   string
		from   string
		cursor int64
		unread int64
	}{
		{"without from the cursor stays", "", 2, 1},
		{"start moves it back", "start", 0, 3},
		{"without from it stays where start put it", "", 0, 3},
		{"seq moves it forward", "seq:1", 1, 2},
		{"end moves it to the head", "end", 3, 0},
		{"seq moves it back", "seq:2", 2, 1},
	}
	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			want := wire.Subscription{Log: topicLog(topicName), Cursor: step.cursor, Head: 3, Unread: step.unread}
			if got := tb.mustSubscribe(t, "alice", "laptop", topicName, step.from); got != want {
				t.Errorf("subscribe from %q = %+v, want %+v", step.from, got, want)
			}
			if got, _ := tb.topicSubscription(t, "alice", "laptop", topicName); got != want {
				t.Errorf("subscriptions report %+v, want %+v", got, want)
			}
		})
	}
	// However often a session subscribes, it holds one subscription.
	if subs := tb.subscriptions(t, "alice", "laptop"); len(subs) != 3 {
		t.Errorf("subscriptions = %+v, want the inbox, the broadcast log and the topic", subs)
	}
}

func TestUnsubscribe(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "bob", "desk")
	tb.appendMessages(t, topicLog(topicName), "bob/desk", 3)
	for _, session := range []string{"laptop", "desk"} {
		tb.mustSubscribe(t, "alice", session, topicName, "")
		tb.ack(t, "alice", session, topicLog(topicName), 2)
	}

	r := tb.unsubscribe(t, "alice", "laptop", topicName)
	decodeReply[wire.Empty](t, r)
	if body := strings.TrimSpace(string(r.body)); body != `{}` {
		t.Errorf("body = %s, want {}", body)
	}
	if _, ok := tb.topicSubscription(t, "alice", "laptop", topicName); ok {
		t.Error("the session still reads the topic")
	}
	// The other session of the login keeps its subscription and its cursor.
	wantDesk := wire.Subscription{Log: topicLog(topicName), Cursor: 2, Head: 3, Unread: 1}
	if got, ok := tb.topicSubscription(t, "alice", "desk", topicName); !ok || got != wantDesk {
		t.Errorf("the other session = %+v (found %v), want %+v", got, ok, wantDesk)
	}

	t.Run("unsubscribing again is not an error", func(t *testing.T) {
		decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", topicName))
	})

	t.Run("a topic that does not exist is not an error and is not created", func(t *testing.T) {
		decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", "nothing"))
		if _, err := tb.store.GetLog(topicLog("nothing")); !errors.Is(err, store.ErrUnknownLog) {
			t.Errorf("unsubscribe created the topic: %v", err)
		}
	})

	t.Run("the topic and its messages stay", func(t *testing.T) {
		topic, err := tb.store.GetLog(topicLog(topicName))
		if err != nil || topic.Head != 3 {
			t.Errorf("topic = %+v, %v, want it with its three messages", topic, err)
		}
	})

	t.Run("subscribing again starts over", func(t *testing.T) {
		// The cursor at 2 went with the subscription.
		want := wire.Subscription{Log: topicLog(topicName), Head: 3, Unread: 3}
		if got := tb.mustSubscribe(t, "alice", "laptop", topicName, ""); got != want {
			t.Errorf("subscribe after unsubscribe = %+v, want %+v", got, want)
		}
	})

	if events := eventsOf(tb.auditEvents(t), auditTopicCreate); len(events) != 0 {
		t.Errorf("topic_create rows = %v, want none: the topic came from a post in the store", events)
	}
}

// TestUnsubscribe_BuiltinsStay: a session reads its inbox and the broadcast
// log for as long as it exists. The unsubscribe operation names a topic, so
// no request reaches those two.
func TestUnsubscribe_BuiltinsStay(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "bob", "desk")
	tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 1)
	tb.appendMessages(t, broadcastLog, "bob/desk", 2)
	builtins := []wire.Subscription{
		{Log: inboxLog("alice/laptop"), Head: 1, Unread: 1},
		{Log: broadcastLog, Head: 2, Unread: 2},
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, builtins) {
		t.Fatalf("subscriptions = %+v, want %+v", subs, builtins)
	}

	// The name of the broadcast log is no topic name.
	wantError(t, tb.unsubscribe(t, "alice", "laptop", wire.BroadcastTo), wire.CodeInvalidName)
	// The peer name is a valid topic name, and names a topic, not the inbox.
	decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", "alice/laptop"))
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, builtins) {
		t.Errorf("subscriptions after the attempts = %+v, want %+v", subs, builtins)
	}

	// A topic called like the inbox is a log of its own.
	sameName := wire.Subscription{Log: topicLog("alice/laptop")}
	if got := tb.mustSubscribe(t, "alice", "laptop", "alice/laptop", ""); got != sameName {
		t.Errorf("subscribe to the topic named like the inbox = %+v, want %+v", got, sameName)
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, append(builtins[:2:2], sameName)) {
		t.Errorf("subscriptions = %+v, want the two built-in ones and the topic", subs)
	}
	decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", "alice/laptop"))
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, builtins) {
		t.Errorf("subscriptions after unsubscribing the topic = %+v, want %+v", subs, builtins)
	}

	// The store refuses it too, should a caller ever get that far.
	for _, ref := range []wire.LogRef{inboxLog("alice/laptop"), broadcastLog} {
		if err := tb.store.Unsubscribe(store.SessionKey{Login: "alice", Name: "laptop"}, ref); !errors.Is(err, store.ErrBuiltinSubscription) {
			t.Errorf("store.Unsubscribe(%s) = %v, want ErrBuiltinSubscription", ref.Kind, err)
		}
	}
}

// TestSubscriptions_Unread: unread counts the messages above the cursor that
// the session did not send itself, per log.
func TestSubscriptions_Unread(t *testing.T) {
	tb := newTestBroker(t)
	tb.ensureSession(t, "alice", "laptop")
	tb.ensureSession(t, "alice", "desk")
	tb.ensureSession(t, "bob", "desk")
	tb.mustSubscribe(t, "alice", "laptop", topicName, "")
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "")

	// In the topic: two of bob, two of the session itself, one of the other
	// session of the same login, which is another peer.
	tb.appendMessages(t, topicLog(topicName), "bob/desk", 1)
	tb.appendMessages(t, topicLog(topicName), "alice/laptop", 2)
	tb.appendMessages(t, topicLog(topicName), "bob/desk", 1)
	tb.appendMessages(t, topicLog(topicName), "alice/desk", 1)
	tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 2)
	tb.appendMessages(t, broadcastLog, "alice/laptop", 1)
	tb.appendMessages(t, broadcastLog, "bob/desk", 1)

	want := []wire.Subscription{
		{Log: inboxLog("alice/laptop"), Head: 2, Unread: 2},
		{Log: broadcastLog, Head: 2, Unread: 1},
		{Log: topicLog(topicName), Head: 5, Unread: 3},
		{Log: topicLog("quiet")},
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, want) {
		t.Errorf("subscriptions = %+v, want %+v", subs, want)
	}

	// Acking moves the cursor, and unread follows it.
	tb.ack(t, "alice", "laptop", topicLog(topicName), 3)
	tb.ack(t, "alice", "laptop", inboxLog("alice/laptop"), 2)
	want[0].Cursor, want[0].Unread = 2, 0
	want[2].Cursor, want[2].Unread = 3, 2
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, want) {
		t.Errorf("subscriptions after acks = %+v, want %+v", subs, want)
	}

	// A subscribe reports the same numbers as the list.
	if got := tb.mustSubscribe(t, "alice", "laptop", topicName, ""); got != want[2] {
		t.Errorf("subscribe = %+v, want %+v", got, want[2])
	}

	// The other session of the login has cursors of its own.
	wantDesk := []wire.Subscription{
		{Log: inboxLog("alice/desk")},
		{Log: broadcastLog, Head: 2, Unread: 2},
	}
	if subs := tb.subscriptions(t, "alice", "desk"); !sameSubscriptions(subs, wantDesk) {
		t.Errorf("subscriptions of the other session = %+v, want %+v", subs, wantDesk)
	}
}
