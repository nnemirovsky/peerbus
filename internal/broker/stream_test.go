package broker

import (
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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// shortKeepAlive is the keep-alive interval of the tests that wait for
// something a keep-alive does.
const shortKeepAlive = 20 * time.Millisecond

// withKeepAlive sets the keep-alive interval of the broker's streams.
func withKeepAlive(d time.Duration) brokerOption {
	return withConfig(func(c *Config) { c.keepAlive = d })
}

// size returns the number of streams in the hub.
func (h *hub) size() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

// woken reports whether a wake-up waits for the stream, and takes it.
func (st *stream) woken() bool {
	select {
	case <-st.wake:
		return true
	default:
		return false
	}
}

// watchDetach returns the option that makes a broker report every stream
// handler that left the hub, and the function that waits for the one of a
// peer.
func watchDetach() (brokerOption, func(t *testing.T, peer string)) {
	detached := make(chan store.SessionKey, 1024)
	opt := withStreamHooks(streamHooks{detached: func(key store.SessionKey) { detached <- key }})
	wait := func(t *testing.T, peer string) {
		t.Helper()
		for {
			select {
			case key := <-detached:
				if key.Peer() == peer {
					return
				}
			case <-time.After(streamTimeout):
				t.Fatalf("no stream of %s left the hub", peer)
			}
		}
	}
	return opt, wait
}

// attachedPeers returns the peer names of the sessions the broker reports as
// attached.
func (tb *testBroker) attachedPeers(t *testing.T) []string {
	t.Helper()
	list, err := tb.svc.SessionList(Caller{}, wire.SessionListRequest{})
	if err != nil {
		t.Fatalf("SessionList: %v", err)
	}
	peers := []string{}
	for _, session := range list.Sessions {
		if session.Attached {
			peers = append(peers, session.Name)
		}
	}
	return peers
}

// wantAttached checks which sessions the broker reports as attached.
func (tb *testBroker) wantAttached(t *testing.T, peers ...string) {
	t.Helper()
	if got := tb.attachedPeers(t); !slices.Equal(got, peers) {
		t.Errorf("attached sessions = %v, want %v", got, peers)
	}
	if got := tb.svc.hub.size(); got != len(peers) {
		t.Errorf("the hub holds %d streams, want %d", got, len(peers))
	}
}

// sendDirect sends a direct message from a session of a static login.
func (tb *testBroker) sendDirect(t *testing.T, login, session, to, text string) wire.SendReply {
	t.Helper()
	return decodeReply[wire.SendReply](t, tb.sendMessage(t, login, session,
		wire.SendMessage{Kind: wire.KindDirect, To: to, Body: textBody(text)}))
}

// sendBroadcast sends a broadcast from a session of a static login.
func (tb *testBroker) sendBroadcast(t *testing.T, login, session, text string) wire.SendReply {
	t.Helper()
	return decodeReply[wire.SendReply](t, tb.sendMessage(t, login, session,
		wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody(text)}))
}

// seqsOf returns the seqs of records, in order.
func seqsOf(msgs []wire.Message) []int64 {
	seqs := make([]int64, 0, len(msgs))
	for _, msg := range msgs {
		seqs = append(seqs, msg.Seq)
	}
	return seqs
}

// TestStream_HelloBacklogCaughtUp: a stream starts with hello, sends what
// the session has not acked the way a pull returns it, and says when it is
// through.
func TestStream_HelloBacklogCaughtUp(t *testing.T) {
	tb := twoPeers(t)
	want := mixedLogs(t, tb)
	pulled := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"}).Messages
	tb.wantAttached(t)

	s := tb.attachAs(t, "alice", "laptop")
	for name, value := range map[string]string{
		"Content-Type":           "text/event-stream",
		"Cache-Control":          "no-store",
		"X-Accel-Buffering":      "no",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := s.header.Get(name); got != value {
			t.Errorf("header %s = %q, want %q", name, got, value)
		}
	}
	hello := s.expect(t, wire.EventHello)
	if want := `{"session":"alice/laptop","protocol_version":"v2","keepalive_seconds":20}`; hello.data != want {
		t.Errorf("hello = %s, want %s", hello.data, want)
	}
	backlog := s.messages(t, len(want))
	if caughtUp := s.expect(t, wire.EventCaughtUp); caughtUp.data != `{}` {
		t.Errorf("caught-up = %s, want {}", caughtUp.data)
	}
	if ids := idsOf(backlog); !slices.Equal(ids, want) {
		t.Errorf("backlog =\n%v\nwant\n%v", ids, want)
	}
	// A record on the stream is the record a pull returns.
	for i, msg := range backlog {
		if !reflect.DeepEqual(msg, pulled[i]) {
			t.Errorf("record %d on the stream = %+v, pulled = %+v", i, msg, pulled[i])
		}
	}

	// The session is attached now, and the stream acked nothing.
	tb.wantAttached(t, "alice/laptop")
	if got := tb.ensureSession(t, "alice", "laptop"); !got.Session.Attached {
		t.Errorf("session/ensure = %+v, want it attached", got.Session)
	}
	if got := tb.ensureSession(t, "bob", "desk"); got.Session.Attached {
		t.Errorf("session/ensure of bob = %+v, want it detached", got.Session)
	}
	if again := tb.unread(t, "alice", "laptop"); !slices.Equal(again, want) {
		t.Errorf("unread after the backlog = %v, want all of it: a stream acks nothing", again)
	}

	// Every record that went out is in the audit log, behind the pull.
	var wantAudit []string
	for _, via := range []string{"pull", "stream", "pull"} {
		for _, id := range want {
			wantAudit = append(wantAudit, deliverEventOf(id, "alice/laptop", via))
		}
	}
	if got := tb.deliveries(t); !slices.Equal(got, wantAudit) {
		t.Errorf("deliver events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantAudit, "\n"))
	}
	assertNoSecret(t, "the log", tb.log.String(), tb.token(t, "alice"))
	if !strings.Contains(tb.log.String(), "stream attached") {
		t.Errorf("the log does not hold the attach:\n%s", tb.log.String())
	}
}

// TestStream_BacklogOfSeveralPages: a backlog that takes more than one query
// arrives complete and in order.
func TestStream_BacklogOfSeveralPages(t *testing.T) {
	const records = 2*streamPageSize + 3
	var pages atomic.Int64
	tb := twoPeers(t, withoutAudit(), withStreamHooks(streamHooks{
		backlogRead: func(store.SessionKey) { pages.Add(1) },
	}))
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	want := tb.appendMessages(t, topicLog("notes"), "bob/desk", records)
	direct := tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 2)

	s := tb.attachAs(t, "alice", "laptop")
	backlog := s.backlog(t)
	var notes, inbox []wire.Message
	for _, msg := range backlog {
		if msg.Log == topicLog("notes") {
			notes = append(notes, msg)
		} else {
			inbox = append(inbox, msg)
		}
	}
	if !slices.Equal(idsOf(notes), want) {
		t.Errorf("%d records of the topic arrived, want all %d in order", len(notes), records)
	}
	for i, msg := range notes {
		if msg.Seq != int64(i+1) {
			t.Fatalf("record %d of the topic has seq %d", i, msg.Seq)
		}
	}
	if !slices.Equal(idsOf(inbox), direct) {
		t.Errorf("direct messages = %v, want %v", idsOf(inbox), direct)
	}
	if got := pages.Load(); got != 3 {
		t.Errorf("the backlog took %d queries, want 3 pages of %d", got, streamPageSize)
	}

	// The stream goes on live where the backlog ended.
	live := tb.sendText(t, "bob", "desk", "notes", "live")
	if msg := s.message(t); msg.ID != live.ID || msg.Seq != records+1 {
		t.Errorf("live record = %s seq %d, want %s seq %d", msg.ID, msg.Seq, live.ID, records+1)
	}
}

// TestStream_BacklogOfLargeRecords: a stream reads its backlog from the store
// under a byte budget, so it never holds a backlog of large records in
// memory. The client sees none of that: every record arrives, in order.
func TestStream_BacklogOfLargeRecords(t *testing.T) {
	const (
		records = 10
		size    = 1000
	)
	var pages atomic.Int64
	tb := twoPeers(t, withoutAudit(), withConfig(func(c *Config) { c.pageBytes = 3*size + size/2 }),
		withStreamHooks(streamHooks{backlogRead: func(store.SessionKey) { pages.Add(1) }}))
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	want := tb.appendSized(t, topicLog("notes"), records, size)
	// A record larger than the whole budget is a read of its own.
	want = append(want, tb.appendSized(t, topicLog("notes"), 1, 10*size)...)

	s := tb.attachAs(t, "alice", "laptop")
	backlog := s.backlog(t)
	if !slices.Equal(idsOf(backlog), want) {
		t.Errorf("%d records arrived, want all %d in order", len(backlog), len(want))
	}
	if got := len(backlog[len(backlog)-1].Payload); got != 10*size {
		t.Errorf("the large record came with %d bytes of payload, want %d", got, 10*size)
	}
	// Three records fit a read: 3, 3, 3, 1, and the large one.
	if got := pages.Load(); got != 5 {
		t.Errorf("the backlog took %d queries, want 5", got)
	}

	// The stream goes on live where the backlog ended.
	live := tb.sendText(t, "bob", "desk", "notes", "live")
	if msg := s.message(t); msg.ID != live.ID || msg.Seq != records+2 {
		t.Errorf("live record = %s seq %d, want %s seq %d", msg.ID, msg.Seq, live.ID, records+2)
	}
}

// TestStream_AppendDuringBacklog: the stream is in the hub before it reads
// its backlog, so a message that arrives while the backlog is on its way is
// delivered behind it.
func TestStream_AppendDuringBacklog(t *testing.T) {
	opt, paused, release := pausedBacklog()
	tb := twoPeers(t, opt)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	early := tb.appendMessages(t, topicLog("notes"), "bob/desk", 3)

	s := tb.attachAs(t, "alice", "laptop")
	s.expect(t, wire.EventHello)
	waitPaused(t, paused)
	// The backlog is read and not written yet. What is posted now is in no
	// page the stream holds.
	tb.wantAttached(t, "alice/laptop")
	late := tb.sendText(t, "bob", "desk", "notes", "late")
	direct := tb.sendDirect(t, "bob", "desk", "alice/laptop", "late as well")
	release()

	if got := idsOf(s.messages(t, 3)); !slices.Equal(got, early) {
		t.Errorf("backlog = %v, want %v", got, early)
	}
	s.expect(t, wire.EventCaughtUp)
	got := idsOf(s.messages(t, 2))
	slices.Sort(got)
	want := []string{late.ID, direct.ID}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("behind the backlog = %v, want %v", got, want)
	}
}

// TestStream_Live: after caught-up a record goes out as it is appended to a
// log the session reads, and to nobody else.
func TestStream_Live(t *testing.T) {
	tb := twoPeers(t)
	tb.ensureSession(t, "bob", "phone")
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	tb.mustSubscribe(t, "bob", "desk", "notes", "")
	alice := tb.attachAs(t, "alice", "laptop")
	desk := tb.attachAs(t, "bob", "desk")
	phone := tb.attachAs(t, "bob", "phone")
	for _, s := range []*sseStream{alice, desk, phone} {
		if backlog := s.backlog(t); len(backlog) != 0 {
			t.Fatalf("backlog = %v, want none", idsOf(backlog))
		}
	}
	tb.wantAttached(t, "alice/laptop", "bob/desk", "bob/phone")

	// A topic message reaches its subscribers, not its sender and not a
	// session that does not read the topic.
	topic := tb.sendText(t, "alice", "laptop", "notes", "to the topic")
	if msg := desk.message(t); msg.ID != topic.ID || msg.Log != topicLog("notes") || msg.Seq != 1 {
		t.Errorf("topic record = %+v", msg)
	}
	// A direct message reaches its recipient only.
	direct := tb.sendDirect(t, "alice", "laptop", "bob/phone", "to the phone")
	if msg := phone.message(t); msg.ID != direct.ID || msg.Log != inboxLog("bob/phone") {
		t.Errorf("direct record = %+v", msg)
	}
	// A broadcast reaches everybody but its sender.
	broadcast := tb.sendBroadcast(t, "bob", "desk", "to everybody")
	for name, s := range map[string]*sseStream{"alice/laptop": alice, "bob/phone": phone} {
		if msg := s.message(t); msg.ID != broadcast.ID || msg.Log != broadcastLog {
			t.Errorf("%s: broadcast record = %+v", name, msg)
		}
	}
	// The sender of the broadcast got nothing in between: its next record is
	// the next message of the topic.
	next := tb.sendText(t, "alice", "laptop", "notes", "to the topic again")
	if msg := desk.message(t); msg.ID != next.ID || msg.Seq != 2 {
		t.Errorf("next record of bob/desk = %+v, want %s", msg, next.ID)
	}
	// And the sender of the topic messages got only the broadcast: its next
	// record is a direct message.
	last := tb.sendDirect(t, "bob", "desk", "alice/laptop", "to the laptop")
	if msg := alice.message(t); msg.ID != last.ID {
		t.Errorf("next record of alice/laptop = %+v, want %s", msg, last.ID)
	}

	// The record on the stream is the one message/get returns.
	again := tb.sendDirect(t, "bob", "desk", "alice/laptop", "once more")
	stored := decodeReply[wire.Message](t, tb.getMessage(t, "alice", again.ID))
	if msg := alice.message(t); !reflect.DeepEqual(msg, stored) {
		t.Errorf("record on the stream = %+v, message/get = %+v", msg, stored)
	}

	// By the time a record is read, the ones before it are in the audit
	// log.
	wantAudit := []string{
		deliverEventOf(broadcast.ID, "alice/laptop", "stream"),
		deliverEventOf(last.ID, "alice/laptop", "stream"),
	}
	var gotAudit []string
	for _, event := range tb.deliveries(t) {
		if strings.Contains(event, `"to":"alice/laptop"`) && !strings.Contains(event, again.ID) {
			gotAudit = append(gotAudit, event)
		}
	}
	if !slices.Equal(gotAudit, wantAudit) {
		t.Errorf("deliver events of alice/laptop = %v, want %v", gotAudit, wantAudit)
	}
}

// TestStream_SubscribeWhileAttached: placing a cursor on an attached session
// makes the stream read the topic from there, without waiting for a post.
func TestStream_SubscribeWhileAttached(t *testing.T) {
	tb := twoPeers(t)
	history := tb.appendMessages(t, topicLog("quiet"), "bob/desk", 3)
	s := tb.attachAs(t, "alice", "laptop")
	if backlog := s.backlog(t); len(backlog) != 0 {
		t.Fatalf("backlog = %v, want none", idsOf(backlog))
	}
	ackTopic := func(seq int64) {
		t.Helper()
		if got := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topicLog("quiet"), Seq: seq}); got != 1 {
			t.Fatalf("acked = %d, want 1", got)
		}
	}

	// A new subscription delivers the history of a topic nobody posts to.
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "")
	if got := idsOf(s.messages(t, 3)); !slices.Equal(got, history) {
		t.Errorf("after subscribing = %v, want the history %v", got, history)
	}

	// A rewind sends the history again, acked or not.
	ackTopic(3)
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "start")
	if got := idsOf(s.messages(t, 3)); !slices.Equal(got, history) {
		t.Errorf("after the rewind = %v, want the history %v", got, history)
	}
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "seq:2")
	if got := idsOf(s.messages(t, 1)); !slices.Equal(got, history[2:]) {
		t.Errorf("after seq:2 = %v, want %v", got, history[2:])
	}
	// A cursor copied from another session of the login places it as well.
	tb.ensureSession(t, "alice", "desk")
	tb.mustSubscribe(t, "alice", "desk", "quiet", "seq:1")
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "session:desk")
	if got := idsOf(s.messages(t, 2)); !slices.Equal(got, history[1:]) {
		t.Errorf("after session:desk = %v, want %v", got, history[1:])
	}

	// Moving the cursor to the end sends nothing: the next record is the
	// next post.
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "end")
	fourth := tb.sendText(t, "bob", "desk", "quiet", "four")
	if msg := s.message(t); msg.ID != fourth.ID || msg.Seq != 4 {
		t.Errorf("after end = %s seq %d, want the new post %s", msg.ID, msg.Seq, fourth.ID)
	}

	// Subscribing again without a position moves nothing, so the record
	// that is out and not acked yet is not sent twice.
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "")
	fifth := tb.sendText(t, "bob", "desk", "quiet", "five")
	if msg := s.message(t); msg.ID != fifth.ID || msg.Seq != 5 {
		t.Errorf("after subscribing again = %s seq %d, want the new post %s", msg.ID, msg.Seq, fifth.ID)
	}

	// After an unsubscribe the topic is silent for this stream.
	decodeReply[wire.Empty](t, tb.unsubscribe(t, "alice", "laptop", "quiet"))
	tb.sendText(t, "bob", "desk", "quiet", "six")
	direct := tb.sendDirect(t, "bob", "desk", "alice/laptop", "not the topic")
	if msg := s.message(t); msg.ID != direct.ID {
		t.Errorf("after unsubscribing = %+v, want only the direct message %s", msg, direct.ID)
	}

	// Subscribing anew starts over: everything that is retained, once.
	tb.mustSubscribe(t, "alice", "laptop", "quiet", "")
	if got := seqsOf(s.messages(t, 6)); !slices.Equal(got, []int64{1, 2, 3, 4, 5, 6}) {
		t.Errorf("after subscribing anew = %v, want the six records", got)
	}
}

// TestStream_Reattach: what was sent and not acked is sent again on the next
// attach; what was acked is not.
func TestStream_Reattach(t *testing.T) {
	opt, waitDetached := watchDetach()
	tb := twoPeers(t, opt)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	ids := tb.appendMessages(t, topicLog("notes"), "bob/desk", 3)
	ack := func(seq int64) {
		t.Helper()
		if got := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topicLog("notes"), Seq: seq}); got != 1 {
			t.Fatalf("acked = %d, want 1", got)
		}
	}
	// reattach drops the stream the way a client that dies does, and
	// attaches again.
	reattach := func(old *sseStream) *sseStream {
		t.Helper()
		old.cancel()
		waitDetached(t, "alice/laptop")
		tb.wantAttached(t)
		return tb.attachAs(t, "alice", "laptop")
	}

	s := tb.attachAs(t, "alice", "laptop")
	if got := idsOf(s.backlog(t)); !slices.Equal(got, ids) {
		t.Fatalf("first backlog = %v, want %v", got, ids)
	}
	s = reattach(s)
	if got := idsOf(s.backlog(t)); !slices.Equal(got, ids) {
		t.Errorf("backlog without an ack = %v, want everything again: %v", got, ids)
	}
	ack(2)
	s = reattach(s)
	if got := idsOf(s.backlog(t)); !slices.Equal(got, ids[2:]) {
		t.Errorf("backlog after acking two = %v, want %v", got, ids[2:])
	}

	// An ack while attached does not make the stream send anything, and a
	// record that came live is unread like any other until it is acked.
	ack(3)
	live := tb.sendText(t, "bob", "desk", "notes", "live")
	if msg := s.message(t); msg.ID != live.ID {
		t.Errorf("live record = %s, want %s", msg.ID, live.ID)
	}
	s = reattach(s)
	if got := idsOf(s.backlog(t)); !slices.Equal(got, []string{live.ID}) {
		t.Errorf("backlog after the live record = %v, want %s", got, live.ID)
	}
	ack(4)
	s = reattach(s)
	if got := s.backlog(t); len(got) != 0 {
		t.Errorf("backlog after acking everything = %v", idsOf(got))
	}
}

// TestStream_Replaced: a session has one stream. A second one takes the
// session over and the first one is told and closed.
func TestStream_Replaced(t *testing.T) {
	opt, waitDetached := watchDetach()
	tb := twoPeers(t, opt)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	ids := tb.appendMessages(t, topicLog("notes"), "bob/desk", 2)

	first := tb.attachAs(t, "alice", "laptop")
	if got := idsOf(first.backlog(t)); !slices.Equal(got, ids) {
		t.Fatalf("backlog of the first stream = %v", got)
	}
	second := tb.attachAs(t, "alice", "laptop")
	if replaced := first.expect(t, wire.EventReplaced); replaced.data != `{}` {
		t.Errorf("replaced = %s, want {}", replaced.data)
	}
	first.ended(t)
	// The first handler is gone and did not take the second stream with it.
	waitDetached(t, "alice/laptop")
	tb.wantAttached(t, "alice/laptop")

	// The second stream starts from the cursors, like any stream.
	if got := idsOf(second.backlog(t)); !slices.Equal(got, ids) {
		t.Errorf("backlog of the second stream = %v, want %v", got, ids)
	}
	live := tb.sendText(t, "bob", "desk", "notes", "live")
	if msg := second.message(t); msg.ID != live.ID {
		t.Errorf("live record = %s, want %s", msg.ID, live.ID)
	}
	// The stream of another session is not touched by any of this.
	other := tb.attachAs(t, "bob", "desk")
	other.backlog(t)
	tb.wantAttached(t, "alice/laptop", "bob/desk")
	if !strings.Contains(tb.log.String(), "reason=replaced") {
		t.Errorf("the log does not say why the first stream closed:\n%s", tb.log.String())
	}
}

// TestStream_SimultaneousAttaches: however many clients attach for one
// session at once, one stream is left and every other one was told.
func TestStream_SimultaneousAttaches(t *testing.T) {
	const clients = 8
	tb := twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	token := tb.token(t, "alice")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	type opened struct {
		header http.Header
		body   io.ReadCloser
		err    error
	}
	results := make(chan opened, clients)
	start := make(chan struct{})
	for range clients {
		go func() {
			<-start
			header, body, err := tb.dialStream(ctx, token, "laptop")
			results <- opened{header, body, err}
		}()
	}
	close(start)

	// replaced gets one value per stream that ended, saying whether it was
	// told that it was replaced. live gets every record of every stream.
	replaced := make(chan bool, clients)
	live := make(chan wire.Message, clients)
	for range clients {
		var res opened
		select {
		case res = <-results:
		case <-time.After(streamTimeout):
			t.Fatal("an attach did not return")
		}
		if res.err != nil {
			t.Fatalf("attach: %v", res.err)
		}
		s := readStream(ctx, cancel, res.header, res.body)
		go func() {
			told := false
			for ev := range s.events {
				switch ev.name {
				case wire.EventReplaced:
					told = true
				case wire.EventMessage:
					var msg wire.Message
					if json.Unmarshal([]byte(ev.data), &msg) == nil {
						live <- msg
					}
				}
			}
			replaced <- told
		}()
	}
	for range clients - 1 {
		select {
		case told := <-replaced:
			if !told {
				t.Error("a stream ended without the replaced event")
			}
		case <-time.After(streamTimeout):
			t.Fatal("fewer than all but one stream ended")
		}
	}
	tb.wantAttached(t, "alice/laptop")

	// The one that is left works.
	sent := tb.sendText(t, "bob", "desk", "notes", "to the survivor")
	select {
	case msg := <-live:
		if msg.ID != sent.ID {
			t.Errorf("record = %s, want %s", msg.ID, sent.ID)
		}
	case <-time.After(streamTimeout):
		t.Fatal("the stream that is left delivered nothing")
	}
	select {
	case <-replaced:
		t.Error("the last stream ended as well")
	default:
	}
}

// TestStream_KeepAlive: once per interval the stream writes a comment and
// records that the session is in use.
func TestStream_KeepAlive(t *testing.T) {
	tb := twoPeers(t, withKeepAlive(shortKeepAlive))
	s := tb.attachAs(t, "alice", "laptop")
	hello := s.expect(t, wire.EventHello)
	// The interval is told in whole seconds, rounded up.
	if !strings.Contains(hello.data, `"keepalive_seconds":1}`) {
		t.Errorf("hello = %s", hello.data)
	}
	s.expect(t, wire.EventCaughtUp)

	ping := func() {
		t.Helper()
		ev, ok := s.next(t)
		if !ok || ev.name != "" || ev.comment != "ping" {
			t.Fatalf("got %+v (stream open: %v), want a ping comment", ev, ok)
		}
	}
	for range 3 {
		ping()
	}
	// A ping that was written before the clock moved may still be on its
	// way; the one of the next interval finds the session touched.
	tb.clock.Advance(time.Hour)
	for range 1000 {
		ping()
		if tb.lastSeen(t, "alice", "laptop").Equal(tb.clock.Now()) {
			break
		}
	}
	if seen := tb.lastSeen(t, "alice", "laptop"); !seen.Equal(tb.clock.Now()) {
		t.Errorf("last_seen = %v, want %v", seen, tb.clock.Now())
	}

	// A record still arrives between the pings.
	sent := tb.sendDirect(t, "bob", "desk", "alice/laptop", "between the pings")
	if msg := decodeRecord(t, s.nextEvent(t).data); msg.ID != sent.ID {
		t.Errorf("record = %s, want %s", msg.ID, sent.ID)
	}
}

// TestStream_ClosedOnKeepAlive: on every keep-alive the broker checks again
// that it may serve the stream. Whatever took that away, by whatever path,
// ends the stream with an error event within one interval.
func TestStream_ClosedOnKeepAlive(t *testing.T) {
	var denied atomic.Bool
	deny := stubProvider{name: identity.ProviderStatic, allowed: func(id identity.Identity) error {
		if denied.Load() && id.Login == "alice" {
			return identity.ErrNotAllowed
		}
		return nil
	}}
	tests := []struct {
		name string
		opts []brokerOption
		// after takes the stream's right away. token is the one it uses.
		after func(t *testing.T, tb *testBroker, token string)
		code  string
	}{
		{
			name: "the token is revoked in the store",
			after: func(t *testing.T, tb *testBroker, token string) {
				if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
					t.Fatalf("RevokeToken: %v", err)
				}
			},
			code: wire.CodeUnauthorized,
		},
		{
			name: "every token of the login is revoked",
			after: func(t *testing.T, tb *testBroker, _ string) {
				if n, err := tb.store.RevokeTokensFor("alice"); err != nil || n.Tokens != 1 {
					t.Fatalf("RevokeTokensFor = %+v, %v", n, err)
				}
			},
			code: wire.CodeUnauthorized,
		},
		{
			name:  "the token expires",
			opts:  []brokerOption{withConfig(func(c *Config) { c.TokenTTL = time.Hour })},
			after: func(_ *testing.T, tb *testBroker, _ string) { tb.clock.Advance(time.Hour + time.Second) },
			code:  wire.CodeUnauthorized,
		},
		{
			name:  "the login is denied",
			opts:  []brokerOption{withProvider(deny)},
			after: func(*testing.T, *testBroker, string) { denied.Store(true) },
			code:  wire.CodeForbidden,
		},
		{
			name: "the session is deleted in the store",
			after: func(t *testing.T, tb *testBroker, _ string) {
				if _, err := tb.store.DeleteSession(store.SessionKey{Login: "alice", Name: "laptop"}); err != nil {
					t.Fatalf("DeleteSession: %v", err)
				}
			},
			code: wire.CodeUnknownSession,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			denied.Store(false)
			tb := twoPeers(t, append([]brokerOption{withKeepAlive(shortKeepAlive)}, tt.opts...)...)
			tb.ensureSession(t, "bob", "phone")
			token, _, err := tb.svc.IssueToken("alice", labelLogin)
			if err != nil {
				t.Fatalf("IssueToken: %v", err)
			}
			s := tb.attach(t, token, "laptop")
			s.backlog(t)
			// The stream of somebody else goes on.
			other := tb.attachAs(t, "bob", "desk")
			other.backlog(t)

			tt.after(t, tb, token)
			apiErr := s.errorEvent(t, tt.code)
			assertNoSecret(t, "the error event", apiErr.Message, token)
			tb.wantAttached(t, "bob/desk")
			sent := tb.sendBroadcast(t, "bob", "phone", "still there")
			if msg := decodeRecord(t, other.nextEvent(t).data); msg.ID != sent.ID {
				t.Errorf("record of the other stream = %s, want %s", msg.ID, sent.ID)
			}
			assertNoSecret(t, "the log", tb.log.String(), token)
		})
	}
}

// TestStream_SessionDeleted: deleting a session closes the stream that
// follows it.
func TestStream_SessionDeleted(t *testing.T) {
	tb := twoPeers(t)
	tb.ensureSession(t, "alice", "desk")
	laptop := tb.attachAs(t, "alice", "laptop")
	laptop.backlog(t)
	desk := tb.attachAs(t, "alice", "desk")
	desk.backlog(t)

	decodeReply[wire.Empty](t, tb.post(t, wire.PathSessionDelete, tb.token(t, "alice"),
		wire.SessionRequest{Session: "laptop"}))
	apiErr := laptop.errorEvent(t, wire.CodeUnknownSession)
	if !strings.Contains(apiErr.Message, `"laptop"`) {
		t.Errorf("message %q does not name the session", apiErr.Message)
	}
	// The other session of the login keeps its stream.
	tb.wantAttached(t, "alice/desk")
	sent := tb.sendDirect(t, "bob", "desk", "alice/desk", "still there")
	if msg := desk.message(t); msg.ID != sent.ID {
		t.Errorf("record = %s, want %s", msg.ID, sent.ID)
	}
	wantError(t, tb.streamError(t, tb.token(t, "alice"), "laptop"), wire.CodeUnknownSession)
}

// TestStream_LoginChangesHands: when a login comes back as somebody else,
// the streams of its former holder end with the sessions they followed.
func TestStream_LoginChangesHands(t *testing.T) {
	tb := newTestBroker(t, withGitHub(identity.Policy{AllowedUsers: []string{"alice", "bob"}}))
	tb.gh.AddUser("alice", 1001)
	tb.gh.AddUser("bob", 2002)
	former := tb.login(t, "alice")
	bob := tb.login(t, "bob")
	ensure := func(token, session string) {
		t.Helper()
		decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token,
			wire.SessionEnsureRequest{Session: session}))
	}
	ensure(former, "laptop")
	ensure(former, "desk")
	ensure(bob, "desk")
	laptop := tb.attach(t, former, "laptop")
	laptop.backlog(t)
	desk := tb.attach(t, former, "desk")
	desk.backlog(t)
	other := tb.attach(t, bob, "desk")
	other.backlog(t)
	tb.wantAttached(t, "alice/desk", "alice/laptop", "bob/desk")

	tb.gh.Rename("alice", "alice-was-here")
	tb.gh.AddUser("alice", 9009)
	holder := tb.login(t, "alice")

	for name, s := range map[string]*sseStream{"laptop": laptop, "desk": desk} {
		apiErr := s.errorEvent(t, wire.CodeUnauthorized)
		if !strings.Contains(apiErr.Message, "another holder") {
			t.Errorf("%s: message = %q", name, apiErr.Message)
		}
	}
	tb.wantAttached(t, "bob/desk")
	// The former holder cannot come back, and the new one starts from
	// nothing.
	wantError(t, tb.streamError(t, former, "laptop"), wire.CodeUnauthorized)
	wantError(t, tb.streamError(t, holder, "laptop"), wire.CodeUnknownSession)
	ensure(holder, "laptop")
	fresh := tb.attach(t, holder, "laptop")
	if backlog := fresh.backlog(t); len(backlog) != 0 {
		t.Errorf("backlog of the new holder = %v", idsOf(backlog))
	}
	tb.wantAttached(t, "alice/laptop", "bob/desk")
	assertNoSecret(t, "the log", tb.log.String(), former, holder, bob)
}

// TestStream_Refused: what the broker checks before it starts a stream is
// answered like any other request, as JSON.
func TestStream_Refused(t *testing.T) {
	tb := twoPeers(t)
	alice := tb.token(t, "alice")
	tests := []struct {
		name    string
		token   string
		session string
		code    string
	}{
		{"no token", "", "laptop", wire.CodeUnauthorized},
		{"an unknown token", "pbt_unknown", "laptop", wire.CodeUnauthorized},
		{"a session the caller does not have", alice, "nothing", wire.CodeUnknownSession},
		{"the session of another login", alice, "desk", wire.CodeUnknownSession},
		{"a malformed session name", alice, "Laptop", wire.CodeInvalidName},
		{"a peer name where a session name belongs", alice, "alice/laptop", wire.CodeInvalidName},
		{"no session", alice, "", wire.CodeInvalidName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tb.streamError(t, tt.token, tt.session)
			wantError(t, r, tt.code)
			if tt.code == wire.CodeUnauthorized && r.header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("WWW-Authenticate = %q", r.header.Get("WWW-Authenticate"))
			}
		})
	}
	t.Run("the query without the parameter", func(t *testing.T) {
		wantError(t, tb.send(t, http.MethodGet, wire.PathStream, authHeader(alice), nil), wire.CodeInvalidName)
	})
	t.Run("another method", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			r := tb.send(t, method, wire.PathStream+"?session=laptop", authHeader(alice), []byte(`{}`))
			wantError(t, r, wire.CodeMethodNotAllowed)
			if got := r.header.Get("Allow"); got != http.MethodGet {
				t.Errorf("%s: Allow = %q, want GET", method, got)
			}
		}
	})
	tb.wantAttached(t)
	if events := tb.deliveries(t); len(events) != 0 {
		t.Errorf("deliver events = %v, want none", events)
	}
}

// TestStream_ClientGone: a client that drops its stream leaves the hub, and
// the session is free for the next stream.
func TestStream_ClientGone(t *testing.T) {
	opt, waitDetached := watchDetach()
	tb := twoPeers(t, opt)
	s := tb.attachAs(t, "alice", "laptop")
	s.backlog(t)
	tb.wantAttached(t, "alice/laptop")

	s.cancel()
	waitDetached(t, "alice/laptop")
	tb.wantAttached(t)
	if got := tb.ensureSession(t, "alice", "laptop"); got.Session.Attached {
		t.Errorf("session/ensure = %+v, want it detached", got.Session)
	}
	// What is sent meanwhile waits in the store.
	sent := tb.sendDirect(t, "bob", "desk", "alice/laptop", "while away")
	again := tb.attachAs(t, "alice", "laptop")
	if got := idsOf(again.backlog(t)); !slices.Equal(got, []string{sent.ID}) {
		t.Errorf("backlog = %v, want %s", got, sent.ID)
	}
	if !strings.Contains(tb.log.String(), `reason="client gone"`) {
		t.Errorf("the log does not say why the stream closed:\n%s", tb.log.String())
	}
}

// TestStream_StalledClient: every write has a deadline, so a client that
// keeps the connection and stops reading is dropped.
func TestStream_StalledClient(t *testing.T) {
	const (
		records = 128
		size    = 256 << 10
	)
	opt, waitDetached := watchDetach()
	tb := twoPeers(t, opt, withoutAudit(), withConfig(func(c *Config) { c.writeTimeout = 100 * time.Millisecond }))
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	// Far more than the buffers between the two ends of a connection hold.
	payload := bytes.Repeat([]byte("x"), size)
	for i := range records {
		_, err := tb.store.Append(store.MessageRow{
			ID: fmt.Sprintf("stalled-%04d", i), Log: topicLog("notes"), Sender: "bob/desk", Payload: payload,
		}, true)
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	// The client takes the header of the response and then reads nothing.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	_, body, err := tb.dialStream(ctx, tb.token(t, "alice"), "laptop")
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	t.Cleanup(func() { _ = body.Close() })
	waitDetached(t, "alice/laptop")
	tb.wantAttached(t)
	if !strings.Contains(tb.log.String(), errStreamWrite.Error()) {
		t.Errorf("the log does not say that a write failed:\n%s", tb.log.String())
	}
	// What the broker had written is all the client ever gets.
	if n, _ := io.Copy(io.Discard, body); n >= records*size {
		t.Errorf("the client read %d bytes, want less than the %d of the backlog", n, records*size)
	}
	// The broker serves the session again.
	tb.ack(t, "alice", "laptop", topicLog("notes"), records)
	if backlog := tb.attachAs(t, "alice", "laptop").backlog(t); len(backlog) != 0 {
		t.Errorf("backlog = %d records", len(backlog))
	}
}

// TestStream_LargeRecordOverASlowLine: the deadline of an event grows with its
// size, as the deadline of a reply does. The client here reads without a
// pause in the flow, at a rate at which the record takes twice the write
// timeout to cross. With one deadline for every size the broker cuts the
// stream in the middle of the record, and does so again on every attach,
// because the record that was not acked comes first again.
func TestStream_LargeRecordOverASlowLine(t *testing.T) {
	const (
		writeTimeout = 250 * time.Millisecond
		size         = 16 << 20
		// crossing is the time the client takes at least to read the record:
		// twice the write timeout, and an eighth of the time its size is
		// given.
		crossing = 2 * writeTimeout
		// socketBuffer keeps what the two ends of the connection hold far
		// below the size of the record, so the broker's write waits for the
		// reader whatever the buffers of the system are.
		socketBuffer = 64 << 10
	)
	tb := twoPeers(t, withoutAudit(), withConfig(func(c *Config) { c.writeTimeout = writeTimeout }))
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	_, err := tb.store.Append(store.MessageRow{
		ID: "large-0001", Log: topicLog("notes"), Sender: "bob/desk", Payload: bytes.Repeat([]byte("x"), size),
	}, true)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	srv := httptest.NewUnstartedServer(tb.svc.Handler())
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetWriteBuffer(socketBuffer)
		}
		return ctx
	}
	srv.Start()
	t.Cleanup(srv.Close)
	dialer := &net.Dialer{}
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetReadBuffer(socketBuffer)
			}
			return c, err
		},
	}}
	t.Cleanup(hc.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(context.Background(), streamTimeout)
	t.Cleanup(cancel)
	target := srv.URL + wire.PathStream + "?" + wire.StreamSessionParam + "=laptop"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tb.token(t, "alice"))
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stream: status %d", resp.StatusCode)
	}

	// The backlog ends with the caught-up event; tail holds the end of what
	// was read, enough to find it across two reads.
	end := []byte("event: " + wire.EventCaughtUp + "\n")
	var (
		total int
		tail  []byte
		buf   = make([]byte, 256<<10)
		// owed is the pause that keeps to the rate for what was read and
		// not paused for yet.
		owed time.Duration
	)
	for !bytes.Contains(tail, end) {
		n, err := resp.Body.Read(buf)
		total += n
		tail = append(tail, buf[:n]...)
		if len(tail) > 2*len(end) {
			tail = tail[len(tail)-2*len(end):]
		}
		if err != nil {
			t.Fatalf("the stream ended after %d of %d bytes: %v\n%s", total, size, err, tb.log.String())
		}
		// Every read is paid for, so the record takes its time from its
		// first byte, however long the broker needed before it wrote one.
		// A pause that lasted longer than asked is taken off the next ones:
		// the record must not take much longer than crossing either, on a
		// system with a coarse clock or with small reads.
		owed += time.Duration(int64(crossing) * int64(n) / size)
		if owed >= 10*time.Millisecond {
			began := time.Now()
			time.Sleep(owed)
			owed -= time.Since(began)
		}
	}
	if total < size {
		t.Errorf("the client read %d bytes, want the record of %d", total, size)
	}
	if strings.Contains(tb.log.String(), errStreamWrite.Error()) {
		t.Errorf("a write of the stream failed:\n%s", tb.log.String())
	}
}

// TestStream_Shutdown: a shutdown ends every stream, and no stream starts
// afterwards.
func TestStream_Shutdown(t *testing.T) {
	tb := twoPeers(t)
	alice := tb.attachAs(t, "alice", "laptop")
	alice.backlog(t)
	bob := tb.attachAs(t, "bob", "desk")
	bob.backlog(t)
	tb.wantAttached(t, "alice/laptop", "bob/desk")

	tb.svc.Shutdown()
	// The streams end without a closing event.
	alice.ended(t)
	bob.ended(t)
	tb.wantAttached(t)

	r := tb.streamError(t, tb.token(t, "alice"), "laptop")
	if apiErr := errorOf(t, r, wire.CodeInternal); !strings.Contains(apiErr.Message, "shutting down") {
		t.Errorf("message = %q", apiErr.Message)
	}
	tb.wantAttached(t)
	// Everything else works until the store is closed, and a second
	// shutdown is harmless.
	tb.sendDirect(t, "bob", "desk", "alice/laptop", "after the shutdown")
	if got := tb.unread(t, "alice", "laptop"); len(got) != 1 {
		t.Errorf("unread = %v, want the one message", got)
	}
	tb.svc.Shutdown()
	if !strings.Contains(tb.log.String(), "reason=shutdown") {
		t.Errorf("the log does not say why the streams closed:\n%s", tb.log.String())
	}
}

// TestStream_ConcurrentSenders: with several peers posting to a topic at
// once, a reader gets every seq exactly once and in order.
func TestStream_ConcurrentSenders(t *testing.T) {
	const (
		senders   = 4
		perSender = 25
		total     = senders * perSender
	)
	tb := twoPeers(t, withConfig(func(c *Config) { c.RateLimit = -1 }))
	tb.mustSubscribe(t, "bob", "desk", "notes", "")
	for i := range senders {
		tb.ensureSession(t, "alice", fmt.Sprintf("sender-%d", i))
	}
	s := tb.attachAs(t, "bob", "desk")
	s.backlog(t)

	errs := make(chan error, total)
	for i := range senders {
		go func() {
			for n := range perSender {
				_, err := tb.svc.Send(Caller{Login: "alice"}, wire.SendRequest{
					Session: fmt.Sprintf("sender-%d", i),
					Message: &wire.SendMessage{Kind: wire.KindTopic, To: "notes", Body: textBody(fmt.Sprint(n))},
				}, sigBinding{})
				errs <- err
			}
		}()
	}
	got := s.messages(t, total)
	for range total {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatalf("Send: %v", err)
			}
		case <-time.After(requestTimeout):
			t.Fatal("a send did not return")
		}
	}
	seen := make(map[string]bool, total)
	for i, msg := range got {
		if msg.Seq != int64(i+1) {
			t.Fatalf("record %d has seq %d: the stream is out of order or skipped one", i, msg.Seq)
		}
		if seen[msg.ID] {
			t.Fatalf("record %s arrived twice", msg.ID)
		}
		seen[msg.ID] = true
	}
	// Nothing follows the hundred records but what is sent next.
	last := tb.sendDirect(t, "alice", "sender-0", "bob/desk", "the end")
	if msg := s.message(t); msg.ID != last.ID {
		t.Errorf("record behind the last seq = %+v, want %s", msg, last.ID)
	}
}

// TestStream_LargestPayload: a payload of exactly the size limit, made of
// characters an HTML-safe encoder would blow up six times, arrives byte for
// byte and not escaped.
func TestStream_LargestPayload(t *testing.T) {
	tb := twoPeers(t)
	limit := tb.svc.cfg.MaxMessageBytes
	if limit != wire.DefaultMaxMessageBytes {
		t.Fatalf("the limit is %d, want the default", limit)
	}
	build := func(text string) string {
		body, err := json.Marshal(text)
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		// Marshal escapes "<"; the payload carries it raw.
		body = bytes.ReplaceAll(body, []byte(`\u003c`), []byte("<"))
		return payloadText(t, wire.Payload{
			ID: "largest-payload-0001", From: "bob/desk", To: "alice/laptop", Kind: wire.KindDirect, Body: body,
		})
	}
	payload := build(strings.Repeat("<", limit-len(build(""))))
	if len(payload) != limit {
		t.Fatalf("the payload is %d bytes, want %d", len(payload), limit)
	}

	s := tb.attachAs(t, "alice", "laptop")
	s.backlog(t)
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "bob", "desk", payload, sign(t, payload)))
	ev := s.expect(t, wire.EventMessage)
	if msg := decodeRecord(t, ev.data); msg.ID != sent.ID || msg.Payload != payload {
		t.Errorf("the record does not carry the payload byte for byte (%d bytes, want %d)", len(msg.Payload), limit)
	}
	// One line, within what a client has to accept, and close to the size
	// of the payload itself.
	if len(ev.data) > limit+limit/8 || len(ev.data) > wire.BodyLimit(limit) {
		t.Errorf("the data line is %d bytes for a payload of %d", len(ev.data), limit)
	}
	if strings.Contains(ev.data, `\u003c`) {
		t.Error("the data line escapes <")
	}

	// The same record comes back as a backlog.
	again := tb.attachAs(t, "alice", "laptop")
	if backlog := again.backlog(t); len(backlog) != 1 || backlog[0].Payload != payload {
		t.Errorf("the backlog does not carry the payload byte for byte")
	}
}

// TestStream_StoreFailure: a failure of the broker itself ends the stream
// with an error that says nothing about it.
func TestStream_StoreFailure(t *testing.T) {
	tests := []struct {
		name string
		opts []brokerOption
		// after makes the stream look at the store, which is closed.
		after func(tb *testBroker)
	}{
		{"on a keep-alive", []brokerOption{withKeepAlive(shortKeepAlive)}, func(*testBroker) {}},
		{"on a wake-up", nil, func(tb *testBroker) {
			tb.svc.hub.wake(store.SessionKey{Login: "alice", Name: "laptop"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := twoPeers(t, tt.opts...)
			s := tb.attachAs(t, "alice", "laptop")
			s.backlog(t)
			if err := tb.store.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			tt.after(tb)
			if apiErr := s.errorEvent(t, wire.CodeInternal); apiErr.Message != "internal error" {
				t.Errorf("message = %q", apiErr.Message)
			}
			if !strings.Contains(tb.log.String(), "stream failed") {
				t.Errorf("the log does not hold the failure:\n%s", tb.log.String())
			}
		})
	}
}

// pausedBacklog returns the option that makes the first stream of a broker
// stop when it has read the first page of its backlog and not written it
// yet, the channel that says that it stopped, and the function that lets it
// go on.
func pausedBacklog() (opt brokerOption, paused <-chan struct{}, release func()) {
	stopped := make(chan struct{})
	gate := make(chan struct{})
	var once atomic.Bool
	opt = withStreamHooks(streamHooks{
		backlogRead: func(store.SessionKey) {
			if once.CompareAndSwap(false, true) {
				close(stopped)
				// A test that fails before it releases the gate must not
				// leave the stream blocked for good.
				select {
				case <-gate:
				case <-time.After(streamTimeout):
				}
			}
		},
	})
	return opt, stopped, func() { close(gate) }
}

// waitPaused waits for a stream to stop in its backlog.
func waitPaused(t *testing.T, paused <-chan struct{}) {
	t.Helper()
	select {
	case <-paused:
	case <-time.After(streamTimeout):
		t.Fatal("the stream did not read its backlog")
	}
}

// TestStream_KeepAliveDuringBacklog: a backlog of many pages does not put
// the keep-alive off. A token that is revoked while the backlog is on its
// way ends the stream between two pages.
func TestStream_KeepAliveDuringBacklog(t *testing.T) {
	const records = 2*streamPageSize + 5
	opt, paused, release := pausedBacklog()
	tb := twoPeers(t, opt, withoutAudit(), withKeepAlive(shortKeepAlive))
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	tb.appendMessages(t, topicLog("notes"), "bob/desk", records)
	token, _, err := tb.svc.IssueToken("alice", labelLogin)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	s := tb.attach(t, token, "laptop")
	s.expect(t, wire.EventHello)
	waitPaused(t, paused)
	if _, err := tb.store.RevokeToken(identity.HashToken(token)); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	// The keep-alive is due once its interval has passed on the wall clock,
	// which nothing but time brings about.
	<-time.After(5 * shortKeepAlive)
	release()

	// The page that was read goes out, then the keep-alive finds the token
	// revoked: the pages behind it are not sent.
	sent := 0
	for {
		ev := s.nextEvent(t)
		if ev.name != wire.EventMessage {
			if ev.name != wire.EventError || !strings.Contains(ev.data, wire.CodeUnauthorized) {
				t.Fatalf("event = %q with data %.200s, want the unauthorized error", ev.name, ev.data)
			}
			break
		}
		sent++
	}
	if sent != streamPageSize {
		t.Errorf("%d records went out, want the one page of %d", sent, streamPageSize)
	}
	s.ended(t)
	tb.wantAttached(t)
}

// TestStream_ReplacedDuringBacklog: a stream that is replaced while its
// backlog is on its way stops there and leaves the records to its successor.
func TestStream_ReplacedDuringBacklog(t *testing.T) {
	opt, paused, release := pausedBacklog()
	tb := twoPeers(t, opt)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	ids := tb.appendMessages(t, topicLog("notes"), "bob/desk", 3)

	first := tb.attachAs(t, "alice", "laptop")
	first.expect(t, wire.EventHello)
	waitPaused(t, paused)
	second := tb.attachAs(t, "alice", "laptop")
	if got := idsOf(second.backlog(t)); !slices.Equal(got, ids) {
		t.Errorf("backlog of the second stream = %v, want %v", got, ids)
	}
	release()
	first.expect(t, wire.EventReplaced)
	first.ended(t)
	tb.wantAttached(t, "alice/laptop")
}

// hubWithSessions returns the hub of a broker with three sessions, of which
// alice/laptop reads the topic notes, and the log id of that topic.
func hubWithSessions(t *testing.T) (tb *testBroker, notes int64) {
	t.Helper()
	tb = twoPeers(t)
	tb.ensureSession(t, "alice", "desk")
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	l, err := tb.store.GetLog(topicLog("notes"))
	if err != nil {
		t.Fatalf("GetLog: %v", err)
	}
	return tb, l.ID
}

func TestHub_AttachDetach(t *testing.T) {
	h := newHub(nil, nil)
	laptop := store.SessionKey{Login: "alice", Name: "laptop"}
	desk := store.SessionKey{Login: "alice", Name: "desk"}
	if h.attached(laptop) || !h.idle() {
		t.Fatal("a new hub holds a stream")
	}

	first, err := h.attach(laptop)
	if err != nil || !h.attached(laptop) || h.attached(desk) || h.idle() {
		t.Fatalf("attach: err %v, attached %v", err, h.attached(laptop))
	}
	second, err := h.attach(laptop)
	if err != nil || h.size() != 1 {
		t.Fatalf("second attach: err %v, %d streams", err, h.size())
	}
	select {
	case <-first.done:
		if first.end.event != wire.EventReplaced || first.end.err != nil {
			t.Errorf("ending of the first stream = %+v, want replaced", first.end)
		}
	default:
		t.Fatal("the first stream was not ended")
	}
	select {
	case <-second.done:
		t.Fatal("the second stream was ended")
	default:
	}

	// The handler of the replaced stream leaves; the hub keeps the second.
	h.detach(first)
	if !h.attached(laptop) {
		t.Error("detaching a replaced stream removed the stream that replaced it")
	}
	h.detach(second)
	h.detach(second)
	if h.attached(laptop) || !h.idle() {
		t.Error("the stream is still attached after its detach")
	}

	// Ending a session that has no stream is a no-op.
	h.closeSession(laptop, "", wire.UnknownSession("gone"))
	third, _ := h.attach(laptop)
	other, _ := h.attach(desk)
	h.closeSession(laptop, "", wire.UnknownSession("gone"))
	select {
	case <-third.done:
		if third.end.event != wire.EventError || third.end.err.Code != wire.CodeUnknownSession {
			t.Errorf("ending = %+v, want the error", third.end)
		}
	default:
		t.Fatal("closeSession did not end the stream")
	}
	if h.attached(laptop) || !h.attached(desk) {
		t.Error("closeSession left the stream in the hub or took another one")
	}
	h.detach(third)

	h.shutdown()
	select {
	case <-other.done:
		if other.end != (ending{}) {
			t.Errorf("ending of a shutdown = %+v, want none", other.end)
		}
	default:
		t.Fatal("shutdown did not end the stream")
	}
	if _, err := h.attach(desk); err == nil || !h.idle() {
		t.Error("a hub that was shut down took a stream")
	}
	h.shutdown()
}

func TestHub_Notify(t *testing.T) {
	tb, notes := hubWithSessions(t)
	h := tb.svc.hub
	keys := map[string]store.SessionKey{
		"alice/laptop": {Login: "alice", Name: "laptop"},
		"alice/desk":   {Login: "alice", Name: "desk"},
		"bob/desk":     {Login: "bob", Name: "desk"},
	}
	streams := map[string]*stream{}
	for peer, key := range keys {
		st, err := h.attach(key)
		if err != nil {
			t.Fatalf("attach refused: %v", err)
		}
		streams[peer] = st
	}
	woken := func() []string {
		var peers []string
		for peer, st := range streams {
			if st.woken() {
				peers = append(peers, peer)
			}
		}
		slices.Sort(peers)
		return peers
	}
	all := []string{"alice/desk", "alice/laptop", "bob/desk"}

	tests := []struct {
		name  string
		ref   wire.LogRef
		logID int64
		want  []string
	}{
		{"a topic wakes its subscribers", topicLog("notes"), notes, []string{"alice/laptop"}},
		{"a topic nobody reads wakes nobody", topicLog("elsewhere"), notes + 1000, nil},
		{"an inbox wakes its session", inboxLog("bob/desk"), 0, []string{"bob/desk"}},
		{"the inbox of a session without a stream wakes nobody", inboxLog("bob/phone"), 0, nil},
		{"a malformed inbox name wakes nobody", inboxLog("nobody"), 0, nil},
		{"the broadcast log wakes everybody", broadcastLog, 0, all},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h.notify(tt.ref, tt.logID)
			if got := woken(); !slices.Equal(got, tt.want) {
				t.Errorf("woken = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("a stream holds one wake-up however often it is woken", func(t *testing.T) {
		for range 5 {
			h.notify(broadcastLog, 0)
		}
		if got := woken(); !slices.Equal(got, all) {
			t.Errorf("woken = %v, want %v", got, all)
		}
		if got := woken(); got != nil {
			t.Errorf("woken a second time = %v", got)
		}
	})

	t.Run("a store that cannot name the subscribers wakes everybody", func(t *testing.T) {
		if err := tb.store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		h.notify(topicLog("notes"), notes)
		if got := woken(); !slices.Equal(got, all) {
			t.Errorf("woken = %v, want %v", got, all)
		}
		if !strings.Contains(tb.log.String(), "waking every stream") {
			t.Errorf("the log does not hold the failure:\n%s", tb.log.String())
		}
	})

	t.Run("without a stream the store is not asked", func(t *testing.T) {
		for _, st := range streams {
			h.detach(st)
		}
		before := tb.log.String()
		h.notify(topicLog("notes"), notes)
		if tb.log.String() != before {
			t.Error("notify on an idle hub read the closed store")
		}
	})
}

func TestHub_SubscriptionChanged(t *testing.T) {
	h := newHub(nil, nil)
	laptop := store.SessionKey{Login: "alice", Name: "laptop"}
	// A session without a stream has nothing to reset.
	h.subscriptionChanged(laptop, 7, 3)

	st, _ := h.attach(laptop)
	if got := st.takeResets(); got != nil || st.woken() {
		t.Fatalf("a new stream has resets %v", got)
	}
	h.subscriptionChanged(laptop, 7, 3)
	h.subscriptionChanged(laptop, 9, 0)
	h.subscriptionChanged(laptop, 7, 1)
	h.subscriptionChanged(store.SessionKey{Login: "alice", Name: "desk"}, 7, 5)
	if !st.woken() {
		t.Error("a reset did not wake the stream")
	}
	want := map[int64]int64{7: 1, 9: 0}
	got := st.takeResets()
	if len(got) != len(want) || got[7] != 1 || got[9] != 0 {
		t.Errorf("resets = %v, want %v: the last one per log", got, want)
	}
	if again := st.takeResets(); again != nil {
		t.Errorf("resets taken twice = %v", again)
	}
}

// failingWriter is a response writer whose writes fail, like the one of a
// connection that is gone.
type failingWriter struct {
	header http.Header
}

func (w *failingWriter) Header() http.Header       { return w.header }
func (w *failingWriter) WriteHeader(int)           {}
func (w *failingWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestEventWriter(t *testing.T) {
	t.Run("the format of an event and of a ping", func(t *testing.T) {
		// A recorder has no write deadline to set, which is no failure.
		rec := httptest.NewRecorder()
		out := newEventWriter(rec, time.Second)
		if err := out.event(wire.EventHello, wire.StreamHello{Session: "alice/laptop", ProtocolVersion: "v2", KeepaliveSeconds: 20}); err != nil {
			t.Fatalf("event: %v", err)
		}
		if err := out.ping(); err != nil {
			t.Fatalf("ping: %v", err)
		}
		if err := out.event(wire.EventMessage, map[string]string{"text": "a<b>&c\nd\u2028e"}); err != nil {
			t.Fatalf("event: %v", err)
		}
		want := "event: hello\n" +
			`data: {"session":"alice/laptop","protocol_version":"v2","keepalive_seconds":20}` + "\n\n" +
			": ping\n\n" +
			"event: message\n" +
			`data: {"text":"a<b>&c\nd\u2028e"}` + "\n\n"
		if got := rec.Body.String(); got != want {
			t.Errorf("written =\n%q\nwant\n%q", got, want)
		}
		if !rec.Flushed {
			t.Error("the events were not flushed")
		}
	})

	t.Run("a failed write", func(t *testing.T) {
		out := newEventWriter(&failingWriter{header: http.Header{}}, time.Second)
		for name, err := range map[string]error{
			"event": out.event(wire.EventCaughtUp, wire.Empty{}),
			"ping":  out.ping(),
		} {
			if !errors.Is(err, errStreamWrite) {
				t.Errorf("%s = %v, want errStreamWrite", name, err)
			}
		}
	})

	t.Run("data that cannot be encoded", func(t *testing.T) {
		rec := httptest.NewRecorder()
		out := newEventWriter(rec, time.Second)
		err := out.event(wire.EventMessage, make(chan int))
		if err == nil || errors.Is(err, errStreamWrite) {
			t.Errorf("event = %v, want an error that is no write failure", err)
		}
		// Nothing of the broken event is left for the next one.
		if err := out.ping(); err != nil {
			t.Fatalf("ping: %v", err)
		}
		if got := rec.Body.String(); got != ": ping\n\n" {
			t.Errorf("written = %q", got)
		}
	})

	t.Run("the deadline grows with the size of the event", func(t *testing.T) {
		const timeout = 10 * time.Second
		tests := []struct {
			name string
			send func(out *eventWriter) error
			want time.Duration
		}{
			{"a ping", func(out *eventWriter) error { return out.ping() }, timeout},
			{"a small event", func(out *eventWriter) error { return out.event(wire.EventCaughtUp, wire.Empty{}) }, timeout},
			{"an event of two MiB", func(out *eventWriter) error {
				return out.event(wire.EventMessage, strings.Repeat("x", 2<<20))
			}, 3 * timeout},
		}
		for _, tt := range tests {
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			out := newEventWriter(w, timeout)
			before := time.Now()
			if err := tt.send(out); err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}
			after := time.Now()
			if len(w.write) != 1 || w.written != 1 {
				t.Fatalf("%s: %d write deadlines, %d of them before the first byte, want one that is set before the write",
					tt.name, len(w.write), w.written)
			}
			if got := w.write[0]; got.Before(before.Add(tt.want)) || got.After(after.Add(tt.want)) {
				t.Errorf("%s: deadline = now + %s, want now + %s", tt.name, got.Sub(before), tt.want)
			}
		}
	})

	t.Run("the buffer of a large event is not kept", func(t *testing.T) {
		out := newEventWriter(httptest.NewRecorder(), time.Second)
		if err := out.event(wire.EventMessage, strings.Repeat("x", 4*keptBufferBytes)); err != nil {
			t.Fatalf("event: %v", err)
		}
		if got := out.buf.Cap(); got > keptBufferBytes {
			t.Errorf("the buffer holds %d bytes after a large event", got)
		}
	})
}

// TestStream_SubscribeRacingAttachSendsOnce: a session that attaches its
// stream at the moment it subscribes from the start reads each record of the
// topic once. A stream read that landed between the write of the cursor and
// the reset made the stream read again from a cursor the client's acks had
// moved, and send a record a second time.
func TestStream_SubscribeRacingAttachSendsOnce(t *testing.T) {
	tb := twoPeers(t)
	history := tb.appendMessages(t, topicLog("quiet"), "bob/desk", 3)
	for i := range 25 {
		// the sentinels of the earlier rounds are part of the topic now
		session := fmt.Sprintf("racer%d", i)
		tb.ensureSession(t, "alice", session)
		subscribed := make(chan string, 1)
		go func() {
			tb.mustSubscribe(t, "alice", session, "quiet", "start")
			subscribed <- tb.sendText(t, "bob", "desk", "quiet", "sentinel").ID
		}()
		s := tb.attachAs(t, "alice", session)
		s.expect(t, wire.EventHello)
		var sentinel string
		var got []string
		for sentinel == "" || !slices.Contains(got, sentinel) {
			if sentinel == "" && len(got) > len(history) {
				// the sentinel is behind the history: it is the next id
				// the goroutine reports
				sentinel = <-subscribed
				continue
			}
			ev := s.nextEvent(t)
			if ev.name != wire.EventMessage {
				continue
			}
			msg := decodeRecord(t, ev.data)
			got = append(got, msg.ID)
			tb.mustAck(t, "alice", session, wire.AckEntry{Log: msg.Log, Seq: msg.Seq})
		}
		if !slices.Equal(got[:len(got)-1], history) {
			t.Fatalf("round %d: the stream sent %v, want the history %v once, then the sentinel", i, got, history)
		}
		s.cancel()
		history = append(history, sentinel)
	}
}

// attached reports whether a push sink follows the session.
func (h *hub) attached(key store.SessionKey) bool {
	return h.sink(key) != ""
}
