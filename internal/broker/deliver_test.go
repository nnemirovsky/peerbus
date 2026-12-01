package broker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// pull calls pull for a session of a static login and returns the reply.
func (tb *testBroker) pull(t *testing.T, login string, req wire.PullRequest) reply {
	t.Helper()
	return tb.post(t, wire.PathPull, tb.token(t, login), req)
}

// mustPull is pull for a call that has to succeed.
func (tb *testBroker) mustPull(t *testing.T, login string, req wire.PullRequest) wire.PullReply {
	t.Helper()
	return decodeReply[wire.PullReply](t, tb.pull(t, login, req))
}

// unread returns the ids of everything a session of a static login has not
// acked, in the order pull returns it.
func (tb *testBroker) unread(t *testing.T, login, session string) []string {
	t.Helper()
	got := tb.mustPull(t, login, wire.PullRequest{Session: session, Limit: wire.MaxPullLimit})
	if got.More {
		t.Fatalf("more than %d unread records: use a smaller fixture", wire.MaxPullLimit)
	}
	return idsOf(got.Messages)
}

// ackEntries calls ack for a session of a static login and returns the
// reply.
func (tb *testBroker) ackEntries(t *testing.T, login, session string, acks ...wire.AckEntry) reply {
	t.Helper()
	return tb.post(t, wire.PathAck, tb.token(t, login), wire.AckRequest{Session: session, Acks: acks})
}

// mustAck is ackEntries for a call that has to succeed. It returns the
// number of entries the broker applied.
func (tb *testBroker) mustAck(t *testing.T, login, session string, acks ...wire.AckEntry) int {
	t.Helper()
	return decodeReply[wire.AckReply](t, tb.ackEntries(t, login, session, acks...)).Acked
}

// cursor returns the cursor a session has on a log, and whether it reads the
// log at all.
func (tb *testBroker) cursor(t *testing.T, login, session string, ref wire.LogRef) (int64, bool) {
	t.Helper()
	for _, sub := range tb.subscriptions(t, login, session) {
		if sub.Log == ref {
			return sub.Cursor, true
		}
	}
	return 0, false
}

// deliveries returns the deliver events of the audit log.
func (tb *testBroker) deliveries(t *testing.T) []string {
	t.Helper()
	return eventsOf(tb.auditEvents(t), auditDeliver)
}

// deliverEventOf is the audit event of one delivery.
func deliverEventOf(id, to, via string) string {
	return fmt.Sprintf(`{"event":"deliver","id":%q,"to":%q,"via":%q}`, id, to, via)
}

// ackEventOf is the audit event of one ack.
func ackEventOf(session string, ref wire.LogRef, seq int64) string {
	return fmt.Sprintf(`{"event":"ack","session":%q,"log_kind":%q,"log_name":%q,"seq":%d}`,
		session, ref.Kind, ref.Name, seq)
}

// mixedLogs fills the three kinds of log alice/laptop reads with messages of
// bob/desk, plus one of her own in the topic, and returns the ids of bob's
// in the order a pull has to return them: by log, then by seq.
func mixedLogs(t *testing.T, tb *testBroker) []string {
	t.Helper()
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	tb.mustSubscribe(t, "alice", "laptop", "minutes", "")
	byLog := map[wire.LogRef][]string{}
	add := func(ref wire.LogRef, sender string, n int) {
		ids := tb.appendMessages(t, ref, sender, n)
		if sender != "alice/laptop" {
			byLog[ref] = append(byLog[ref], ids...)
		}
	}
	add(topicLog("minutes"), "bob/desk", 1)
	add(broadcastLog, "bob/desk", 1)
	add(topicLog("notes"), "bob/desk", 2)
	add(topicLog("notes"), "alice/laptop", 1)
	add(inboxLog("alice/laptop"), "bob/desk", 2)
	add(topicLog("notes"), "bob/desk", 1)
	add(broadcastLog, "bob/desk", 1)
	// A topic alice does not read, and the inbox of somebody else.
	tb.appendMessages(t, topicLog("elsewhere"), "bob/desk", 2)
	tb.appendMessages(t, inboxLog("bob/desk"), "alice/laptop", 1)

	// The store lists the subscriptions by log id, which is the order of a
	// pull across logs.
	subs, err := tb.store.Subscriptions(store.SessionKey{Login: "alice", Name: "laptop"})
	if err != nil {
		t.Fatalf("Subscriptions: %v", err)
	}
	var want []string
	for _, sub := range subs {
		want = append(want, byLog[sub.Log]...)
	}
	if len(want) != 8 {
		t.Fatalf("the fixture holds %d records for alice, want 8", len(want))
	}
	return want
}

// TestPull: a pull returns the unread records of every log the session
// reads, by log and then by seq, without the session's own messages, and
// moves no cursor.
func TestPull(t *testing.T) {
	tb := twoPeers(t)
	want := mixedLogs(t, tb)

	got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})
	if got.More {
		t.Error("more = true, want everything in one reply")
	}
	if ids := idsOf(got.Messages); !slices.Equal(ids, want) {
		t.Fatalf("pull =\n%v\nwant\n%v", ids, want)
	}
	seqs := map[wire.LogRef][]int64{}
	for _, msg := range got.Messages {
		seqs[msg.Log] = append(seqs[msg.Log], msg.Seq)
		// A pulled record is the record message/get returns.
		if single := decodeReply[wire.Message](t, tb.getMessage(t, "alice", msg.ID)); !reflect.DeepEqual(single, msg) {
			t.Errorf("pulled record = %+v, message/get = %+v", msg, single)
		}
		if msg.Attestation.From != "bob/desk" {
			t.Errorf("record %s is from %q, want only what bob sent", msg.ID, msg.Attestation.From)
		}
	}
	wantSeqs := map[wire.LogRef][]int64{
		topicLog("notes"):        {1, 2, 4},
		topicLog("minutes"):      {1},
		inboxLog("alice/laptop"): {1, 2},
		broadcastLog:             {1, 2},
	}
	if !reflect.DeepEqual(seqs, wantSeqs) {
		t.Errorf("seqs by log = %v, want %v", seqs, wantSeqs)
	}

	// Nothing was acked: the same records come back, and every cursor is
	// where it was.
	if again := tb.unread(t, "alice", "laptop"); !slices.Equal(again, want) {
		t.Errorf("a second pull = %v, want the same records", again)
	}
	for _, sub := range tb.subscriptions(t, "alice", "laptop") {
		if sub.Cursor != 0 {
			t.Errorf("cursor on %s %q = %d after pulls, want 0", sub.Log.Kind, sub.Log.Name, sub.Cursor)
		}
	}

	// bob reads his inbox and the broadcast log, where only alice's direct
	// message is not his own.
	if ids := tb.unread(t, "bob", "desk"); len(ids) != 1 {
		t.Errorf("bob's unread = %v, want the one direct message", ids)
	}

	// Every returned record is in the audit log as delivered by a pull.
	var wantAudit []string
	for range 2 {
		for _, id := range want {
			wantAudit = append(wantAudit, deliverEventOf(id, "alice/laptop", "pull"))
		}
	}
	gotAudit := tb.deliveries(t)
	if len(gotAudit) != len(wantAudit)+1 || !slices.Equal(gotAudit[:len(wantAudit)], wantAudit) {
		t.Errorf("deliver events =\n%s\nwant\n%s\nand one for bob",
			strings.Join(gotAudit, "\n"), strings.Join(wantAudit, "\n"))
	}
}

func TestPull_Limit(t *testing.T) {
	tb := twoPeers(t, withoutAudit())
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	ids := tb.appendMessages(t, topicLog("notes"), "bob/desk", wire.MaxPullLimit+7)

	tests := []struct {
		name     string
		limit    int
		want     int
		wantMore bool
	}{
		{"no limit is the default", 0, defaultPullLimit, true},
		{"one", 1, 1, true},
		{"a few", 7, 7, true},
		{"the most", wire.MaxPullLimit, wire.MaxPullLimit, true},
		{"more than the most", wire.MaxPullLimit + 1, wire.MaxPullLimit, true},
		{"far more than the most", 1 << 30, wire.MaxPullLimit, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: tt.limit})
			if len(got.Messages) != tt.want || got.More != tt.wantMore {
				t.Fatalf("%d records, more %v; want %d, more %v", len(got.Messages), got.More, tt.want, tt.wantMore)
			}
			if !slices.Equal(idsOf(got.Messages), ids[:tt.want]) {
				t.Errorf("the records are not the first %d of the log", tt.want)
			}
		})
	}

	t.Run("a negative limit", func(t *testing.T) {
		wantError(t, tb.pull(t, "alice", wire.PullRequest{Session: "laptop", Limit: -1}), wire.CodeBadRequest)
	})

	// Exactly as many as are left is everything, and nothing is not more.
	tb.ack(t, "alice", "laptop", topicLog("notes"), wire.MaxPullLimit+4)
	for _, limit := range []int{3, 4} {
		got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: limit})
		if len(got.Messages) != 3 || got.More {
			t.Errorf("limit %d with 3 left: %d records, more %v", limit, len(got.Messages), got.More)
		}
	}
	got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: 2})
	if len(got.Messages) != 2 || !got.More {
		t.Errorf("limit 2 with 3 left: %d records, more %v", len(got.Messages), got.More)
	}
	tb.ack(t, "alice", "laptop", topicLog("notes"), wire.MaxPullLimit+7)
	empty := tb.pull(t, "alice", wire.PullRequest{Session: "laptop"})
	if got := decodeReply[wire.PullReply](t, empty); len(got.Messages) != 0 || got.More {
		t.Errorf("pull of a read log = %+v", got)
	}
	if body := strings.TrimSpace(string(empty.body)); body != `{"messages":[],"more":false}` {
		t.Errorf("body of an empty pull = %s", body)
	}
}

// appendSized appends n messages of bob/desk to a log, each with a payload of
// size bytes, and returns their ids.
func (tb *testBroker) appendSized(t *testing.T, ref wire.LogRef, n, size int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	payload := bytes.Repeat([]byte("x"), size)
	for range n {
		id := fmt.Sprintf("sized-message-%06d", messageCounter.Add(1))
		if _, err := tb.store.Append(store.MessageRow{ID: id, Log: ref, Sender: "bob/desk", Payload: payload}, true); err != nil {
			t.Fatalf("Append to %s %q: %v", ref.Kind, ref.Name, err)
		}
		ids = append(ids, id)
	}
	return ids
}

// TestPull_ByteBudget: a pull has a byte budget next to its limit. It ends
// before the record that would take its payloads past the budget and says
// that more is left, so the broker never holds a backlog of large records in
// memory, and a client that follows "more" still reads everything once.
func TestPull_ByteBudget(t *testing.T) {
	const size = 1000
	budget := withConfig(func(c *Config) { c.pageBytes = 3*size + size/2 })

	t.Run("the budget ends a page before the limit does", func(t *testing.T) {
		tb := twoPeers(t, withoutAudit(), budget)
		tb.mustSubscribe(t, "alice", "laptop", "notes", "")
		ids := tb.appendSized(t, topicLog("notes"), 8, size)

		for _, limit := range []int{0, 4, 100, wire.MaxPullLimit} {
			got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: limit})
			if !slices.Equal(idsOf(got.Messages), ids[:3]) || !got.More {
				t.Errorf("limit %d: %d records, more %v; want the first 3 and more", limit, len(got.Messages), got.More)
			}
		}
		// A limit below the budget still rules.
		got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: 2})
		if !slices.Equal(idsOf(got.Messages), ids[:2]) || !got.More {
			t.Errorf("limit 2: %d records, more %v; want the first 2 and more", len(got.Messages), got.More)
		}

		// Acking what a page held moves on to the next one.
		tb.ack(t, "alice", "laptop", topicLog("notes"), 3)
		got = tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})
		if !slices.Equal(idsOf(got.Messages), ids[3:6]) || !got.More {
			t.Errorf("second page: %v, more %v; want the next 3 and more", idsOf(got.Messages), got.More)
		}
		tb.ack(t, "alice", "laptop", topicLog("notes"), 6)
		got = tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})
		if !slices.Equal(idsOf(got.Messages), ids[6:]) || got.More {
			t.Errorf("last page: %v, more %v; want the last 2 and no more", idsOf(got.Messages), got.More)
		}
	})

	t.Run("a record larger than the budget comes alone", func(t *testing.T) {
		tb := twoPeers(t, withoutAudit(), budget)
		tb.mustSubscribe(t, "alice", "laptop", "notes", "")
		// By log: the inbox, then the topic.
		small := tb.appendSized(t, inboxLog("alice/laptop"), 1, size)
		large := tb.appendSized(t, topicLog("notes"), 1, 10*size)
		after := tb.appendSized(t, topicLog("notes"), 1, size)
		want := [][]string{small, large, after}

		req := wire.PullRequest{Session: "laptop"}
		for page, ids := range want {
			got := tb.mustPull(t, "alice", req)
			if !slices.Equal(idsOf(got.Messages), ids) || got.More != (page < len(want)-1) {
				t.Fatalf("page %d = %v, more %v; want %v", page, idsOf(got.Messages), got.More, ids)
			}
			for _, msg := range got.Messages {
				req.After = append(req.After, wire.PullFloor{Log: msg.Log, Seq: msg.Seq})
			}
		}
		if record := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", After: req.After[:1]}).Messages[0]; len(record.Payload) != 10*size {
			t.Errorf("the large record came with %d bytes of payload, want all %d", len(record.Payload), 10*size)
		}
	})

	t.Run("paging with floors returns every record once", func(t *testing.T) {
		tb := twoPeers(t, withoutAudit(), budget)
		tb.mustSubscribe(t, "alice", "laptop", "notes", "")
		want := tb.appendSized(t, inboxLog("alice/laptop"), 2, size)
		want = append(want, tb.appendSized(t, broadcastLog, 5, size)...)
		want = append(want, tb.appendSized(t, topicLog("notes"), 4, size)...)

		var got []string
		floors := map[wire.LogRef]int64{}
		pages := 0
		for ; ; pages++ {
			if pages > len(want) {
				t.Fatalf("paging does not end: %d pages for %d records", pages, len(want))
			}
			req := wire.PullRequest{Session: "laptop", Limit: wire.MaxPullLimit}
			for ref, seq := range floors {
				req.After = append(req.After, wire.PullFloor{Log: ref, Seq: seq})
			}
			reply := tb.mustPull(t, "alice", req)
			for _, msg := range reply.Messages {
				got = append(got, msg.ID)
				floors[msg.Log] = msg.Seq
			}
			if !reply.More {
				break
			}
			if len(reply.Messages) == 0 {
				t.Fatal("a page without records says that more are left")
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("paged =\n%v\nwant every record once, in order:\n%v", got, want)
		}
		if pages != 3 {
			t.Errorf("%d records of %d bytes took %d pages with more, want 3", len(want), size, pages)
		}
	})

	t.Run("the option of the service", func(t *testing.T) {
		tb := twoPeers(t, withoutAudit(), withOption(WithPageBytes(2*size)), withOption(WithPageBytes(0)), withOption(WithPageBytes(-1)))
		ids := tb.appendSized(t, inboxLog("alice/laptop"), 3, size)
		got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop"})
		if !slices.Equal(idsOf(got.Messages), ids[:2]) || !got.More {
			t.Errorf("%d records, more %v; want the first 2 and more", len(got.Messages), got.More)
		}
	})

	t.Run("the default budget", func(t *testing.T) {
		tb := twoPeers(t, withoutAudit())
		if tb.svc.cfg.pageBytes != 1<<20 {
			t.Fatalf("the default budget is %d bytes, want 1 MiB", tb.svc.cfg.pageBytes)
		}
		// Five of the largest messages are more than a page.
		ids := tb.appendSized(t, inboxLog("alice/laptop"), 5, wire.DefaultMaxMessageBytes)
		got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: wire.MaxPullLimit})
		if !slices.Equal(idsOf(got.Messages), ids[:4]) || !got.More {
			t.Errorf("%d records, more %v; want the first 4 and more", len(got.Messages), got.More)
		}
	})
}

// TestPull_StalledClient: a reply is written under a deadline, so a client
// that asks for a large reply and does not read it is cut off and the broker
// lets go of the reply.
func TestPull_StalledClient(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The test needs a write that stalls when the client stops reading.
		// Windows takes the whole 32 MiB reply into the buffers of a loopback
		// connection without the client reading a byte, so the write ends in
		// time and there is nothing to cut off. The deadline itself is the
		// same code on every platform.
		t.Skip("a loopback connection on windows buffers the whole reply, so the write never stalls")
	}
	const (
		records = 128
		size    = 256 << 10
	)
	tb := twoPeers(t, withoutAudit(), withConfig(func(c *Config) {
		// The deadline grows with the reply: 33 times this for 32 MiB.
		c.writeTimeout = 10 * time.Millisecond
		// One page, far more than the buffers between the two ends of a
		// connection hold.
		c.pageBytes = records * size
	}))
	tb.appendSized(t, inboxLog("alice/laptop"), records, size)

	// The handler of the request returns when the reply is out or given up.
	handler := tb.svc.Handler()
	returned := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(returned)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	// The client takes the header of the reply and then reads nothing.
	req, err := http.NewRequest(http.MethodPost, srv.URL+wire.PathPull,
		strings.NewReader(fmt.Sprintf(`{"session":"laptop","limit":%d}`, wire.MaxPullLimit)))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for name, value := range authHeader(tb.token(t, "alice")) {
		req.Header.Set(name, value)
	}
	resp, err := tb.streams.Do(req)
	if err != nil {
		t.Fatalf("POST pull: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK || resp.ContentLength < records*size {
		t.Fatalf("status %d with %d bytes announced, want a reply with all %d records", resp.StatusCode, resp.ContentLength, records)
	}
	select {
	case <-returned:
	case <-time.After(streamTimeout):
		t.Fatal("the broker still holds the reply of a client that reads nothing")
	}
	// What the broker had written is all the client ever gets.
	if n, err := io.Copy(io.Discard, resp.Body); err == nil || n >= resp.ContentLength {
		t.Errorf("the client read %d of %d bytes (%v), want a reply that was cut off", n, resp.ContentLength, err)
	}
	if !strings.Contains(tb.log.String(), "reply not written") {
		t.Errorf("the log does not say that the reply was given up:\n%s", tb.log.String())
	}
	// The broker serves the session again.
	if got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", Limit: 1}); len(got.Messages) != 1 || !got.More {
		t.Errorf("pull after the stalled one: %d records, more %v", len(got.Messages), got.More)
	}
}

// TestPull_PagingWithAfter: with the floors of what it has seen a client
// reads everything once, page by page, without acking anything.
func TestPull_PagingWithAfter(t *testing.T) {
	for _, limit := range []int{1, 2, 3, 8, 100} {
		t.Run(fmt.Sprintf("pages of %d", limit), func(t *testing.T) {
			tb := twoPeers(t)
			want := mixedLogs(t, tb)

			var got []string
			floors := map[wire.LogRef]int64{}
			for page := 0; ; page++ {
				if page > len(want) {
					t.Fatalf("paging does not end: %d pages for %d records", page, len(want))
				}
				req := wire.PullRequest{Session: "laptop", Limit: limit}
				for ref, seq := range floors {
					req.After = append(req.After, wire.PullFloor{Log: ref, Seq: seq})
				}
				reply := tb.mustPull(t, "alice", req)
				for _, msg := range reply.Messages {
					got = append(got, msg.ID)
					floors[msg.Log] = msg.Seq
				}
				if !reply.More {
					break
				}
				if len(reply.Messages) == 0 {
					t.Fatal("a page without records says that more are left")
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("paged =\n%v\nwant every record once, in order:\n%v", got, want)
			}
			// The floors moved no cursor: a pull without them starts over.
			if again := tb.unread(t, "alice", "laptop"); !slices.Equal(again, want) {
				t.Errorf("pull after paging = %v, want everything again", again)
			}
			if acks := eventsOf(tb.auditEvents(t), auditAck); len(acks) != 0 {
				t.Errorf("ack events = %v, want none", acks)
			}
		})
	}
}

func TestPull_Floors(t *testing.T) {
	tb := twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	notes := tb.appendMessages(t, topicLog("notes"), "bob/desk", 6)
	direct := tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 2)
	tb.appendMessages(t, topicLog("elsewhere"), "bob/desk", 3)
	tb.ack(t, "alice", "laptop", topicLog("notes"), 2)

	floor := func(ref wire.LogRef, seq int64) wire.PullFloor { return wire.PullFloor{Log: ref, Seq: seq} }
	tests := []struct {
		name  string
		after []wire.PullFloor
		want  []string
	}{
		{"no floor reads from the cursor", nil, slices.Concat(direct, notes[2:])},
		{"a floor above the cursor", []wire.PullFloor{floor(topicLog("notes"), 4)}, slices.Concat(direct, notes[4:])},
		{"a floor below the cursor counts as the cursor", []wire.PullFloor{floor(topicLog("notes"), 1)}, slices.Concat(direct, notes[2:])},
		{"a floor of 0", []wire.PullFloor{floor(topicLog("notes"), 0)}, slices.Concat(direct, notes[2:])},
		{"a floor at the head", []wire.PullFloor{floor(topicLog("notes"), 6)}, direct},
		{"a floor beyond the head", []wire.PullFloor{floor(topicLog("notes"), 99)}, direct},
		{
			"several floors for one log count as the highest",
			[]wire.PullFloor{floor(topicLog("notes"), 5), floor(topicLog("notes"), 3), floor(topicLog("notes"), 4)},
			slices.Concat(direct, notes[5:]),
		},
		{
			"a floor per log",
			[]wire.PullFloor{floor(topicLog("notes"), 5), floor(inboxLog("alice/laptop"), 1), floor(broadcastLog, 0)},
			slices.Concat(direct[1:], notes[5:]),
		},
		{"a floor for a topic that does not exist", []wire.PullFloor{floor(topicLog("nothing"), 1)}, slices.Concat(direct, notes[2:])},
		{"a floor for a topic the session does not read", []wire.PullFloor{floor(topicLog("elsewhere"), 1)}, slices.Concat(direct, notes[2:])},
		{"a floor for the inbox of somebody else", []wire.PullFloor{floor(inboxLog("bob/desk"), 1)}, slices.Concat(direct, notes[2:])},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tb.mustPull(t, "alice", wire.PullRequest{Session: "laptop", After: tt.after})
			if ids := idsOf(got.Messages); !slices.Equal(ids, tt.want) || got.More {
				t.Errorf("pull = %v, more %v; want %v", ids, got.More, tt.want)
			}
		})
	}
	if _, err := tb.store.GetLog(topicLog("nothing")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("a floor created its topic: %v", err)
	}
	if _, reads := tb.cursor(t, "alice", "laptop", topicLog("elsewhere")); reads {
		t.Error("a floor subscribed the session to its topic")
	}

	refused := []struct {
		name  string
		floor wire.PullFloor
		code  string
	}{
		{"a negative seq", floor(topicLog("notes"), -1), wire.CodeBadRequest},
		{"no kind", wire.PullFloor{Log: wire.LogRef{Name: "notes"}}, wire.CodeBadRequest},
		{"an unknown kind", wire.PullFloor{Log: wire.LogRef{Kind: "queue", Name: "notes"}}, wire.CodeBadRequest},
		{"a malformed topic", floor(topicLog("no spaces"), 1), wire.CodeInvalidName},
		{"a topic without a name", floor(topicLog(""), 1), wire.CodeInvalidName},
		{"a malformed peer", floor(inboxLog("alice"), 1), wire.CodeInvalidName},
		{"a peer with an uppercase login", floor(inboxLog("Alice/laptop"), 1), wire.CodeInvalidName},
		{"a broadcast log with another name", wire.PullFloor{Log: wire.LogRef{Kind: wire.KindBroadcast, Name: "all"}}, wire.CodeBadRequest},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			r := tb.pull(t, "alice", wire.PullRequest{Session: "laptop", After: []wire.PullFloor{tt.floor}})
			wantError(t, r, tt.code)
		})
	}
}

// TestAck: an ack moves the cursor of a log the session reads, cumulatively
// and never backwards, and what is acked is not pulled again.
func TestAck(t *testing.T) {
	tb := twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	notes := tb.appendMessages(t, topicLog("notes"), "bob/desk", 5)
	tb.appendMessages(t, inboxLog("alice/laptop"), "bob/desk", 2)
	tb.appendMessages(t, broadcastLog, "bob/desk", 1)
	tb.appendMessages(t, topicLog("elsewhere"), "bob/desk", 3)

	entry := func(ref wire.LogRef, seq int64) wire.AckEntry { return wire.AckEntry{Log: ref, Seq: seq} }
	steps := []struct {
		name       string
		acks       []wire.AckEntry
		wantAcked  int
		wantCursor int64
		wantNotes  []string
	}{
		{"no entry", nil, 0, 0, notes},
		{"a first ack", []wire.AckEntry{entry(topicLog("notes"), 2)}, 1, 2, notes[2:]},
		{"a lower ack does not move the cursor back", []wire.AckEntry{entry(topicLog("notes"), 1)}, 1, 2, notes[2:]},
		{"seq 0", []wire.AckEntry{entry(topicLog("notes"), 0)}, 1, 2, notes[2:]},
		{"the same ack again", []wire.AckEntry{entry(topicLog("notes"), 2)}, 1, 2, notes[2:]},
		{
			"several entries for one log, out of order",
			[]wire.AckEntry{entry(topicLog("notes"), 4), entry(topicLog("notes"), 3)},
			2, 4, notes[4:],
		},
		{"a topic the session does not read", []wire.AckEntry{entry(topicLog("elsewhere"), 1)}, 0, 4, notes[4:]},
		{"beyond the head of such a topic", []wire.AckEntry{entry(topicLog("elsewhere"), 99)}, 0, 4, notes[4:]},
		{"a topic that does not exist", []wire.AckEntry{entry(topicLog("nothing"), 1)}, 0, 4, notes[4:]},
		{"the inbox of somebody else", []wire.AckEntry{entry(inboxLog("bob/desk"), 1)}, 0, 4, notes[4:]},
		{
			"entries the session reads next to one it does not",
			[]wire.AckEntry{entry(topicLog("elsewhere"), 1), entry(topicLog("notes"), 5), entry(broadcastLog, 1)},
			2, 5, nil,
		},
	}
	for _, step := range steps {
		if got := tb.mustAck(t, "alice", "laptop", step.acks...); got != step.wantAcked {
			t.Fatalf("%s: acked = %d, want %d", step.name, got, step.wantAcked)
		}
		if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog("notes")); cursor != step.wantCursor {
			t.Fatalf("%s: cursor = %d, want %d", step.name, cursor, step.wantCursor)
		}
		// What is left of the topic is what lies above the cursor, in order.
		var left []string
		for _, id := range tb.unread(t, "alice", "laptop") {
			if slices.Contains(notes, id) {
				left = append(left, id)
			}
		}
		if !slices.Equal(left, step.wantNotes) {
			t.Fatalf("%s: unread of the topic = %v, want %v", step.name, left, step.wantNotes)
		}
	}

	// An ack created no subscription and moved no cursor of somebody else.
	wantSubs := []wire.Subscription{
		{Log: inboxLog("alice/laptop"), Head: 2, Unread: 2},
		{Log: topicLog("notes"), Cursor: 5, Head: 5},
		{Log: broadcastLog, Cursor: 1, Head: 1},
	}
	if subs := tb.subscriptions(t, "alice", "laptop"); !sameSubscriptions(subs, wantSubs) {
		t.Errorf("subscriptions = %+v, want %+v", subs, wantSubs)
	}
	if cursor, _ := tb.cursor(t, "bob", "desk", inboxLog("bob/desk")); cursor != 0 {
		t.Errorf("cursor of bob's inbox = %d, want 0: alice cannot ack it", cursor)
	}
	if _, err := tb.store.GetLog(topicLog("nothing")); !errors.Is(err, store.ErrUnknownLog) {
		t.Errorf("an ack created its topic: %v", err)
	}

	// Ack, then pull: nothing is left once the inbox is acked as well.
	if got := tb.mustAck(t, "alice", "laptop", entry(inboxLog("alice/laptop"), 2)); got != 1 {
		t.Errorf("acked = %d, want 1", got)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Errorf("unread after acking everything = %v", got)
	}

	// One audit row per entry that counted, none for the others.
	wantAudit := []string{
		ackEventOf("alice/laptop", topicLog("notes"), 2),
		ackEventOf("alice/laptop", topicLog("notes"), 1),
		ackEventOf("alice/laptop", topicLog("notes"), 0),
		ackEventOf("alice/laptop", topicLog("notes"), 2),
		ackEventOf("alice/laptop", topicLog("notes"), 4),
		ackEventOf("alice/laptop", topicLog("notes"), 3),
		ackEventOf("alice/laptop", topicLog("notes"), 5),
		ackEventOf("alice/laptop", broadcastLog, 1),
		ackEventOf("alice/laptop", inboxLog("alice/laptop"), 2),
	}
	if got := eventsOf(tb.auditEvents(t), auditAck); !slices.Equal(got, wantAudit) {
		t.Errorf("ack events =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantAudit, "\n"))
	}
}

func TestAck_Refused(t *testing.T) {
	tb := twoPeers(t)
	tb.mustSubscribe(t, "alice", "laptop", "notes", "")
	tb.appendMessages(t, topicLog("notes"), "bob/desk", 3)

	entry := func(ref wire.LogRef, seq int64) wire.AckEntry { return wire.AckEntry{Log: ref, Seq: seq} }
	tests := []struct {
		name string
		acks []wire.AckEntry
		code string
	}{
		{"beyond the head", []wire.AckEntry{entry(topicLog("notes"), 4)}, wire.CodeBadRequest},
		{"far beyond the head", []wire.AckEntry{entry(topicLog("notes"), 1<<40)}, wire.CodeBadRequest},
		{"beyond the head of the empty inbox", []wire.AckEntry{entry(inboxLog("alice/laptop"), 1)}, wire.CodeBadRequest},
		{"beyond the head of the empty broadcast log", []wire.AckEntry{entry(broadcastLog, 1)}, wire.CodeBadRequest},
		{"a negative seq", []wire.AckEntry{entry(topicLog("notes"), -1)}, wire.CodeBadRequest},
		{"no kind", []wire.AckEntry{{Log: wire.LogRef{Name: "notes"}, Seq: 1}}, wire.CodeBadRequest},
		{"an unknown kind", []wire.AckEntry{{Log: wire.LogRef{Kind: "queue", Name: "notes"}, Seq: 1}}, wire.CodeBadRequest},
		{"a malformed topic", []wire.AckEntry{entry(topicLog("no spaces"), 1)}, wire.CodeInvalidName},
		{"a malformed peer", []wire.AckEntry{entry(inboxLog("alice"), 1)}, wire.CodeInvalidName},
		{"a broadcast log with another name", []wire.AckEntry{{Log: wire.LogRef{Kind: wire.KindBroadcast, Name: "all"}, Seq: 1}}, wire.CodeBadRequest},
		// A malformed entry refuses the request before anything is applied.
		{"a good entry before a malformed one", []wire.AckEntry{entry(topicLog("notes"), 3), entry(topicLog("notes"), -1)}, wire.CodeBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantError(t, tb.ackEntries(t, "alice", "laptop", tt.acks...), tt.code)
			if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog("notes")); cursor != 0 {
				t.Errorf("cursor = %d after a refused ack, want 0", cursor)
			}
		})
	}
	if acks := eventsOf(tb.auditEvents(t), auditAck); len(acks) != 0 {
		t.Errorf("ack events = %v, want none", acks)
	}

	// The message names what is wrong.
	apiErr := errorOf(t, tb.ackEntries(t, "alice", "laptop", entry(topicLog("notes"), 4)), wire.CodeBadRequest)
	for _, part := range []string{"4", "notes", "head"} {
		if !strings.Contains(apiErr.Message, part) {
			t.Errorf("message %q does not hold %q", apiErr.Message, part)
		}
	}

	// A seq beyond the head stops the request there: the entries before it
	// stay applied, the ones behind it are not looked at.
	r := tb.ackEntries(t, "alice", "laptop", entry(topicLog("notes"), 2), entry(topicLog("notes"), 9), entry(topicLog("notes"), 3))
	wantError(t, r, wire.CodeBadRequest)
	if cursor, _ := tb.cursor(t, "alice", "laptop", topicLog("notes")); cursor != 2 {
		t.Errorf("cursor = %d, want 2", cursor)
	}
	wantAudit := []string{ackEventOf("alice/laptop", topicLog("notes"), 2)}
	if got := eventsOf(tb.auditEvents(t), auditAck); !slices.Equal(got, wantAudit) {
		t.Errorf("ack events = %v, want %v", got, wantAudit)
	}
}

// TestPull_NoBroadcastBackfill: a session reads the broadcast log from where
// the log stood when the session was created.
func TestPull_NoBroadcastBackfill(t *testing.T) {
	tb := twoPeers(t)
	broadcast := func(text string) string {
		return decodeReply[wire.SendReply](t, tb.sendMessage(t, "bob", "desk",
			wire.SendMessage{Kind: wire.KindBroadcast, To: wire.BroadcastTo, Body: textBody(text)})).ID
	}
	early := broadcast("before the session")
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{early}) {
		t.Fatalf("unread of the old session = %v, want %s", got, early)
	}

	tb.ensureSession(t, "alice", "late")
	if got := tb.unread(t, "alice", "late"); len(got) != 0 {
		t.Errorf("unread of a new session = %v, want no earlier broadcast", got)
	}
	late := broadcast("after the session")
	if got := tb.unread(t, "alice", "late"); !slices.Equal(got, []string{late}) {
		t.Errorf("unread of the new session = %v, want %s", got, late)
	}
	if got := tb.unread(t, "alice", "laptop"); !slices.Equal(got, []string{early, late}) {
		t.Errorf("unread of the old session = %v, want both", got)
	}
	// The sender never reads its own broadcast.
	if got := tb.unread(t, "bob", "desk"); len(got) != 0 {
		t.Errorf("unread of the sender = %v", got)
	}
}

// TestPull_SessionsOfOneLogin: two sessions of a login have a cursor each.
func TestPull_SessionsOfOneLogin(t *testing.T) {
	tb := twoPeers(t)
	tb.ensureSession(t, "alice", "desk")
	for _, session := range []string{"laptop", "desk"} {
		tb.mustSubscribe(t, "alice", session, "notes", "")
	}
	first := tb.sendText(t, "bob", "desk", "notes", "one")
	second := tb.sendText(t, "bob", "desk", "notes", "two")
	// What one session of the login posts, the other one reads.
	own := tb.sendText(t, "alice", "laptop", "notes", "three")

	if got := tb.mustAck(t, "alice", "laptop", wire.AckEntry{Log: topicLog("notes"), Seq: 2}); got != 1 {
		t.Fatalf("acked = %d", got)
	}
	if got := tb.unread(t, "alice", "laptop"); len(got) != 0 {
		t.Errorf("unread of the session that acked = %v", got)
	}
	want := []string{first.ID, second.ID, own.ID}
	if got := tb.unread(t, "alice", "desk"); !slices.Equal(got, want) {
		t.Errorf("unread of the other session = %v, want %v", got, want)
	}
	if cursor, _ := tb.cursor(t, "alice", "desk", topicLog("notes")); cursor != 0 {
		t.Errorf("cursor of the other session = %d, want 0", cursor)
	}
}

// TestPullAck_KeepSessionAlive: a pull and an ack record that the session is
// in use.
func TestPullAck_KeepSessionAlive(t *testing.T) {
	tb := twoPeers(t)
	calls := map[string]func() reply{
		"pull": func() reply { return tb.pull(t, "alice", wire.PullRequest{Session: "laptop"}) },
		"ack":  func() reply { return tb.ackEntries(t, "alice", "laptop") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			tb.clock.Advance(time.Minute)
			if r := call(); r.status != http.StatusOK {
				t.Fatalf("status = %d: %s", r.status, r.body)
			}
			if seen := tb.lastSeen(t, "alice", "laptop"); !seen.Equal(tb.clock.Now()) {
				t.Errorf("last_seen = %v, want %v", seen, tb.clock.Now())
			}
		})
	}
}

// TestDeliverRoutes checks what the HTTP layer and the session lookup
// enforce on pull and ack.
func TestDeliverRoutes(t *testing.T) {
	tb := twoPeers(t)
	alice := tb.token(t, "alice")
	for _, path := range []string{wire.PathPull, wire.PathAck} {
		t.Run(path, func(t *testing.T) {
			wantError(t, tb.send(t, http.MethodPost, path, jsonHeader(), []byte(`{}`)), wire.CodeUnauthorized)
			wantError(t, tb.send(t, http.MethodPost, path, authHeader("pbt_unknown"), []byte(`{}`)), wire.CodeUnauthorized)
			r := tb.send(t, http.MethodGet, path, authHeader(alice), nil)
			wantError(t, r, wire.CodeMethodNotAllowed)
			if got := r.header.Get("Allow"); got != http.MethodPost {
				t.Errorf("Allow = %q, want POST", got)
			}
			wantError(t, tb.send(t, http.MethodPost, path, authHeader(alice), []byte(`{"no_such_member":1}`)), wire.CodeBadRequest)

			wantError(t, tb.post(t, path, alice, wire.SessionRequest{Session: "Laptop"}), wire.CodeInvalidName)
			wantError(t, tb.post(t, path, alice, wire.SessionRequest{}), wire.CodeInvalidName)
			wantError(t, tb.post(t, path, alice, wire.SessionRequest{Session: "nothing"}), wire.CodeUnknownSession)
			// The session of another login is not there for this caller.
			wantError(t, tb.post(t, path, alice, wire.SessionRequest{Session: "desk"}), wire.CodeUnknownSession)
		})
	}
	if events := tb.auditEvents(t); len(eventsOf(events, auditDeliver))+len(eventsOf(events, auditAck)) != 0 {
		t.Errorf("audit = %v, want no deliver and no ack", events)
	}
}

// TestPullAck_StoreFailure: a store that fails is a failure of the broker,
// not an error of the API.
func TestPullAck_StoreFailure(t *testing.T) {
	tb := twoPeers(t)
	alice := Caller{Login: "alice"}
	if err := tb.store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	calls := map[string]func() error{
		"Pull": func() error {
			_, err := tb.svc.Pull(alice, wire.PullRequest{Session: "laptop"})
			return err
		},
		"Ack": func() error {
			_, err := tb.svc.Ack(alice, wire.AckRequest{Session: "laptop"})
			return err
		},
		// The steps of a pull behind the first one that reads the store.
		"floors": func() error {
			_, err := tb.svc.floors([]wire.PullFloor{{Log: topicLog("notes"), Seq: 1}})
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
	r := tb.pull(t, "alice", wire.PullRequest{Session: "laptop"})
	if apiErr := errorOf(t, r, wire.CodeInternal); apiErr.Message != "internal error" {
		t.Errorf("message = %q", apiErr.Message)
	}
}

func TestCheckLogRef(t *testing.T) {
	tests := []struct {
		name string
		ref  wire.LogRef
		code string
	}{
		{"a topic", topicLog(topicName), ""},
		{"an inbox", inboxLog("alice/laptop"), ""},
		{"the broadcast log", broadcastLog, ""},
		{"the zero reference", wire.LogRef{}, wire.CodeBadRequest},
		{"an unknown kind", wire.LogRef{Kind: "Topic", Name: "notes"}, wire.CodeBadRequest},
		{"a topic named like the broadcast log", topicLog("*"), wire.CodeInvalidName},
		{"an inbox without a session", inboxLog("alice/"), wire.CodeInvalidName},
		{"a broadcast log without a name", wire.LogRef{Kind: wire.KindBroadcast}, wire.CodeBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkLogRef(tt.ref)
			var apiErr *wire.Error
			switch {
			case tt.code == "" && err != nil:
				t.Errorf("checkLogRef = %v, want nil", err)
			case tt.code != "" && (!errors.As(err, &apiErr) || apiErr.Code != tt.code):
				t.Errorf("checkLogRef = %v, want %s", err, tt.code)
			}
		})
	}
}

// TestInvalidNameMessage: the message of an "invalid_name" error names the
// value and the rule, and never the sentinel the validators wrap, wherever in
// the text the validator put it.
func TestInvalidNameMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"a topic", wire.ValidateTopic("no spaces"), `topic "no spaces" must match [A-Za-z0-9][A-Za-z0-9._+/-]{0,199}`},
		{"a peer without a session", wire.ValidatePeer("alice"), `peer name "alice" must match <login>/<session>`},
		{
			"a peer with a bad session", wire.ValidatePeer("alice/"),
			`peer name "alice/": session name "" must match [a-z0-9][a-z0-9._-]{0,62}`,
		},
		{"a peer with an uppercase login", wire.ValidatePeer("Alice/laptop"), `peer name "Alice/laptop": the login part must be lowercase`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("the validator accepted the name")
			}
			got := invalidName(tc.err)
			if got.Code != wire.CodeInvalidName || got.Message != tc.want {
				t.Errorf("invalidName = %s %q, want invalid_name %q", got.Code, got.Message, tc.want)
			}
			if payload := payloadError(tc.err); payload.Message != got.Message {
				t.Errorf("payloadError says %q, invalidName %q", payload.Message, got.Message)
			}
		})
	}
}
