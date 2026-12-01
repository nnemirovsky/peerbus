package store

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// countMessages returns the number of message rows with the given id.
func countMessages(t *testing.T, s *Store, id string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM messages WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatalf("count messages: %v", err)
	}
	return n
}

// logSeqs returns the seqs stored for a log, in order.
func logSeqs(t *testing.T, s *Store, logID int64) []int64 {
	t.Helper()
	rows, err := s.db.Query(`SELECT seq FROM messages WHERE log_id = ? ORDER BY seq ASC`, logID)
	if err != nil {
		t.Fatalf("read seqs: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var seqs []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			t.Fatalf("scan seq: %v", err)
		}
		seqs = append(seqs, seq)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read seqs: %v", err)
	}
	return seqs
}

// TestAppend: seq grows by one per log, independently of other logs, and a
// stored message comes back exactly as it went in.
func TestAppend(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "bob", "desk")

	// A payload is opaque to the store: odd spacing, escapes and unicode
	// must survive byte for byte.
	payload := []byte("{\"protocol_version\":\"v2\" ,\n\t\"body\":{\"text\":\"café <b>&amp;</b> \\u003c \\\"q\\\"\"}}  ")
	signed := MessageRow{
		ID: "topic-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: payload,
		SigAlg: wire.AlgHMAC, SigValue: "9f86d0", SigCheck: wire.SigCheckUnverified, KeyFP: "fp-1",
		// The store sets these three itself.
		LogID: 99, Seq: 99, Received: testEpoch.Add(-time.Hour),
	}
	clock.Advance(time.Minute)
	res, err := s.Append(signed, true)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	notes := mustLog(t, s, topicRef("notes"))
	if want := (AppendResult{LogID: notes.ID, Seq: 1, TopicCreated: true}); res != want {
		t.Fatalf("first append = %+v, want %+v", res, want)
	}
	got, err := s.GetMessage("topic-0001")
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("payload changed in the store:\n got %q\nwant %q", got.Payload, payload)
	}
	got.Payload = nil
	want := MessageRow{
		ID: "topic-0001", Log: topicRef("notes"), LogID: notes.ID, Seq: 1, Sender: "alice/laptop",
		SigAlg: wire.AlgHMAC, SigValue: "9f86d0", SigCheck: wire.SigCheckUnverified, KeyFP: "fp-1",
		Received: testEpoch.Add(time.Minute),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored message = %+v, want %+v", got, want)
	}

	clock.Advance(time.Minute)
	steps := []struct {
		id      string
		ref     wire.LogRef
		wantSeq int64
	}{
		{"topic-0002", topicRef("notes"), 2},
		{"other-0001", topicRef("minutes"), 1},
		{"topic-0003", topicRef("notes"), 3},
		{"direct-0001", inboxRef("bob/desk"), 1},
		{"bcast-0001", broadcastRef, 1},
		{"other-0002", topicRef("minutes"), 2},
		{"direct-0002", inboxRef("bob/desk"), 2},
	}
	for _, step := range steps {
		res := mustAppend(t, s, step.id, "alice/laptop", step.ref)
		if res.Seq != step.wantSeq || res.Duplicate || res.LogID != mustLog(t, s, step.ref).ID {
			t.Fatalf("append %s = %+v, want seq %d in the %s log %q", step.id, res, step.wantSeq, step.ref.Kind, step.ref.Name)
		}
	}

	notes = mustLog(t, s, topicRef("notes"))
	if notes.Head != 3 || !notes.LastActivity.Equal(testEpoch.Add(2*time.Minute)) || !notes.Created.Equal(testEpoch.Add(time.Minute)) {
		t.Fatalf("topic after three posts = %+v, want head 3 and the time of the last post", notes)
	}
	// An unsigned message has no signature and the check value "none".
	plain, err := s.GetMessage("direct-0002")
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if plain.SigAlg != "" || plain.SigValue != "" || plain.SigCheck != wire.SigCheckNone || plain.KeyFP != "" {
		t.Fatalf("unsigned message = %+v, want empty signature fields and sig_check none", plain)
	}
	if plain.Log != inboxRef("bob/desk") || plain.Seq != 2 || plain.Sender != "alice/laptop" {
		t.Fatalf("direct message = %+v", plain)
	}
}

func TestAppendRejects(t *testing.T) {
	s := openTemp(t)
	valid := MessageRow{ID: "topic-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{}`)}
	tests := []struct {
		name string
		edit func(*MessageRow)
	}{
		{"empty id", func(m *MessageRow) { m.ID = "" }},
		{"empty sender", func(m *MessageRow) { m.Sender = "" }},
		{"empty payload", func(m *MessageRow) { m.Payload = nil }},
		{"unknown log kind", func(m *MessageRow) { m.Log.Kind = "queue" }},
		{"no log", func(m *MessageRow) { m.Log = wire.LogRef{} }},
		{"topic without a name", func(m *MessageRow) { m.Log.Name = "" }},
		{"broadcast under another name", func(m *MessageRow) { m.Log = wire.LogRef{Kind: wire.KindBroadcast, Name: "everyone"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := valid
			tc.edit(&row)
			_, err := s.Append(row, true)
			if err == nil {
				t.Fatal("Append: want an error, got nil")
			}
			for _, sentinel := range []error{ErrUnknownLog, ErrIDConflict} {
				if errors.Is(err, sentinel) {
					t.Fatalf("Append: got the sentinel %v for a malformed row", err)
				}
			}
		})
	}
	if topics, err := s.ListTopics(""); err != nil || len(topics) != 0 {
		t.Fatalf("ListTopics = (%v, %v), want nothing created by a refused append", topics, err)
	}
}

// TestAppendDuplicate: an id stored with the same payload bytes is a
// duplicate that writes nothing; the same id with other bytes is a conflict.
func TestAppendDuplicate(t *testing.T) {
	s, clock := openClocked(t)
	row := MessageRow{ID: "topic-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{"n":1}`)}
	first, err := s.Append(row, true)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	mustAppend(t, s, "topic-0002", "alice/laptop", topicRef("notes"))
	before := mustLog(t, s, topicRef("notes"))

	clock.Advance(time.Hour)
	again, err := s.Append(row, true)
	if err != nil {
		t.Fatalf("Append of the same bytes: %v", err)
	}
	if want := (AppendResult{LogID: first.LogID, Seq: first.Seq, Duplicate: true}); again != want {
		t.Fatalf("duplicate append = %+v, want %+v", again, want)
	}

	// A duplicate is recognised by its id and bytes alone. Addressed to a
	// topic that does not exist, it still creates nothing.
	stray := row
	stray.Log = topicRef("minutes")
	if res, err := s.Append(stray, true); err != nil || !res.Duplicate || res.LogID != first.LogID || res.TopicCreated {
		t.Fatalf("duplicate addressed elsewhere = (%+v, %v), want the stored position", res, err)
	}

	tests := []struct {
		name    string
		payload string
	}{
		{"another body", `{"n":2}`},
		{"the same JSON value with other spacing", `{"n": 1}`},
		{"a prefix of the stored bytes", `{"n":1`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conflict := row
			conflict.Payload = []byte(tc.payload)
			// A conflict rolls back the topic it would have created.
			conflict.Log = topicRef("minutes")
			if _, err := s.Append(conflict, true); !errors.Is(err, ErrIDConflict) {
				t.Fatalf("Append: got %v, want ErrIDConflict", err)
			}
		})
	}

	if n := countMessages(t, s, "topic-0001"); n != 1 {
		t.Fatalf("rows for the id = %d, want 1", n)
	}
	if after := mustLog(t, s, topicRef("notes")); after != before {
		t.Fatalf("topic after duplicates = %+v, want it unchanged: %+v", after, before)
	}
	if _, err := s.GetLog(topicRef("minutes")); !errors.Is(err, ErrUnknownLog) {
		t.Fatalf("topic named by refused appends: got %v, want ErrUnknownLog", err)
	}
	stored, err := s.GetMessage("topic-0001")
	if err != nil {
		t.Fatalf("GetMessage: %v", err)
	}
	if string(stored.Payload) != `{"n":1}` || !stored.Received.Equal(testEpoch) {
		t.Fatalf("stored message = %+v, want the first payload and time", stored)
	}
}

// TestAppendDuplicateSignature: the signature is part of what makes a retry
// the same message. The same bytes with another signature, with none, or
// with one where there was none, are an id conflict.
func TestAppendDuplicateSignature(t *testing.T) {
	s := openTemp(t)
	signed := MessageRow{
		ID: "signed-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{"n":1}`),
		SigAlg: "sshsig", SigValue: "AAAA", SigCheck: "verified", KeyFP: "SHA256:x",
	}
	unsigned := MessageRow{ID: "unsigned-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{"n":2}`)}
	for _, row := range []MessageRow{signed, unsigned} {
		if _, err := s.Append(row, true); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}

	again := signed
	again.SigCheck, again.KeyFP = "unverified", ""
	if res, err := s.Append(again, true); err != nil || !res.Duplicate {
		t.Fatalf("same signature = (%+v, %v), want a duplicate", res, err)
	}
	tests := []struct {
		name string
		row  MessageRow
	}{
		{"another value", func() MessageRow { r := signed; r.SigValue = "BBBB"; return r }()},
		{"another algorithm", func() MessageRow { r := signed; r.SigAlg = "hmac-sha256"; return r }()},
		{"no signature", func() MessageRow { r := signed; r.SigAlg, r.SigValue = "", ""; return r }()},
		{"a signature where there was none", func() MessageRow {
			r := unsigned
			r.SigAlg, r.SigValue = "sshsig", "AAAA"
			return r
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Append(tc.row, true); !errors.Is(err, ErrIDConflict) {
				t.Fatalf("Append: got %v, want ErrIDConflict", err)
			}
		})
	}
}

func TestAppendUnknownLog(t *testing.T) {
	s := openTemp(t)
	mustSession(t, s, "bob", "desk")
	if _, _, err := s.EnsureTopic("notes", "bob/desk"); err != nil {
		t.Fatalf("EnsureTopic: %v", err)
	}

	tests := []struct {
		name        string
		ref         wire.LogRef
		createTopic bool
		wantErr     error
	}{
		{"an existing topic", topicRef("notes"), false, nil},
		{"a missing topic without create", topicRef("minutes"), false, ErrUnknownLog},
		{"a missing topic with create", topicRef("agenda"), true, nil},
		{"an existing inbox", inboxRef("bob/desk"), false, nil},
		{"a missing inbox", inboxRef("bob/laptop"), false, ErrUnknownLog},
		{"a missing inbox is never created", inboxRef("carol/desk"), true, ErrUnknownLog},
		{"the broadcast log", broadcastRef, false, nil},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("msg-%04d", i)
			res, err := s.Append(MessageRow{ID: id, Log: tc.ref, Sender: "alice/laptop", Payload: []byte(`{}`)}, tc.createTopic)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Append: got %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if _, err := s.GetLog(tc.ref); !errors.Is(err, ErrUnknownLog) {
					t.Fatalf("the log after a refused append: got %v, want ErrUnknownLog", err)
				}
				if n := countMessages(t, s, id); n != 0 {
					t.Fatalf("rows after a refused append = %d, want 0", n)
				}
				return
			}
			if res.Seq != 1 || res.Duplicate {
				t.Fatalf("Append = %+v, want seq 1", res)
			}
		})
	}
}

// TestAppendCreatesTopic: a topic that comes into being by a post is created
// in the same transaction, with the sender as its creator.
func TestAppendCreatesTopic(t *testing.T) {
	s, clock := openClocked(t)
	first := mustAppend(t, s, "topic-0001", "alice/laptop", topicRef("notes"))
	if !first.TopicCreated {
		t.Fatalf("first post = %+v, want TopicCreated", first)
	}
	clock.Advance(time.Minute)
	second := mustAppend(t, s, "topic-0002", "bob/desk", topicRef("notes"))
	if second.TopicCreated || second.Seq != 2 {
		t.Fatalf("second post = %+v, want seq 2 in the existing topic", second)
	}
	got := mustLog(t, s, topicRef("notes"))
	want := Log{
		ID: first.LogID, Kind: wire.KindTopic, Name: "notes",
		Created: testEpoch, CreatedBy: "alice/laptop", LastActivity: testEpoch.Add(time.Minute), Head: 2,
	}
	if got != want {
		t.Fatalf("topic = %+v, want %+v", got, want)
	}

	// The broadcast log is built in: a post creates it, but not as a topic.
	if res := mustAppend(t, s, "bcast-0001", "alice/laptop", broadcastRef); res.TopicCreated || res.Seq != 1 {
		t.Fatalf("first broadcast = %+v, want seq 1 and no topic created", res)
	}
}

// TestAppendConcurrent: appends from many goroutines to several logs leave
// each log with the seqs 1..n, no gap and no repeat.
func TestAppendConcurrent(t *testing.T) {
	s := openTemp(t)
	const writers, perWriter = 8, 25
	topics := []string{"notes", "minutes", "agenda"}

	var wg sync.WaitGroup
	errs := make(chan error, writers*perWriter)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sender := fmt.Sprintf("alice/s%d", w)
			for i := range perWriter {
				id := fmt.Sprintf("msg-%d-%d", w, i)
				topic := topics[(w+i)%len(topics)]
				_, err := s.Append(MessageRow{ID: id, Log: topicRef(topic), Sender: sender, Payload: []byte(id)}, true)
				if err != nil {
					errs <- fmt.Errorf("append %s: %w", id, err)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	var total int64
	for _, topic := range topics {
		l := mustLog(t, s, topicRef(topic))
		seqs := logSeqs(t, s, l.ID)
		if int64(len(seqs)) != l.Head {
			t.Fatalf("topic %q holds %d messages with head %d", topic, len(seqs), l.Head)
		}
		for i, seq := range seqs {
			if seq != int64(i+1) {
				t.Fatalf("topic %q: seq at position %d is %d, want %d", topic, i, seq, i+1)
			}
		}
		total += l.Head
	}
	if total != writers*perWriter {
		t.Fatalf("messages stored = %d, want %d", total, writers*perWriter)
	}
}

// TestAppendConcurrentSameID: when several appends of one id race, one of
// them writes the row and the rest see a duplicate.
func TestAppendConcurrentSameID(t *testing.T) {
	s := openTemp(t)
	const racers = 16
	row := MessageRow{ID: "topic-0001", Log: topicRef("notes"), Sender: "alice/laptop", Payload: []byte(`{"n":1}`)}

	var wg sync.WaitGroup
	results := make([]AppendResult, racers)
	errs := make([]error, racers)
	start := make(chan struct{})
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i], errs[i] = s.Append(row, true)
		}()
	}
	close(start)
	wg.Wait()

	fresh := 0
	for i := range racers {
		if errs[i] != nil {
			t.Fatalf("racer %d: %v", i, errs[i])
		}
		if results[i].Seq != 1 {
			t.Fatalf("racer %d = %+v, want seq 1", i, results[i])
		}
		if !results[i].Duplicate {
			fresh++
		}
	}
	if fresh != 1 {
		t.Fatalf("%d appends wrote the row, want exactly 1", fresh)
	}
	if n := countMessages(t, s, "topic-0001"); n != 1 {
		t.Fatalf("rows for the id = %d, want 1", n)
	}
	if l := mustLog(t, s, topicRef("notes")); l.Head != 1 {
		t.Fatalf("topic head = %d, want 1", l.Head)
	}
}

func TestGetMessageUnknown(t *testing.T) {
	s := openTemp(t)
	mustAppend(t, s, "topic-0001", "alice/laptop", topicRef("notes"))
	for _, id := range []string{"topic-0002", "TOPIC-0001", ""} {
		if _, err := s.GetMessage(id); !errors.Is(err, ErrUnknownMessage) {
			t.Fatalf("GetMessage(%q): got %v, want ErrUnknownMessage", id, err)
		}
	}
}
