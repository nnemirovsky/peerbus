package store

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

func testWebhook(login, session, id string) Webhook {
	return Webhook{
		Login: login, Session: session, ID: id, TokenHash: "hash-" + id,
		URLEnc: []byte("url-" + id), SecretEnc: []byte("secret-" + id),
		Format: "github", Header: "X-Peerbus-Signature", Prefix: "sha256=", Encoding: "hex",
	}
}

func mustPutWebhook(t *testing.T, s *Store, w Webhook) Webhook {
	t.Helper()
	got, err := s.PutWebhook(w)
	if err != nil {
		t.Fatalf("PutWebhook(%s/%s): %v", w.Login, w.Session, err)
	}
	return got
}

func mustGetWebhook(t *testing.T, s *Store, login, session string) Webhook {
	t.Helper()
	w, err := s.GetWebhook(SessionKey{login, session})
	if err != nil {
		t.Fatalf("GetWebhook(%s/%s): %v", login, session, err)
	}
	return w
}

func TestPutAndGetWebhook(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")

	in := testWebhook("alice", "laptop", "w1")
	put := mustPutWebhook(t, s, in)
	if !put.Created.Equal(clock.Now()) || !put.Updated.Equal(clock.Now()) {
		t.Errorf("times = %v / %v, want the store clock %v", put.Created, put.Updated, clock.Now())
	}
	for name, got := range map[string]Webhook{
		"by key": mustGetWebhook(t, s, "alice", "laptop"),
		"by id": func() Webhook {
			w, err := s.GetWebhookByID("w1")
			if err != nil {
				t.Fatalf("GetWebhookByID: %v", err)
			}
			return w
		}(),
	} {
		if got.ID != "w1" || got.TokenHash != "hash-w1" || string(got.URLEnc) != "url-w1" ||
			string(got.SecretEnc) != "secret-w1" || got.Format != "github" || got.Header != "X-Peerbus-Signature" ||
			got.Prefix != "sha256=" || got.Encoding != "hex" || got.Failures != 0 || !got.Disabled.IsZero() {
			t.Errorf("%s: webhook = %+v", name, got)
		}
		if got.Key() != (SessionKey{"alice", "laptop"}) {
			t.Errorf("%s: Key = %v", name, got.Key())
		}
	}

	// A second put replaces the row, keeps Created and clears the run.
	clock.Advance(time.Hour)
	if _, _, err := s.RecordWebhookFailure("w1", "timeout"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableWebhook("w1", "timeout"); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	second := testWebhook("alice", "laptop", "w2")
	second.Format = "standard"
	second.Header, second.Prefix, second.Encoding = "", "", ""
	got := mustPutWebhook(t, s, second)
	if got.ID != "w2" || got.Format != "standard" || got.Failures != 0 || got.LastError != "" ||
		!got.Disabled.IsZero() || got.DisabledReason != "" || !got.FirstFailure.IsZero() || !got.LastOK.IsZero() {
		t.Errorf("replaced webhook = %+v, want a clean row", got)
	}
	if !got.Created.Equal(testEpoch) || !got.Updated.Equal(clock.Now()) {
		t.Errorf("Created/Updated = %v / %v, want %v / %v", got.Created, got.Updated, testEpoch, clock.Now())
	}
	if _, err := s.GetWebhookByID("w1"); !errors.Is(err, ErrUnknownWebhook) {
		t.Errorf("the replaced id: err = %v, want ErrUnknownWebhook", err)
	}
	if n := countRows(t, s, "webhooks"); n != 1 {
		t.Errorf("webhooks holds %d rows, want 1", n)
	}
}

func TestWebhookRefusals(t *testing.T) {
	s := openTemp(t)
	if _, err := s.PutWebhook(testWebhook("alice", "nobody", "w1")); !errors.Is(err, ErrUnknownSession) {
		t.Errorf("PutWebhook without a session: err = %v, want ErrUnknownSession", err)
	}
	if _, err := s.GetWebhook(SessionKey{"alice", "laptop"}); !errors.Is(err, ErrUnknownWebhook) {
		t.Errorf("GetWebhook: err = %v, want ErrUnknownWebhook", err)
	}
	if _, err := s.GetWebhookByID("nope"); !errors.Is(err, ErrUnknownWebhook) {
		t.Errorf("GetWebhookByID: err = %v, want ErrUnknownWebhook", err)
	}
	if id, err := s.DeleteWebhook(SessionKey{"alice", "laptop"}); err != nil || id != "" {
		t.Errorf("DeleteWebhook of none = %q, %v; want \"\", nil", id, err)
	}
	// A second row may not reuse an id.
	mustSession(t, s, "alice", "laptop")
	mustSession(t, s, "bob", "desk")
	mustPutWebhook(t, s, testWebhook("alice", "laptop", "w1"))
	if _, err := s.PutWebhook(testWebhook("bob", "desk", "w1")); err == nil {
		t.Error("PutWebhook with an id that is taken: want an error")
	}
}

func TestListAndDeleteWebhooks(t *testing.T) {
	s := openTemp(t)
	if got, err := s.ListWebhooks(); err != nil || len(got) != 0 {
		t.Fatalf("ListWebhooks on none = %v, %v", got, err)
	}
	for _, k := range []SessionKey{{"bob", "desk"}, {"alice", "laptop"}, {"alice", "desk"}} {
		mustSession(t, s, k.Login, k.Name)
		mustPutWebhook(t, s, testWebhook(k.Login, k.Name, "w-"+k.Peer()))
	}
	list, err := s.ListWebhooks()
	if err != nil {
		t.Fatalf("ListWebhooks: %v", err)
	}
	var peers []string
	for _, w := range list {
		peers = append(peers, w.Key().Peer())
	}
	if want := []string{"alice/desk", "alice/laptop", "bob/desk"}; !slices.Equal(peers, want) {
		t.Errorf("ListWebhooks order = %v, want %v", peers, want)
	}

	if id, err := s.DeleteWebhook(SessionKey{"alice", "laptop"}); err != nil || id != "w-alice/laptop" {
		t.Fatalf("DeleteWebhook = %q, %v; want the deleted id w-alice/laptop", id, err)
	}
	if _, err := s.GetWebhook(SessionKey{"alice", "laptop"}); !errors.Is(err, ErrUnknownWebhook) {
		t.Errorf("after delete: err = %v, want ErrUnknownWebhook", err)
	}
	if n := countRows(t, s, "webhooks"); n != 2 {
		t.Errorf("webhooks holds %d rows, want 2", n)
	}
}

func TestRecordWebhookResults(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")
	mustPutWebhook(t, s, testWebhook("alice", "laptop", "w1"))

	t0 := clock.Now()
	fail := func(id, class string, wantFailures int, wantFirst time.Time) {
		t.Helper()
		failures, first, err := s.RecordWebhookFailure(id, class)
		if err != nil || failures != wantFailures || !first.Equal(wantFirst) {
			t.Fatalf("RecordWebhookFailure = %d, %v, %v; want %d, %v", failures, first, err, wantFailures, wantFirst)
		}
	}
	succeed := func(id string) {
		t.Helper()
		if err := s.RecordWebhookSuccess(id); err != nil {
			t.Fatalf("RecordWebhookSuccess: %v", err)
		}
	}

	// The first failure starts the run, later ones keep its start; the run
	// returned is the one stored.
	clock.Advance(time.Minute)
	fail("w1", "status 500", 1, t0.Add(time.Minute))
	clock.Advance(time.Minute)
	fail("w1", "timeout", 2, t0.Add(time.Minute))
	w := mustGetWebhook(t, s, "alice", "laptop")
	if w.Failures != 2 || !w.FirstFailure.Equal(t0.Add(time.Minute)) || w.LastError != "timeout" || !w.LastOK.IsZero() {
		t.Errorf("after two failures: %+v", w)
	}

	// A success clears the run.
	clock.Advance(time.Minute)
	succeed("w1")
	w = mustGetWebhook(t, s, "alice", "laptop")
	if w.Failures != 0 || !w.FirstFailure.IsZero() || w.LastError != "" || !w.LastOK.Equal(t0.Add(3*time.Minute)) {
		t.Errorf("after a success: %+v", w)
	}

	// A new run starts its own first failure.
	clock.Advance(time.Minute)
	fail("w1", "status 502", 1, t0.Add(4*time.Minute))

	// A stale id changes nothing; a failure of one says it is gone.
	before := mustGetWebhook(t, s, "alice", "laptop")
	clock.Advance(time.Minute)
	if _, _, err := s.RecordWebhookFailure("stale", "timeout"); !errors.Is(err, ErrUnknownWebhook) {
		t.Errorf("RecordWebhookFailure of a stale id: err = %v, want ErrUnknownWebhook", err)
	}
	succeed("stale")
	if after := mustGetWebhook(t, s, "alice", "laptop"); !reflect.DeepEqual(after, before) {
		t.Errorf("a stale id changed the row: %+v -> %+v", before, after)
	}
}

func TestDisableWebhook(t *testing.T) {
	s, clock := openClocked(t)
	mustSession(t, s, "alice", "laptop")
	mustPutWebhook(t, s, testWebhook("alice", "laptop", "w1"))

	if ok, err := s.DisableWebhook("stale", "timeout"); err != nil || ok {
		t.Fatalf("DisableWebhook of a stale id = %v, %v; want false, nil", ok, err)
	}
	if w := mustGetWebhook(t, s, "alice", "laptop"); !w.Disabled.IsZero() {
		t.Fatalf("a stale id disabled the webhook: %+v", w)
	}

	clock.Advance(time.Minute)
	at := clock.Now()
	if ok, err := s.DisableWebhook("w1", "status 410"); err != nil || !ok {
		t.Fatalf("DisableWebhook = %v, %v; want true, nil", ok, err)
	}
	// A second disable changes nothing, says so and keeps the first time and
	// reason.
	clock.Advance(time.Hour)
	if ok, err := s.DisableWebhook("w1", "timeout"); err != nil || ok {
		t.Fatalf("second DisableWebhook = %v, %v; want false, nil", ok, err)
	}
	w := mustGetWebhook(t, s, "alice", "laptop")
	if !w.Disabled.Equal(at) || w.DisabledReason != "status 410" {
		t.Errorf("disabled = %v %q, want %v %q", w.Disabled, w.DisabledReason, at, "status 410")
	}

	// Setting it again enables it with a new id; a late disable of the old id lands nowhere.
	mustPutWebhook(t, s, testWebhook("alice", "laptop", "w2"))
	if ok, _ := s.DisableWebhook("w1", "late"); ok {
		t.Error("a late disable of the replaced id reported a row")
	}
	if w := mustGetWebhook(t, s, "alice", "laptop"); !w.Disabled.IsZero() {
		t.Errorf("the new webhook is disabled: %+v", w)
	}
}

func TestWebhookGoesWithItsSession(t *testing.T) {
	setup := func(t *testing.T) (*Store, *fakeClock) {
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "alice", "desk")
		mustSession(t, s, "bob", "desk")
		for _, k := range []SessionKey{{"alice", "laptop"}, {"alice", "desk"}, {"bob", "desk"}} {
			mustPutWebhook(t, s, testWebhook(k.Login, k.Name, "w-"+k.Peer()))
		}
		return s, clock
	}
	only := func(t *testing.T, s *Store, want ...string) {
		t.Helper()
		list, err := s.ListWebhooks()
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, w := range list {
			got = append(got, w.Key().Peer())
		}
		if !slices.Equal(got, want) {
			t.Errorf("webhooks = %v, want %v", got, want)
		}
	}

	t.Run("delete", func(t *testing.T) {
		s, _ := setup(t)
		if err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatal(err)
		}
		only(t, s, "alice/desk", "bob/desk")
	})
	t.Run("hand-over", func(t *testing.T) {
		s, _ := setup(t)
		deleteSessionsOfLogin(t, s, "alice")
		only(t, s, "bob/desk")
	})
	t.Run("expiry", func(t *testing.T) {
		s, clock := setup(t)
		clock.Advance(time.Hour)
		if err := s.TouchSession(SessionKey{"bob", "desk"}); err != nil {
			t.Fatal(err)
		}
		pruned := mustPruneSessions(t, s, clock.Now().Add(-time.Minute))
		if !slices.Equal(pruned, []string{"alice/desk", "alice/laptop"}) {
			t.Fatalf("pruned = %v", pruned)
		}
		only(t, s, "bob/desk")
	})
}

func rewindsOf(t *testing.T, s *Store, login, session string, ref wire.LogRef) int64 {
	t.Helper()
	got, err := s.Rewinds(SessionKey{login, session})
	if err != nil {
		t.Fatalf("Rewinds(%s/%s): %v", login, session, err)
	}
	return got[mustLog(t, s, ref).ID]
}

func TestRewinds(t *testing.T) {
	notes := topicRef("notes")
	subscribe := func(t *testing.T, s *Store, from From) {
		t.Helper()
		mustSubscribe(t, s, "alice", "laptop", "notes", from)
	}

	t.Run("first subscription is no rewind", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
		if n := countRows(t, s, "placements"); n != 1 {
			t.Errorf("placements holds %d rows, want 1", n)
		}
	})
	t.Run("from start again", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 1 {
			t.Errorf("rewinds = %d, want 1", n)
		}
		subscribe(t, s, From{Mode: FromSeq, Seq: 1})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 2 {
			t.Errorf("rewinds after a second rewind = %d, want 2", n)
		}
	})
	t.Run("unsubscribe then subscribe with a backlog", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 2 {
			t.Errorf("rewinds = %d, want 2", n)
		}
	})
	t.Run("a placement at the head changes nothing", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromEnd})
		subscribe(t, s, From{Mode: FromSeq, Seq: 99})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a subscription at the head of an empty topic", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		subscribe(t, s, From{})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a cursor without a row placed below the head", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		// A database older than the table has the cursor and no row.
		if _, err := s.db.Exec(`DELETE FROM placements`); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{Mode: FromStart})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 1 {
			t.Errorf("rewinds = %d, want 1", n)
		}
	})
	t.Run("a cursor without a row placed at the head", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		if _, err := s.db.Exec(`DELETE FROM placements`); err != nil {
			t.Fatal(err)
		}
		subscribe(t, s, From{Mode: FromEnd})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("a kept cursor writes nothing", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{})
		if n := rewindsOf(t, s, "alice", "laptop", notes); n != 0 {
			t.Errorf("rewinds = %d, want 0", n)
		}
	})
	t.Run("inbox and broadcast", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
		mustAppend(t, s, "broadcast-1", "bob/desk", broadcastRef)
		for _, ref := range []wire.LogRef{inboxRef("alice/laptop"), broadcastRef} {
			if n := rewindsOf(t, s, "alice", "laptop", ref); n != 0 {
				t.Errorf("rewinds of %s = %d, want 0", ref.Kind, n)
			}
		}
	})
	t.Run("another session is counted on its own", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "alice", "desk")
		postN(t, s, "bob/desk", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		mustSubscribe(t, s, "alice", "desk", "notes", From{})
		if n := rewindsOf(t, s, "alice", "desk", notes); n != 0 {
			t.Errorf("rewinds of the other session = %d, want 0", n)
		}
	})
	t.Run("rows go with the session", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustSession(t, s, "bob", "desk")
		postN(t, s, "carol/phone", "notes", 3)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		mustSubscribe(t, s, "bob", "desk", "notes", From{})
		if err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Rewinds(SessionKey{"alice", "laptop"})
		if err != nil || len(got) != 0 {
			t.Errorf("Rewinds after the session went = %v, %v", got, err)
		}
		if n := countRows(t, s, "placements"); n != 1 {
			t.Errorf("placements holds %d rows, want only bob's", n)
		}
	})
	t.Run("rows go with the log", func(t *testing.T) {
		s, clock := openClocked(t)
		mustSession(t, s, "alice", "laptop")
		postN(t, s, "bob/desk", "notes", 2)
		subscribe(t, s, From{})
		subscribe(t, s, From{Mode: FromStart})
		if err := s.Unsubscribe(SessionKey{"alice", "laptop"}, notes); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Hour)
		mustPruneMessages(t, s, clock.Now())
		if names := mustPruneTopics(t, s, clock.Now()); !slices.Equal(names, []string{"notes"}) {
			t.Fatalf("PruneTopics = %v", names)
		}
		if n := countRows(t, s, "placements"); n != 0 {
			t.Errorf("placements holds %d rows after the log went, want none", n)
		}
	})
	t.Run("rows go with a removed inbox", func(t *testing.T) {
		s := openTemp(t)
		mustSession(t, s, "alice", "laptop")
		mustAppend(t, s, "direct-1", "bob/desk", inboxRef("alice/laptop"))
		// A rewind of the own inbox.
		if _, _, err := s.Subscribe(SessionKey{"alice", "laptop"}, inboxRef("alice/laptop"), From{Mode: FromStart}, false); err != nil {
			t.Fatal(err)
		}
		if n := rewindsOf(t, s, "alice", "laptop", inboxRef("alice/laptop")); n != 1 {
			t.Fatalf("rewinds of the inbox = %d, want 1", n)
		}
		if err := s.DeleteSession(SessionKey{"alice", "laptop"}); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, s, "placements"); n != 0 {
			t.Errorf("placements holds %d rows, want none", n)
		}
	})
}
