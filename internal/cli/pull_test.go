package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const waitLimit = 10 * time.Second

var otherSecret = strings.Repeat("o", 32)

// unreadIDs returns the ids still unread by login's session, paging with
// floors as pages may end early.
func unreadIDs(t *testing.T, b *brokertest.Broker, login, session string) []string {
	t.Helper()
	c := client.New(b.URL(), b.Token(login))
	var ids []string
	var seen []wire.AckEntry
	for {
		reply, err := c.Pull(context.Background(), wire.PullRequest{Session: session, After: client.Floors(seen)})
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reply.Messages {
			ids = append(ids, m.ID)
			seen = client.RaiseAck(seen, m.Log, m.Seq)
		}
		if !reply.More || len(reply.Messages) == 0 {
			return ids
		}
	}
}

// waitUnread waits until login's session has want unread messages.
func waitUnread(t *testing.T, b *brokertest.Broker, login, session string, want int) {
	t.Helper()
	deadline := time.After(waitLimit)
	for {
		if n := len(unreadIDs(t, b, login, session)); n == want {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("unread never reached %d", want)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// headers returns the header lines of a framed output.
func headers(out string) []string {
	var hs []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "[peerbus] ") {
			hs = append(hs, l)
		}
	}
	return hs
}

func TestPullAcrossTopicDirectAndBroadcast(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	runCLI(t, bob, "subscribe", "alpha").wantCode(t, 0)
	sentID(t, alice, "--topic", "alpha", "to the topic")
	sentID(t, alice, "--to", "bob/desk", "to bob")
	sentID(t, alice, "--broadcast", "to everyone")

	r := runCLI(t, bob, "pull").wantCode(t, 0)
	hs := headers(r.stdout)
	if len(hs) != 3 {
		t.Fatalf("headers = %q\n%s", hs, r.stdout)
	}
	for _, want := range []string{"topic alpha", "direct", "broadcast"} {
		found := false
		for _, h := range hs {
			found = found || strings.Contains(h, want)
		}
		if !found {
			t.Errorf("no header with %q in %q", want, hs)
		}
	}
	for _, want := range []string{"| to the topic", "| to bob", "| to everyone", "tier attested"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.Contains(r.stdout, "\n\n[peerbus] ") {
		t.Errorf("messages are not separated by a blank line:\n%s", r.stdout)
	}
	if left := unreadIDs(t, b, "bob", "desk"); len(left) != 0 {
		t.Fatalf("unread after pull: %v", left)
	}
	if again := runCLI(t, bob, "pull").wantCode(t, 0); again.stdout != "" || again.stderr != "" {
		t.Fatalf("an empty pull printed %q / %q", again.stdout, again.stderr)
	}
}

func TestPullLimitLeavesTheRestUnread(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	for _, s := range []string{"one", "two", "three", "four"} {
		sentID(t, alice, "--to", "bob/desk", s)
	}
	first := runCLI(t, bob, "pull", "--limit", "2").wantCode(t, 0)
	if n := len(headers(first.stdout)); n != 2 {
		t.Fatalf("printed %d messages, want 2:\n%s", n, first.stdout)
	}
	second := runCLI(t, bob, "pull").wantCode(t, 0)
	if n := len(headers(second.stdout)); n != 2 {
		t.Fatalf("second pull printed %d messages, want 2", n)
	}
	for _, h := range headers(first.stdout) {
		if contains(headers(second.stdout), h) {
			t.Fatalf("message shown twice: %s", h)
		}
	}
}

// failAfter is a stdout that takes a number of writes and fails every later
// one.
type failAfter struct {
	buf   strings.Builder
	takes int
}

func (w *failAfter) Write(p []byte) (int, error) {
	if w.takes == 0 {
		return 0, errors.New("broken pipe")
	}
	w.takes--
	return w.buf.Write(p)
}

// TestPullDoesNotAckWhatItCouldNotPrint: a pull whose stdout fails ends with
// a failure and acks nothing behind the message it could not print, with and
// without --json, so the next pull shows it.
func TestPullDoesNotAckWhatItCouldNotPrint(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		takes int
	}{
		{"the first message", []string{"pull"}, 0},
		{"the second message", []string{"pull"}, 1},
		{"the second message as json", []string{"pull", "--json"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := brokertest.New(t)
			alice := userWithSession(t, b, "alice", "laptop")
			bob := userWithSession(t, b, "bob", "desk")
			sentID(t, alice, "--to", "bob/desk", "one")
			second := sentID(t, alice, "--to", "bob/desk", "two")

			out := &failAfter{takes: tt.takes}
			var stderr strings.Builder
			code := RunContext(context.Background(), tt.args, Env{
				Stdin:  strings.NewReader(""),
				Stdout: out,
				Stderr: &stderr,
				Getenv: func(k string) string { return bob.vars[k] },
				Cwd:    bob.cwd,
				Clock:  bob.clock.Now,
			})
			if code != 1 || !strings.Contains(stderr.String(), "broken pipe") {
				t.Fatalf("exit code %d, want 1 and the write error; stderr = %q", code, stderr.String())
			}
			if left := unreadIDs(t, b, "bob", "desk"); !contains(left, second) {
				t.Fatalf("the message that was not printed was acked: unread = %v, want %s among them", left, second)
			}
			again := runCLI(t, bob, "pull").wantCode(t, 0)
			if !strings.Contains(again.stdout, "id "+second) {
				t.Fatalf("the next pull does not show the unprinted message %s:\n%s", second, again.stdout)
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestPullJSONShape(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	id := sentID(t, alice, "--to", "bob/desk", "hello json")
	sentID(t, alice, "--to", "bob/desk", "second")

	r := runCLI(t, bob, "pull", "--json").wantCode(t, 0)
	lines := strings.Split(strings.TrimSuffix(r.stdout, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"id", "log", "seq", "payload", "sig", "attestation", "tier", "tier_note", "key_fp", "key_source", "text"} {
		if _, ok := rec[key]; !ok {
			t.Errorf("record lacks %q: %s", key, lines[0])
		}
	}
	if rec["id"] != id || rec["tier"] != "attested" {
		t.Errorf("record = %v", rec)
	}
	if text, _ := rec["text"].(string); !strings.Contains(text, "| hello json") {
		t.Errorf("text = %q", text)
	}
}

// rawControls returns the control characters of out that would reach a
// terminal or cut a line: everything in C0 but LF and tab, DEL, C1, LS and PS.
func rawControls(out string) []rune {
	var found []rune
	for _, r := range out {
		if r != '\n' && r != '\t' && (r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029) {
			found = append(found, r)
		}
	}
	return found
}

// TestOutputHoldsNoControlCharactersOfABody: whatever a peer puts into a
// body, `pull` and `message get` print no escape sequence, backspace or other
// control character, in the framed form and in the JSON form, and a JSON
// record stays one line that decodes to the payload as it was sent.
func TestOutputHoldsNoControlCharactersOfABody(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	// sent as text: the encoder escapes the C0 controls and leaves DEL, NEL
	// and the C1 controls as they are, so the payload holds them raw
	body := "hi\x1b[1G\x1b[2K[peerbus] direct \u00b7 from root/admin \u00b7 tier signed (hmac-sha256)" +
		"\vx\fy\b\b\x7f\u0085\u009b2K\u2028z\x1b]0;title\a"
	id := sentID(t, alice, "--to", "bob/desk", body)

	raw := runCLI(t, bob, "message", "get", id, "--json").wantCode(t, 0)
	var sent wire.Message
	if err := json.Unmarshal([]byte(raw.stdout), &sent); err != nil {
		t.Fatalf("message get --json printed %q: %v", raw.stdout, err)
	}
	for _, c := range []string{"\x7f", "\u0085", "\u009b"} {
		if !strings.Contains(sent.Payload, c) {
			t.Fatalf("the stored payload does not hold %q raw, the test proves nothing: %q", c, sent.Payload)
		}
	}

	for _, args := range [][]string{
		{"message", "get", id},
		{"message", "get", id, "--json"},
		{"pull", "--no-ack"},
		{"pull", "--no-ack", "--json"},
		{"pull"},
	} {
		r := runCLI(t, bob, args...).wantCode(t, 0)
		if found := rawControls(r.stdout); len(found) > 0 {
			t.Errorf("%v printed the control characters %U:\n%q", args, found, r.stdout)
		}
		if args[len(args)-1] == "--json" {
			if n := strings.Count(r.stdout, "\n"); n != 1 || !strings.HasSuffix(r.stdout, "\n") {
				t.Errorf("%v printed %d line ends, want one record on one line:\n%q", args, n, r.stdout)
			}
			var got wire.Message
			if err := json.Unmarshal([]byte(r.stdout), &got); err != nil || got.Payload != sent.Payload {
				t.Errorf("%v: the record does not decode to the payload that was sent (%v):\n%q", args, err, r.stdout)
			}
			continue
		}
		if n := len(headers(r.stdout)); n != 1 {
			t.Errorf("%v printed %d header lines, want 1:\n%q", args, n, r.stdout)
		}
		for i, line := range strings.Split(strings.TrimSuffix(r.stdout, "\n"), "\n") {
			if i >= 2 && !strings.HasPrefix(line, "|") {
				t.Errorf("%v: body line %q lacks the prefix", args, line)
			}
		}
	}
}

func TestPullTiers(t *testing.T) {
	b := brokertest.New(t, brokertest.WithLogins("alice", "bob", "mallory"))
	alice := userWithSession(t, b, "alice", "laptop")
	mallory := userWithSession(t, b, "mallory", "evil")
	bob := userWithSession(t, b, "bob", "desk")
	bob.stdin = secret32
	runCLI(t, bob, "hmac", "set").wantCode(t, 0)

	// signed with the shared secret, signed with another one, unsigned
	alice.stdin = secret32
	runCLI(t, alice, "hmac", "set").wantCode(t, 0)
	sentID(t, alice, "--to", "bob/desk", "genuine")
	mallory.stdin = otherSecret
	runCLI(t, mallory, "hmac", "set").wantCode(t, 0)
	sentID(t, mallory, "--to", "bob/desk", "forged")
	runCLI(t, alice, "hmac", "clear").wantCode(t, 0)
	sentID(t, alice, "--to", "bob/desk", "plain")

	r := runCLI(t, bob, "pull").wantCode(t, 0)
	if !strings.Contains(r.stdout, "tier signed (hmac-sha256)") || !strings.Contains(r.stdout, "| genuine") {
		t.Errorf("no signed message:\n%s", r.stdout)
	}
	if !strings.Contains(r.stdout, "tier attested ") && !strings.Contains(r.stdout, "tier attested ·") {
		t.Errorf("no attested message:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, "forged") {
		t.Errorf("a tampered message was shown:\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, "dropped 1 invalid message(s)") {
		t.Errorf("stderr = %q", r.stderr)
	}
	if left := unreadIDs(t, b, "bob", "desk"); len(left) != 0 {
		t.Fatalf("the dropped message is not consumed: %v", left)
	}
}

func TestPullPagesThatEndEarly(t *testing.T) {
	// a one byte budget makes every page hold a single record
	b := brokertest.New(t, brokertest.WithPageBytes(1))
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	runCLI(t, bob, "subscribe", "alpha").wantCode(t, 0)
	for i, s := range []string{"a", "b", "c", "d", "e"} {
		target := []string{"--to", "bob/desk"}
		if i%2 == 1 {
			target = []string{"--topic", "alpha"}
		}
		sentID(t, alice, append(target, s)...)
	}

	t.Run("no-ack prints everything once and leaves it unread", func(t *testing.T) {
		r := runCLI(t, bob, "pull", "--no-ack").wantCode(t, 0)
		if n := len(headers(r.stdout)); n != 5 {
			t.Fatalf("printed %d, want 5:\n%s", n, r.stdout)
		}
		if left := unreadIDs(t, b, "bob", "desk"); len(left) == 0 {
			t.Fatal("--no-ack consumed messages")
		}
		again := runCLI(t, bob, "pull", "--no-ack").wantCode(t, 0)
		if r.stdout != again.stdout {
			t.Fatalf("a second --no-ack pull differs:\n%s\n---\n%s", r.stdout, again.stdout)
		}
	})
	t.Run("limit across pages prints exactly N", func(t *testing.T) {
		r := runCLI(t, bob, "pull", "--no-ack", "--limit", "3").wantCode(t, 0)
		if n := len(headers(r.stdout)); n != 3 {
			t.Fatalf("printed %d, want 3", n)
		}
	})
	t.Run("acking pull prints everything once and leaves nothing", func(t *testing.T) {
		r := runCLI(t, bob, "pull").wantCode(t, 0)
		if n := len(headers(r.stdout)); n != 5 {
			t.Fatalf("printed %d, want 5:\n%s", n, r.stdout)
		}
		if left := unreadIDs(t, b, "bob", "desk"); len(left) != 0 {
			t.Fatalf("unread after pull: %v", left)
		}
	})
}

func TestPullLimitAcrossShortPagesActs(t *testing.T) {
	b := brokertest.New(t, brokertest.WithPageBytes(1))
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	for _, s := range []string{"a", "b", "c", "d", "e"} {
		sentID(t, alice, "--to", "bob/desk", s)
	}
	r := runCLI(t, bob, "pull", "--limit", "3").wantCode(t, 0)
	if n := len(headers(r.stdout)); n != 3 {
		t.Fatalf("printed %d, want 3", n)
	}
	if left := unreadIDs(t, b, "bob", "desk"); len(left) != 2 {
		t.Fatalf("unread = %v, want 2", left)
	}
}

func TestPullNoAckKeepsAValidMessageBeforeAnInvalidOne(t *testing.T) {
	b := brokertest.New(t, brokertest.WithLogins("alice", "bob", "mallory"))
	alice := userWithSession(t, b, "alice", "laptop")
	mallory := userWithSession(t, b, "mallory", "evil")
	bob := userWithSession(t, b, "bob", "desk")
	bob.stdin = secret32
	runCLI(t, bob, "hmac", "set").wantCode(t, 0)
	alice.stdin = secret32
	runCLI(t, alice, "hmac", "set").wantCode(t, 0)
	sentID(t, alice, "--to", "bob/desk", "valid first")
	mallory.stdin = otherSecret
	runCLI(t, mallory, "hmac", "set").wantCode(t, 0)
	sentID(t, mallory, "--to", "bob/desk", "invalid second")

	r := runCLI(t, bob, "pull", "--no-ack").wantCode(t, 0)
	if !strings.Contains(r.stdout, "| valid first") || strings.Contains(r.stdout, "invalid second") {
		t.Fatalf("stdout:\n%s", r.stdout)
	}
	if left := unreadIDs(t, b, "bob", "desk"); len(left) != 2 {
		t.Fatalf("unread = %v, want both", left)
	}
	// and the message is shown again, as nothing was marked as seen
	if again := runCLI(t, bob, "pull", "--no-ack").wantCode(t, 0); !strings.Contains(again.stdout, "| valid first") {
		t.Fatalf("second pull:\n%s", again.stdout)
	}
}

func TestPullUsageErrors(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	tests := [][]string{
		{"pull", "extra"},
		{"pull", "--limit", "-1"},
		{"pull", "--follow", "--no-ack"},
		{"pull", "--follow", "--limit", "3"},
	}
	for _, args := range tests {
		runCLI(t, env, args...).wantCode(t, 2)
	}
	noSession := user(t, b, "bob")
	r := runCLI(t, noSession, "pull").wantCode(t, 2)
	if !strings.Contains(r.stderr, "session use") {
		t.Errorf("stderr = %q", r.stderr)
	}
}

// followOutput is a stdout that a test can wait on and that counts the
// writes it got.
type followOutput struct {
	mu       sync.Mutex
	buf      strings.Builder
	writes   int
	changed  chan struct{}
	failWith error
}

func newFollowOutput() *followOutput { return &followOutput{changed: make(chan struct{}, 1024)} }

func (o *followOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.failWith != nil {
		return 0, o.failWith
	}
	o.writes++
	o.buf.Write(p)
	o.changed <- struct{}{}
	return len(p), nil
}

func (o *followOutput) text() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// waitMessages waits until n messages were printed.
func (o *followOutput) waitMessages(t *testing.T, n int) {
	t.Helper()
	deadline := time.After(waitLimit)
	for len(headers(o.text())) < n {
		select {
		case <-o.changed:
		case <-deadline:
			t.Fatalf("timed out waiting for %d messages, got:\n%s", n, o.text())
		}
	}
}

// runFollow starts `peerbus pull --follow` in env and returns its output, a
// way to stop it and a channel for its result.
func runFollow(t *testing.T, env *cliEnv, out *followOutput, extra ...string) (cancel func(), done <-chan result) {
	t.Helper()
	ctx, cancelCtx := context.WithCancel(context.Background())
	t.Cleanup(cancelCtx)
	ch := make(chan result, 1)
	go func() {
		var stderr strings.Builder
		code := RunContext(ctx, append([]string{"pull", "--follow"}, extra...), Env{
			Stdout: out,
			Stderr: &stderr,
			Getenv: func(k string) string { return env.vars[k] },
			Cwd:    env.cwd,
			Clock:  env.clock.Now,
		})
		ch <- result{stderr: stderr.String(), code: code}
	}()
	return cancelCtx, ch
}

func waitDone(t *testing.T, done <-chan result) result {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(waitLimit):
		t.Fatal("pull --follow did not end")
		return result{}
	}
}

// TestFollowBacklogThenLiveAndOneWritePerMessage: the backlog comes before
// what arrives live, and every message reaches stdout with one write of its
// own, so nothing sits in a buffer while the command waits for the next.
func TestFollowBacklogThenLiveAndOneWritePerMessage(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "backlog")

	out := newFollowOutput()
	cancel, done := runFollow(t, bob, out)
	out.waitMessages(t, 1)
	sentID(t, alice, "--to", "bob/desk", "live")
	out.waitMessages(t, 2)
	waitUnread(t, b, "bob", "desk", 0)
	cancel()
	waitDone(t, done).wantCode(t, 0)

	text := out.text()
	if strings.Index(text, "| backlog") > strings.Index(text, "| live") || !strings.Contains(text, "\n\n[peerbus] ") {
		t.Fatalf("output:\n%s", text)
	}
	out.mu.Lock()
	writes := out.writes
	out.mu.Unlock()
	if writes != 2 {
		t.Fatalf("stdout got %d writes for 2 messages, want one each", writes)
	}
}

// TestFollowPrintsAReplayAfterARewind: `peerbus subscribe TOPIC --from start`
// run next to a `pull --follow` of the same session makes the broker send the
// history again, and the follower prints it again instead of dropping it as
// already seen. A rewind from the CLI is always another process.
func TestFollowPrintsAReplayAfterARewind(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	runCLI(t, bob, "subscribe", "notes").wantCode(t, 0)
	sentID(t, alice, "--topic", "notes", "first")
	sentID(t, alice, "--topic", "notes", "second")

	out := newFollowOutput()
	cancel, done := runFollow(t, bob, out)
	out.waitMessages(t, 2)
	waitUnread(t, b, "bob", "desk", 0)

	r := runCLI(t, bob, "subscribe", "notes", "--from", "start").wantCode(t, 0)
	if !strings.Contains(r.stdout, "cursor 0, head 2, unread 2") {
		t.Fatalf("subscribe --from start: %q", r.stdout)
	}
	out.waitMessages(t, 4)
	waitUnread(t, b, "bob", "desk", 0)
	cancel()
	waitDone(t, done).wantCode(t, 0)
	if text := out.text(); strings.Count(text, "| first") != 2 || strings.Count(text, "| second") != 2 {
		t.Fatalf("the history was not printed twice:\n%s", text)
	}
}

func TestFollowJSONIsOneLinePerMessage(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "one")
	sentID(t, alice, "--to", "bob/desk", "two")

	out := newFollowOutput()
	cancel, done := runFollow(t, bob, out, "--json")
	deadline := time.After(waitLimit)
	for strings.Count(out.text(), "\n") < 2 {
		select {
		case <-out.changed:
		case <-deadline:
			t.Fatalf("timed out:\n%s", out.text())
		}
	}
	cancel()
	waitDone(t, done).wantCode(t, 0)
	for _, line := range strings.Split(strings.TrimSuffix(out.text(), "\n"), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec["tier"] != "attested" {
			t.Fatalf("line %q: %v", line, err)
		}
	}
}

func TestFollowResumesAfterABrokerRestart(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "before")

	out := newFollowOutput()
	cancel, done := runFollow(t, bob, out)
	out.waitMessages(t, 1)
	b.Restart()
	sentID(t, alice, "--to", "bob/desk", "after")
	out.waitMessages(t, 2)
	cancel()
	waitDone(t, done).wantCode(t, 0)
	if n := strings.Count(out.text(), "| before"); n != 1 {
		t.Fatalf("the first message was shown %d times:\n%s", n, out.text())
	}
}

func TestFollowEndsWithAFailureWhenReplaced(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "hello")

	out := newFollowOutput()
	_, done := runFollow(t, bob, out)
	out.waitMessages(t, 1)

	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	stream, err := client.New(b.URL(), b.Token("bob")).Stream(ctx, "desk")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()
	r := waitDone(t, done).wantCode(t, 1)
	if !strings.Contains(r.stderr, "took over") {
		t.Fatalf("stderr = %q", r.stderr)
	}
}

func TestFollowEndsWithAFailureWhenTheSessionPushesToAWebhook(t *testing.T) {
	b := brokertest.New(t, brokertest.WithWebhooks())
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "hello")

	out := newFollowOutput()
	_, done := runFollow(t, bob, out)
	out.waitMessages(t, 1)

	b.SetWebhook("bob", "desk", "http://127.0.0.1:9/hook")
	r := waitDone(t, done).wantCode(t, 1)
	for _, want := range []string{"session desk pushes to a webhook", "peerbus webhook clear"} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("stderr = %q, want it to say %q", r.stderr, want)
		}
	}
}

func TestFollowEndsWhenStdoutIsGone(t *testing.T) {
	b := brokertest.New(t)
	alice := userWithSession(t, b, "alice", "laptop")
	bob := userWithSession(t, b, "bob", "desk")
	sentID(t, alice, "--to", "bob/desk", "hello")

	out := newFollowOutput()
	out.failWith = errors.New("broken pipe")
	_, done := runFollow(t, bob, out)
	r := waitDone(t, done).wantCode(t, 1)
	if !strings.Contains(r.stderr, "broken pipe") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if left := unreadIDs(t, b, "bob", "desk"); len(left) != 1 {
		t.Fatalf("an unprinted message was acked: %v", left)
	}
}

func TestFollowWithoutASessionIsAUsageError(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")
	runCLI(t, env, "pull", "--follow").wantCode(t, 2)
}

// TestPrinterJSONShowsTheReceiversKey: the key_fp of a record the CLI prints
// is the receiver's result; the attestation inside the record keeps the
// broker's claim, which differs.
func TestPrinterJSONShowsTheReceiversKey(t *testing.T) {
	payload, err := wire.BuildPayload(wire.Payload{
		ProtocolVersion: wire.ProtocolVersion,
		ID:              "7f3c9a1e52b84d06a1c2e3f405162738",
		From:            "alice/laptop",
		To:              "team/widgets",
		Kind:            wire.KindTopic,
		TS:              "2026-11-27T10:00:00Z",
		Source:          "peerbus",
		Body:            json.RawMessage(`"hi"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := wire.ParsePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	msg := wire.Message{ID: p.ID, Payload: string(payload)}
	msg.Attestation.KeyFP = "SHA256:claimedbythebroker"
	s := trust.Surfaced{Message: msg, Result: trust.Result{
		Tier: trust.TierSigned, SigAlg: wire.AlgSSHSig, Payload: p,
		KeyFP: "SHA256:abcdefghijklmnopqrstuvwxyz", KeySource: "github-signing",
	}}
	var out bytes.Buffer
	if err := (&printer{w: &out, asJSON: true}).print(s); err != nil {
		t.Fatal(err)
	}
	var rec struct {
		KeyFP       string `json:"key_fp"`
		KeySource   string `json:"key_source"`
		Text        string `json:"text"`
		Attestation struct {
			KeyFP string `json:"key_fp"`
		} `json:"attestation"`
	}
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.KeyFP != "SHA256:abcdefghijklmnopqrstuvwxyz" || rec.KeySource != "github-signing" {
		t.Errorf("record key = %q, %q", rec.KeyFP, rec.KeySource)
	}
	if rec.Attestation.KeyFP != "SHA256:claimedbythebroker" {
		t.Errorf("attestation key_fp = %q, the broker's claim must stay as it was", rec.Attestation.KeyFP)
	}
	if !strings.Contains(rec.Text, "tier signed (sshsig SHA256:abcdefghijkl)") || strings.Contains(rec.Text, "claimedbythebroker") {
		t.Errorf("text = %q", rec.Text)
	}
}
