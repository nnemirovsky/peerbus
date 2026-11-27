package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// pushed is one notifications/claude/channel the adapter wrote.
type pushed struct {
	Content string
	Meta    map[string]string
}

// system reports whether the push is a notice of the adapter itself.
func (p pushed) system() bool { return p.Meta[framing.MetaKind] == channel.KindSystem }

// startCC starts a cc adapter for login/session on b and completes the MCP
// handshake.
func startCC(t testing.TB, b *brokertest.Broker, login, session string) *host {
	t.Helper()
	h := startHost(t, newCC, cfgFor(t, b, login, session))
	h.Handshake()
	return h
}

// nextPush waits for the next channel notification.
func (h *host) nextPush() pushed {
	h.t.Helper()
	select {
	case n := <-h.notes:
		if n.Method != channel.PushMethod {
			h.t.Fatalf("notification %q, want %q", n.Method, channel.PushMethod)
		}
		var p pushed
		if err := json.Unmarshal(n.Params, &p); err != nil {
			h.t.Fatalf("decode a push: %v", err)
		}
		return p
	case <-time.After(testTimeout):
		h.t.Fatal("no channel notification arrived")
		return pushed{}
	}
}

// nextMessage waits for the next push that is not a system notice.
func (h *host) nextMessage() pushed {
	h.t.Helper()
	for {
		if p := h.nextPush(); !p.system() {
			return p
		}
	}
}

// nextSystem waits for the next system notice.
func (h *host) nextSystem() pushed {
	h.t.Helper()
	for {
		if p := h.nextPush(); p.system() {
			return p
		}
	}
}

// noMoreNow fails when a push is already queued.
func (h *host) noMoreNow() {
	h.t.Helper()
	select {
	case n := <-h.notes:
		h.t.Fatalf("unexpected notification %s %s", n.Method, n.Params)
	default:
	}
}

// waitCursor waits until the cursor of the session on a log reaches want.
func waitCursor(t testing.TB, b *brokertest.Broker, login, session string, log wire.LogRef, want int64) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for {
		if got := cursorOf(t, b, login, session, log); got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("cursor of %s/%s on %v = %d, want %d", login, session, log, cursorOf(t, b, login, session, log), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitAttached waits until the session shows the given attached state.
func waitAttached(t testing.TB, b *brokertest.Broker, peer string, want bool) {
	t.Helper()
	c := client.New(b.URL(), b.Token("alice"))
	deadline := time.Now().Add(testTimeout)
	for {
		list, err := c.SessionList(context.Background(), wire.SessionListRequest{})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list.Sessions {
			if p.Name == peer && p.Attached == want {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not reach attached=%v", peer, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ensureSession creates a session of login on b.
func ensureSession(t testing.TB, b *brokertest.Broker, login, session string) *client.Client {
	t.Helper()
	c := client.New(b.URL(), b.Token(login))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: session}); err != nil {
		t.Fatal(err)
	}
	return c
}

var (
	broadcastLog = wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}
	metaKeyRe    = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

func inboxLog(peer string) wire.LogRef { return wire.LogRef{Kind: wire.KindDirect, Name: peer} }

// TestCC_AdvertisesChannelCapability: initialize carries the claude/channel
// experimental capability, the tools capability and the instructions.
func TestCC_AdvertisesChannelCapability(t *testing.T) {
	b := brokertest.New(t)
	h := startHost(t, newCC, cfgFor(t, b, "bob", "work"))
	res := h.Initialize()
	var out struct {
		Capabilities struct {
			Experimental map[string]json.RawMessage `json:"experimental"`
			Tools        json.RawMessage            `json:"tools"`
		} `json:"capabilities"`
		Instructions string `json:"instructions"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Capabilities.Experimental["claude/channel"]; !ok {
		t.Errorf("experimental = %v, want claude/channel", out.Capabilities.Experimental)
	}
	if out.Capabilities.Tools == nil {
		t.Error("no tools capability")
	}
	if out.Instructions == "" {
		t.Error("no instructions")
	}
	tools := h.Request("tools/list", map[string]any{})
	if strings.Contains(string(tools.Result), "bus_drain") {
		t.Errorf("tools/list advertises bus_drain: %s", tools.Result)
	}
}

// TestCC_BacklogWaitsForInitialized: a backlog of topic, direct and broadcast
// messages that exists before the adapter starts is pushed exactly once, and
// only after the host sent initialized; nothing is acked before that.
func TestCC_BacklogWaitsForInitialized(t *testing.T) {
	b := brokertest.New(t)
	bobC := ensureSession(t, b, "bob", "work")
	if _, err := bobC.Subscribe(context.Background(), wire.SubscribeRequest{Session: "work", Topic: "t1"}); err != nil {
		t.Fatal(err)
	}
	post(t, b, "alice", "src", "t1", map[string]any{"text": "topic one"})
	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": "direct one"}, nil)
	sendAs(t, b, "alice", "src", wire.KindBroadcast, wire.BroadcastTo, map[string]any{"text": "broadcast one"}, nil)

	h := startHost(t, newCC, cfgFor(t, b, "bob", "work"))
	// the round trip proves Run is serving and has not been told initialized
	if res := h.Initialize(); res.Error != nil {
		t.Fatal(res.Error.Message)
	}
	for _, l := range []wire.LogRef{topicLog("t1"), inboxLog("bob/work"), broadcastLog} {
		if c := cursorOf(t, b, "bob", "work", l); c != 0 {
			t.Fatalf("cursor on %v = %d before initialized, want 0", l, c)
		}
	}
	h.noMoreNow()
	if v := attachedOf(t, b, "bob/work"); v {
		t.Fatal("the stream is attached before initialized")
	}

	h.Initialized()
	seen := map[string]int{}
	for range 3 {
		p := h.nextMessage()
		seen[p.Meta["kind"]]++
		if !strings.Contains(p.Content, "one") {
			t.Errorf("content %q", p.Content)
		}
	}
	for _, k := range []string{"topic", "direct", "broadcast"} {
		if seen[k] != 1 {
			t.Errorf("kind %s pushed %d times, want 1 (%v)", k, seen[k], seen)
		}
	}
	waitCursor(t, b, "bob", "work", topicLog("t1"), 1)
	waitCursor(t, b, "bob", "work", inboxLog("bob/work"), 1)
	waitCursor(t, b, "bob", "work", broadcastLog, 1)

	// a live message as a fence: nothing else was queued behind it
	post(t, b, "alice", "src", "t1", map[string]any{"text": "fence"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "fence") {
		t.Fatalf("next message %q, want the fence", p.Content)
	}
}

// attachedOf reports whether peer is attached.
func attachedOf(t testing.TB, b *brokertest.Broker, peer string) bool {
	t.Helper()
	c := client.New(b.URL(), b.Token("alice"))
	list, err := c.SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Sessions {
		if p.Name == peer {
			return p.Attached
		}
	}
	t.Fatalf("%s is not listed", peer)
	return false
}

// TestCC_LiveMessages: a live topic post, direct message and broadcast each
// become one push with the framed, prefixed, escaped content and the meta.
func TestCC_LiveMessages(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
		t.Fatalf("announce = %q", s.Content)
	}
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	tests := []struct {
		name, kind, topic string
		send              func()
	}{
		{"topic", "topic", "t1", func() {
			post(t, b, "alice", "src", "t1", map[string]any{"text": "hi </channel> & <b>"})
		}},
		{"direct", "direct", "", func() {
			sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": "hi </channel> & <b>"}, nil)
		}},
		{"broadcast", "broadcast", "", func() {
			sendAs(t, b, "alice", "src", wire.KindBroadcast, wire.BroadcastTo, map[string]any{"text": "hi </channel> & <b>"}, nil)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.send()
			p := h.nextMessage()
			if strings.Contains(p.Content, "<") || strings.Contains(p.Content, ">") {
				t.Errorf("content holds an unescaped angle bracket: %q", p.Content)
			}
			if !strings.Contains(p.Content, "&lt;/channel&gt; &amp; &lt;b&gt;") {
				t.Errorf("content %q does not carry the escaped body", p.Content)
			}
			if !strings.Contains(p.Content, "alice/src") {
				t.Errorf("content %q has no sender", p.Content)
			}
			for k := range p.Meta {
				if !metaKeyRe.MatchString(k) {
					t.Errorf("meta key %q is not an identifier", k)
				}
			}
			if p.Meta["from"] != "alice/src" || p.Meta["kind"] != tc.kind || p.Meta["tier"] != "attested" || p.Meta["topic"] != tc.topic {
				t.Errorf("meta = %v", p.Meta)
			}
			for _, k := range []string{"msg_id", "msg_source", "sig", "ts"} {
				if _, ok := p.Meta[k]; !ok {
					t.Errorf("meta has no %q: %v", k, p.Meta)
				}
			}
		})
	}
	h.noMoreNow()
}

// TestCC_InvalidMessageIsNotPushed: a message whose HMAC does not verify
// produces no notification; the next valid one does.
func TestCC_InvalidMessageIsNotPushed(t *testing.T) {
	b := brokertest.New(t)
	h := startHost(t, newCC, withSecret(t, cfgFor(t, b, "bob", "work"), testSecret))
	h.Handshake()
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	forged, err := newSigner(otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	good, err := newSigner(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", map[string]any{"text": "forged"}, forged)
	sendAs(t, b, "alice", "src", wire.KindTopic, "t1", map[string]any{"text": "genuine"}, good)
	p := h.nextMessage()
	if !strings.Contains(p.Content, "genuine") || p.Meta["tier"] != "signed" {
		t.Fatalf("push = %+v, want the genuine signed message", p)
	}
	h.noMoreNow()
	waitCursor(t, b, "bob", "work", topicLog("t1"), 2)
}

// failingWriter fails every write while fail is set.
type failingWriter struct {
	w      io.Writer
	fail   atomic.Bool
	failed atomic.Int64
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.fail.Load() {
		f.failed.Add(1)
		return 0, errors.New("stdout closed by the test")
	}
	return f.w.Write(p)
}

// TestCC_FailedWriteLeavesMessageUnacked: a push whose write failed is not
// acked, so the next adapter on the session receives it, once.
func TestCC_FailedWriteLeavesMessageUnacked(t *testing.T) {
	b := brokertest.New(t)
	fw := &failingWriter{}
	h := startHostWith(t, newCC, cfgFor(t, b, "bob", "work"), func(w io.Writer) io.Writer {
		fw.w = w
		return fw
	})
	h.Handshake()
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	fw.fail.Store(true)
	post(t, b, "alice", "src", "t1", map[string]any{"text": "stuck"})
	deadline := time.Now().Add(testTimeout)
	for fw.failed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the adapter never tried to push")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d after a failed push, want 0", c)
	}
	h.stop()

	next := startCC(t, b, "bob", "work")
	p := next.nextMessage()
	if !strings.Contains(p.Content, "stuck") {
		t.Fatalf("push = %q", p.Content)
	}
	waitCursor(t, b, "bob", "work", topicLog("t1"), 1)
	next.noMoreNow()
}

// TestCC_BrokerRestartDoesNotDuplicate: after the broker restarts the adapter
// attaches again, announces itself again and pushes only what is new.
func TestCC_BrokerRestartDoesNotDuplicate(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	post(t, b, "alice", "src", "t1", map[string]any{"text": "before"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "before") {
		t.Fatalf("push = %q", p.Content)
	}
	waitCursor(t, b, "bob", "work", topicLog("t1"), 1)

	b.Restart()
	if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
		t.Fatalf("announce after the restart = %q", s.Content)
	}
	post(t, b, "alice", "src", "t1", map[string]any{"text": "after"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "after") {
		t.Fatalf("push = %q, want only the new message", p.Content)
	}
	h.noMoreNow()
}

// TestCC_SubscribePushesHistory: subscribing to a quiet topic that has history
// pushes the history.
func TestCC_SubscribePushesHistory(t *testing.T) {
	b := brokertest.New(t)
	post(t, b, "alice", "src", "hist", map[string]any{"text": "old one"})
	post(t, b, "alice", "src", "hist", map[string]any{"text": "old two"})
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "hist"})
	for _, want := range []string{"old one", "old two"} {
		if p := h.nextMessage(); !strings.Contains(p.Content, want) {
			t.Fatalf("push = %q, want %q", p.Content, want)
		}
	}
}

// TestCC_RewindIsPushedAgain: a topic that was pushed and acked is pushed
// again after a rewind, whether the adapter's own bus_subscribe or another
// client of the session asked for it.
func TestCC_RewindIsPushedAgain(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	post(t, b, "alice", "src", "t1", map[string]any{"text": "one"})
	post(t, b, "alice", "src", "t1", map[string]any{"text": "two"})
	h.nextMessage()
	h.nextMessage()
	waitCursor(t, b, "bob", "work", topicLog("t1"), 2)

	rewinds := map[string]func(){
		"own bus_subscribe": func() {
			h.MustCall("bus_subscribe", map[string]any{"topic": "t1", "from": "start"})
		},
		"another client": func() {
			c := client.New(b.URL(), b.Token("bob"))
			if _, err := c.Subscribe(context.Background(), wire.SubscribeRequest{Session: "work", Topic: "t1", From: "start"}); err != nil {
				t.Error(err)
			}
		},
	}
	for _, name := range []string{"own bus_subscribe", "another client"} {
		rewinds[name]()
		for _, want := range []string{"one", "two"} {
			if p := h.nextMessage(); !strings.Contains(p.Content, want) {
				t.Fatalf("%s: push = %q, want %q", name, p.Content, want)
			}
		}
		waitCursor(t, b, "bob", "work", topicLog("t1"), 2)
	}
}

// TestCC_NameRotation: an auto-minted name that is taken is replaced; a
// configured name is never rotated; giving up reports an error.
func TestCC_NameRotation(t *testing.T) {
	setNames := func(names ...string) *int {
		var n int
		old := mintName
		mintName = func() string {
			i := min(n, len(names)-1)
			n++
			return names[i]
		}
		t.Cleanup(func() { mintName = old })
		return &n
	}

	t.Run("rotates on a collision", func(t *testing.T) {
		b := brokertest.New(t)
		ensureSession(t, b, "bob", "taken-one-aaa")
		ensureSession(t, b, "bob", "taken-two-bbb")
		calls := setNames("taken-one-aaa", "taken-two-bbb", "free-name-ccc")
		h := startCC(t, b, "bob", "")
		if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/free-name-ccc") {
			t.Fatalf("announce = %q", s.Content)
		}
		if *calls != 3 {
			t.Errorf("minted %d names, want 3", *calls)
		}
	})

	t.Run("gives up after the rotations", func(t *testing.T) {
		b := brokertest.New(t)
		ensureSession(t, b, "bob", "taken-one-aaa")
		calls := setNames("taken-one-aaa")
		cfg := cfgFor(t, b, "bob", "")
		// a host that is still there: what ends Run is the failed start
		stdin, hold := io.Pipe()
		t.Cleanup(func() { _ = hold.Close() })
		cfg.Stdin, cfg.Stdout = stdin, io.Discard
		mode, err := newCC(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = mode.Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "ensure the session") {
			t.Fatalf("Run = %v, want an error", err)
		}
		if *calls != maxNameRotations+1 {
			t.Errorf("minted %d names, want %d", *calls, maxNameRotations+1)
		}
	})

	t.Run("a configured name is not rotated and may exist", func(t *testing.T) {
		b := brokertest.New(t)
		ensureSession(t, b, "bob", "work")
		calls := setNames("never-used-zzz")
		h := startCC(t, b, "bob", "work")
		if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
			t.Fatalf("announce = %q", s.Content)
		}
		if *calls != 0 {
			t.Errorf("a name was minted although one is configured")
		}
	})
}

// TestCC_SecondAdapterTriggersTakeoverNotice: an adapter on a session that
// another adapter holds takes the stream, and the first one says so and keeps
// serving its tools.
func TestCC_SecondAdapterTriggersTakeoverNotice(t *testing.T) {
	b := brokertest.New(t)
	first := startCC(t, b, "bob", "work")
	first.nextSystem()
	second := startCC(t, b, "bob", "work")
	if s := second.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
		t.Fatalf("announce = %q", s.Content)
	}
	s := first.nextSystem()
	if s.Meta[channel.MetaEvent] != channel.EventReplaced || !strings.Contains(s.Content, "took over") {
		t.Fatalf("notice = %+v, want the takeover notice", s)
	}
	first.MustCall("bus_topics", map[string]any{})
	// the first adapter stays quiet from here on, the second one is live
	post(t, b, "alice", "src", "t9", map[string]any{"text": "x"})
	second.MustCall("bus_subscribe", map[string]any{"topic": "t9"})
	if p := second.nextMessage(); !strings.Contains(p.Content, "x") {
		t.Fatalf("push = %q", p.Content)
	}
	first.noMoreNow()
}

// TestCC_StdinCloseEndsRunAndDetaches: the host closing the pipe ends Run
// with no error and the stream is detached.
func TestCC_StdinCloseEndsRunAndDetaches(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	waitAttached(t, b, "bob/work", true)
	if err := h.closeStdin(); err != nil {
		t.Fatalf("Run returned %v after stdin closed", err)
	}
	waitAttached(t, b, "bob/work", false)
}

// TestCC_ContextEndsRunWithStdinOpen: cancelling the context ends Run although
// the host holds the pipe open, and the stream is detached.
func TestCC_ContextEndsRunWithStdinOpen(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	waitAttached(t, b, "bob/work", true)
	h.cancel()
	select {
	case err := <-h.done:
		h.done <- err
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("Run did not end when its context was cancelled")
	}
	waitAttached(t, b, "bob/work", false)
}

// TestNewCC_RejectsBadConfig: the constructor refuses what the broker would
// only reject later, and accepts an empty session.
func TestNewCC_RejectsBadConfig(t *testing.T) {
	good := Config{Client: client.New("http://broker.example", "t"), Session: "work", Login: "alice"}
	tests := []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"good", func(*Config) {}, true},
		{"no session mints one", func(c *Config) { c.Session = "" }, true},
		{"bad session", func(c *Config) { c.Session = "Bad Name" }, false},
		{"no stored login: the broker is asked", func(c *Config) { c.Login = "" }, true},
		{"bad login", func(c *Config) { c.Login = "a/b" }, false},
		{"no client", func(c *Config) { c.Client = nil }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := good
			tc.edit(&cfg)
			_, err := newCC(cfg)
			if (err == nil) != tc.ok {
				t.Fatalf("newCC error = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// TestCC_DropsDirectMessageForAnotherPeer: a direct record that names another
// peer as its recipient is invalid for this session: nothing is pushed for
// it, it is acked like a consumed one, and what else arrives is pushed.
func TestCC_DropsDirectMessageForAnotherPeer(t *testing.T) {
	b := brokertest.New(t)
	proxy := newReplayProxy(t, b, "bob/work", "carol/desk")
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	h := startHost(t, newCC, cfg)
	h.Handshake()
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	sendAs(t, b, "alice", "src", wire.KindDirect, "bob/work", map[string]any{"text": "for carol only"}, nil)
	deadline := time.Now().Add(testTimeout)
	for !proxy.acked(inboxLog("carol/desk")) {
		if time.Now().After(deadline) {
			t.Fatalf("the record for another peer was never acked; acks seen: %v", proxy.acks())
		}
		time.Sleep(5 * time.Millisecond)
	}
	post(t, b, "alice", "src", "t1", map[string]any{"text": "for everybody"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "for everybody") {
		t.Fatalf("push = %q, want the topic message: the direct one names another peer", p.Content)
	}
	h.noMoreNow()
}

// TestCC_LostAckIsNotPushedTwice: while the ack of a pushed message does not
// get through, the broker sends the message again on every attach. The
// adapter pushes it once all the same, and once the ack gets through nothing
// of it is left.
func TestCC_LostAckIsNotPushedTwice(t *testing.T) {
	b := brokertest.New(t)
	proxy := newBrokenAcks(t, b)
	cfg := cfgFor(t, b, "bob", "work")
	cfg.Client.BaseURL = proxy.srv.URL
	h := startHost(t, newCC, cfg)
	h.Handshake()
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})

	proxy.fail.Store(true)
	post(t, b, "alice", "src", "t1", map[string]any{"text": "once only"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "once only") {
		t.Fatalf("push = %q", p.Content)
	}
	// the failed ack ends the stream; every new attach announces itself and
	// gets the message again, which must not be pushed again
	for range 2 {
		if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
			t.Fatalf("notice = %q, want the announcement of a new attach", s.Content)
		}
	}
	if c := cursorOf(t, b, "bob", "work", topicLog("t1")); c != 0 {
		t.Fatalf("cursor = %d while acks fail, want 0", c)
	}

	proxy.fail.Store(false)
	waitCursor(t, b, "bob", "work", topicLog("t1"), 1)
	post(t, b, "alice", "src", "t1", map[string]any{"text": "fence"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "fence") {
		t.Fatalf("the next message pushed is %q, want the fence: the first one was pushed twice", p.Content)
	}
}

// TestCC_RefusedLoginTellsTheSession: when the broker stops serving the
// adapter for good (the token was revoked), the Claude session is told with
// a notice. Without one it would simply go quiet.
func TestCC_RefusedLoginTellsTheSession(t *testing.T) {
	b := brokertest.New(t,
		brokertest.WithGitHub(identity.Policy{AllowedUsers: []string{"alice", "bob"}}),
		brokertest.WithKeepAlive(20*time.Millisecond))
	b.GitHub().AddUser("alice", 1)
	b.GitHub().AddUser("bob", 2)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	waitAttached(t, b, "bob/work", true)

	if revoked, _, err := b.Store().RevokeTokensFor("bob"); err != nil || revoked == 0 {
		t.Fatalf("revoke the tokens of bob: revoked %d, %v", revoked, err)
	}
	s := h.nextSystem()
	if s.Meta[channel.MetaEvent] != channel.EventStopped {
		t.Fatalf("notice = %+v, want event %q", s, channel.EventStopped)
	}
	for _, want := range []string{"bob/work", "stopped delivering", wire.CodeUnauthorized} {
		if !strings.Contains(s.Content, want) {
			t.Fatalf("notice %q does not say %q", s.Content, want)
		}
	}
	waitAttached(t, b, "bob/work", false)
}

// TestCC_RemovedSessionIsMadeAgainAndFollowed: a session that is removed on
// the broker while the adapter follows it is made again, the Claude session
// is told that its subscriptions are gone, and delivery goes on.
func TestCC_RemovedSessionIsMadeAgainAndFollowed(t *testing.T) {
	b := brokertest.New(t)
	h := startCC(t, b, "bob", "work")
	h.nextSystem()
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1"})
	waitAttached(t, b, "bob/work", true)

	c := client.New(b.URL(), b.Token("bob"))
	if err := c.SessionDelete(context.Background(), wire.SessionDeleteRequest{Session: "work"}); err != nil {
		t.Fatal(err)
	}
	s := h.nextSystem()
	if s.Meta[channel.MetaEvent] != channel.EventRecreated || !strings.Contains(s.Content, "subscribe again") {
		t.Fatalf("notice = %+v, want the one about the session made again", s)
	}
	if s := h.nextSystem(); !strings.Contains(s.Content, "connected as bob/work") {
		t.Fatalf("notice = %q, want the announcement of the new attach", s.Content)
	}
	waitAttached(t, b, "bob/work", true)

	// the subscription went with the old session
	post(t, b, "alice", "src", "t1", map[string]any{"text": "unheard"})
	h.MustCall("bus_subscribe", map[string]any{"topic": "t1", "from": "end"})
	post(t, b, "alice", "src", "t1", map[string]any{"text": "heard"})
	if p := h.nextMessage(); !strings.Contains(p.Content, "heard") || strings.Contains(p.Content, "unheard") {
		t.Fatalf("push = %q, want only the message after the new subscription", p.Content)
	}
}

// sessionExists reports whether the broker lists the peer.
func sessionExists(t testing.TB, b *brokertest.Broker, peer string) bool {
	t.Helper()
	list, err := client.New(b.URL(), b.Token("alice")).SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Sessions {
		if p.Name == peer {
			return true
		}
	}
	return false
}

// TestCC_MintedSessionGoesWithTheAdapter: a session whose name the adapter
// minted is removed when the adapter ends, so it does not sit in every peer
// list for the session TTL. A session the user named is theirs and stays.
func TestCC_MintedSessionGoesWithTheAdapter(t *testing.T) {
	old := mintName
	mintName = func() string { return "minted-name-abc" }
	t.Cleanup(func() { mintName = old })

	tests := []struct {
		name, session, peer string
		stays               bool
	}{
		{"minted", "", "bob/minted-name-abc", false},
		{"configured", "work", "bob/work", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := brokertest.New(t)
			h := startCC(t, b, "bob", tc.session)
			if s := h.nextSystem(); !strings.Contains(s.Content, "connected as "+tc.peer) {
				t.Fatalf("announce = %q", s.Content)
			}
			if !sessionExists(t, b, tc.peer) {
				t.Fatalf("%s is not on the broker while the adapter runs", tc.peer)
			}
			if err := h.closeStdin(); err != nil {
				t.Fatalf("Run = %v", err)
			}
			if got := sessionExists(t, b, tc.peer); got != tc.stays {
				t.Fatalf("%s on the broker after the adapter ended = %v, want %v", tc.peer, got, tc.stays)
			}
		})
	}
}
