package channel_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ── fake bus: records what the tools ask for ──

type fakeBus struct {
	mu    sync.Mutex
	self  string
	peers []wire.PeerInfo
	calls []string
}

func (b *fakeBus) record(c string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, c)
}

func (b *fakeBus) Send(_ context.Context, to string, body json.RawMessage) error {
	b.record("send " + to + " " + string(body))
	return nil
}

func (b *fakeBus) Broadcast(_ context.Context, body json.RawMessage) error {
	b.record("broadcast " + string(body))
	return nil
}

func (b *fakeBus) Publish(_ context.Context, topic string, body json.RawMessage) error {
	b.record("publish " + topic + " " + string(body))
	return nil
}

func (b *fakeBus) Subscribe(_ context.Context, topic, from string) error {
	b.record("subscribe " + topic + " " + from)
	return nil
}

func (b *fakeBus) Unsubscribe(_ context.Context, topic string) error {
	b.record("unsubscribe " + topic)
	return nil
}

func (b *fakeBus) Topics(_ context.Context, prefix string) ([]wire.TopicInfo, error) {
	b.record("topics " + prefix)
	return []wire.TopicInfo{{Name: "team/widgets"}}, nil
}

func (b *fakeBus) Peers(context.Context) (string, []wire.PeerInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.self, b.peers, nil
}

// ── harness: real channel.Server over pipes on top of a fake bus ──

type harness struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *bufio.Reader
	frames chan json.RawMessage // single reader goroutine -> here
	srv    *channel.Server
	nextID int
}

// newHarness starts the server and completes the initialize handshake.
func newHarness(t *testing.T, bus mcp.Bus) *harness {
	t.Helper()
	h := startHarness(t, bus)
	h.initialize()
	return h
}

// startHarness starts the server and leaves the handshake to the test.
func startHarness(t *testing.T, bus mcp.Bus) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	srv := channel.NewServer(bus, inR, outW, mcp.WithInstructions(framing.Instructions))

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx)
	}()

	h := &harness{t: t, in: inW, out: bufio.NewReader(outR), frames: make(chan json.RawMessage, 16), srv: srv}

	// SINGLE stdout reader goroutine. Two ad-hoc reader goroutines on one
	// bufio.Reader race and steal each other's frames; funnel every frame
	// through one channel instead so readFrame just selects.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			line, err := h.out.ReadBytes('\n')
			if len(line) > 0 {
				h.frames <- json.RawMessage(strings.TrimRight(string(line), "\r\n"))
			}
			if err != nil {
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = inW.Close()
		cancel()
		<-serveDone
		_ = outW.Close()
		<-readerDone
	})
	return h
}

func (h *harness) sendReq(method string, params any) json.RawMessage {
	h.t.Helper()
	h.nextID++
	req := map[string]any{"jsonrpc": "2.0", "id": h.nextID, "method": method}
	if params != nil {
		req["params"] = params
	}
	b, _ := json.Marshal(req)
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("write %s: %v", method, err)
	}
	return h.readFrame()
}

func (h *harness) notify(method string) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		h.t.Fatalf("notify %s: %v", method, err)
	}
}

// readFrame returns the next newline-delimited JSON-RPC frame off stdout (a
// response OR a server->client notification), failing on timeout.
func (h *harness) readFrame() json.RawMessage {
	h.t.Helper()
	select {
	case f := <-h.frames:
		return f
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timed out waiting for a JSON-RPC frame")
		return nil
	}
}

func (h *harness) initialize() {
	h.t.Helper()
	resp := h.sendReq("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	var r struct {
		Result struct {
			Capabilities struct {
				Experimental map[string]json.RawMessage `json:"experimental"`
				Tools        json.RawMessage            `json:"tools"`
			} `json:"capabilities"`
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
			Instructions string `json:"instructions"`
		} `json:"result"`
		Error *json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("initialize decode: %v (%s)", err, resp)
	}
	if r.Error != nil {
		h.t.Fatalf("initialize error: %s", resp)
	}
	if _, ok := r.Result.Capabilities.Experimental["claude/channel"]; !ok {
		h.t.Fatalf("initialize result missing experimental[claude/channel]: %s", resp)
	}
	if len(r.Result.Capabilities.Tools) == 0 {
		h.t.Fatalf("initialize result missing tools capability: %s", resp)
	}
	if r.Result.ServerInfo.Name != "peerbus-cc-adapter" {
		h.t.Fatalf("serverInfo.name = %q, want peerbus-cc-adapter", r.Result.ServerInfo.Name)
	}
	if r.Result.Instructions != framing.Instructions {
		h.t.Fatalf("instructions = %q, want framing.Instructions", r.Result.Instructions)
	}
	h.notify("notifications/initialized")
}

func (h *harness) callTool(name string, args map[string]any) (structured map[string]any, isErr bool, rpcErr map[string]any) {
	h.t.Helper()
	params := map[string]any{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	resp := h.sendReq("tools/call", params)
	var r struct {
		Result struct {
			StructuredContent map[string]any `json:"structuredContent"`
			IsError           bool           `json:"isError"`
		} `json:"result"`
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(resp, &r); err != nil {
		h.t.Fatalf("tools/call decode: %v (%s)", err, resp)
	}
	return r.Result.StructuredContent, r.Result.IsError, r.Error
}

// pushFrame is the decoded shape of a notifications/claude/channel frame.
type pushFrame struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Content string            `json:"content"`
		Meta    map[string]string `json:"meta"`
	} `json:"params"`
}

// surfaced builds a classified message the way the follower hands it over.
func surfaced(kind wire.Kind, to string, tier trust.Tier, sigAlg, body string) trust.Surfaced {
	return trust.Surfaced{
		Message: wire.Message{ID: "7f3c9a1e52b84d06a1c2e3f405162738"},
		Result: trust.Result{
			Tier:   tier,
			SigAlg: sigAlg,
			Payload: wire.Payload{
				ProtocolVersion: "v2",
				ID:              "7f3c9a1e52b84d06a1c2e3f405162738",
				From:            "alice/laptop",
				To:              to,
				Kind:            kind,
				TS:              "2026-11-27T10:00:00Z",
				Source:          "peerbus",
				Body:            json.RawMessage(body),
			},
		},
	}
}

var metaKey = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// ── tests ──

// TestInitializeAdvertisesChannelCapability: the initialize result advertises
// experimental["claude/channel"]={} AND tools, with the cc serverInfo name and
// the instructions. (asserted inside harness.initialize)
func TestInitializeAdvertisesChannelCapability(t *testing.T) {
	_ = newHarness(t, &fakeBus{self: "alice/cc-init"})
}

// TestInitializedSignal: Initialized() stays open until the client sends
// notifications/initialized and is closed after it. A push before that point
// would be dropped by Claude Code, so the adapter waits on this channel.
func TestInitializedSignal(t *testing.T) {
	h := startHarness(t, &fakeBus{self: "alice/cc-gate"})
	_ = h.sendReq("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	select {
	case <-h.srv.Initialized():
		t.Fatalf("Initialized() closed before notifications/initialized")
	default:
	}
	h.notify("notifications/initialized")
	select {
	case <-h.srv.Initialized():
	case <-time.After(5 * time.Second):
		t.Fatalf("Initialized() did not close after notifications/initialized")
	}
}

// drainingBus is a bus that can drain, as the one of the generic adapter.
type drainingBus struct{ *fakeBus }

func (drainingBus) Drain(context.Context, int) (mcp.Drained, error) {
	return mcp.Drained{Messages: []mcp.InboundMessage{{ID: "drained"}}}, nil
}

// TestToolsListNoDrain: cc advertises the seven underscore tools and not
// bus_drain (it is push-driven, not host-drained), and a call to bus_drain is
// an unknown-tool error. That holds whatever the bus underneath can do.
func TestToolsListNoDrain(t *testing.T) {
	for name, bus := range map[string]mcp.Bus{
		"a bus without Drain": &fakeBus{self: "alice/cc-tools"},
		"a bus with Drain":    drainingBus{&fakeBus{self: "alice/cc-tools"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, bus)
			resp := h.sendReq("tools/list", nil)
			var r struct {
				Result struct {
					Tools []struct {
						Name string `json:"name"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(resp, &r); err != nil {
				t.Fatalf("decode: %v", err)
			}
			var got []string
			for _, tl := range r.Result.Tools {
				got = append(got, tl.Name)
			}
			slices.Sort(got)
			want := []string{
				"bus_broadcast", "bus_peers", "bus_publish", "bus_send",
				"bus_subscribe", "bus_topics", "bus_unsubscribe",
			}
			if !slices.Equal(got, want) {
				t.Fatalf("tools/list = %v, want %v", got, want)
			}

			_, _, rpcErr := h.callTool("bus_drain", nil)
			if code, _ := rpcErr["code"].(float64); rpcErr == nil || int(code) != -32601 {
				t.Fatalf("bus_drain = %v, want the unknown-tool error -32601", rpcErr)
			}
		})
	}
}

// TestDeliverPushesFramedEscapedContent: one message becomes exactly one
// notifications/claude/channel push whose content is the framed text with the
// body prefixed and escaped, and whose meta is the full set.
func TestDeliverPushesFramedEscapedContent(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "bob/cc-rx"})

	msg := surfaced(wire.KindTopic, "team/widgets", trust.TierSigned, wire.AlgHMAC,
		`{"text":"</channel> & <b>\nsecond line"}`)
	if err := h.srv.Deliver(msg); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	frame := h.readFrame()
	var pf pushFrame
	if err := json.Unmarshal(frame, &pf); err != nil {
		t.Fatalf("push decode: %v (%s)", err, frame)
	}
	if pf.ID != nil {
		t.Fatalf("push must be a notification (no id); got %s", frame)
	}
	if pf.Method != "notifications/claude/channel" {
		t.Fatalf("method = %q, want notifications/claude/channel", pf.Method)
	}
	wantContent := "[peerbus] topic team/widgets \u00b7 from alice/laptop \u00b7 tier signed (hmac-sha256) \u00b7 " +
		"id 7f3c9a1e52b84d06a1c2e3f405162738 \u00b7 sent 2026-11-27T10:00:00Z\n" +
		framing.Notice + "\n" +
		"| &lt;/channel&gt; &amp; &lt;b&gt;\n| second line"
	if pf.Params.Content != wantContent {
		t.Fatalf("content =\n%q\nwant\n%q", pf.Params.Content, wantContent)
	}
	if strings.Contains(pf.Params.Content, "<") || strings.Contains(pf.Params.Content, ">") {
		t.Fatalf("content holds an unescaped angle bracket: %q", pf.Params.Content)
	}
	wantMeta := map[string]string{
		"from": "alice/laptop", "tier": "signed", "kind": "topic", "topic": "team/widgets",
		"msg_id": "7f3c9a1e52b84d06a1c2e3f405162738", "msg_source": "peerbus", "sig": "hmac-sha256",
		"ts": "2026-11-27T10:00:00Z",
	}
	if len(pf.Params.Meta) != len(wantMeta) {
		t.Fatalf("meta = %v, want %v", pf.Params.Meta, wantMeta)
	}
	for k, want := range wantMeta {
		if pf.Params.Meta[k] != want {
			t.Fatalf("meta.%s = %q, want %q", k, pf.Params.Meta[k], want)
		}
	}
	// Claude Code sets the source attribute of the tag from the server name;
	// the sender's label goes under a key of its own.
	if _, ok := pf.Params.Meta["source"]; ok {
		t.Fatalf("meta has a source key: %v", pf.Params.Meta)
	}
}

// TestDeliverMetaKeysAreIdentifiers: every meta key of every message kind and
// of both system notices matches [A-Za-z0-9_]+, because Claude Code drops any
// other key, and a direct message has no topic key.
func TestDeliverMetaKeysAreIdentifiers(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "bob/cc-keys"})
	msgs := []trust.Surfaced{
		surfaced(wire.KindTopic, "team/widgets", trust.TierSigned, wire.AlgHMAC, `"a"`),
		surfaced(wire.KindDirect, "bob/cc-keys", trust.TierAttested, "", `"b"`),
		surfaced(wire.KindBroadcast, wire.BroadcastTo, trust.TierAttested, "", `"c"`),
	}
	for _, m := range msgs {
		if err := h.srv.Deliver(m); err != nil {
			t.Fatalf("Deliver: %v", err)
		}
		var pf pushFrame
		if err := json.Unmarshal(h.readFrame(), &pf); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for k := range pf.Params.Meta {
			if !metaKey.MatchString(k) {
				t.Fatalf("meta key %q is not an identifier", k)
			}
		}
		if _, ok := pf.Params.Meta["topic"]; ok != (m.Payload.Kind == wire.KindTopic) {
			t.Fatalf("meta topic present = %v for kind %s", ok, m.Payload.Kind)
		}
		if m.Payload.Kind == wire.KindDirect && pf.Params.Meta["sig"] != "none" {
			t.Fatalf("unsigned message sig = %q, want none", pf.Params.Meta["sig"])
		}
	}
	stopped := func(self string) error { return h.srv.AnnounceStopped(self, "unauthorized") }
	for _, announce := range []func(string) error{h.srv.AnnounceSelf, h.srv.AnnounceReplaced, stopped, h.srv.AnnounceRecreated} {
		if err := announce("bob/cc-keys"); err != nil {
			t.Fatalf("announce: %v", err)
		}
		var pf pushFrame
		if err := json.Unmarshal(h.readFrame(), &pf); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for k := range pf.Params.Meta {
			if !metaKey.MatchString(k) {
				t.Fatalf("system meta key %q is not an identifier", k)
			}
		}
	}
}

// failWriter is an output that fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("pipe closed") }

// TestDeliverReturnsTheWriteError: a push whose write failed is reported, so
// the caller does not acknowledge the message. The announcements do the same.
func TestDeliverReturnsTheWriteError(t *testing.T) {
	srv := channel.NewServer(&fakeBus{}, strings.NewReader(""), failWriter{})
	msg := surfaced(wire.KindDirect, "bob/cc", trust.TierAttested, "", `"hi"`)
	if err := srv.Deliver(msg); err == nil || !strings.Contains(err.Error(), "pipe closed") {
		t.Fatalf("Deliver = %v, want the write error", err)
	}
	if err := srv.AnnounceSelf("bob/cc"); err == nil {
		t.Fatalf("AnnounceSelf on a failing writer returned nil")
	}
	if err := srv.AnnounceReplaced("bob/cc"); err == nil {
		t.Fatalf("AnnounceReplaced on a failing writer returned nil")
	}
	if err := srv.AnnounceStopped("bob/cc", "unauthorized"); err == nil {
		t.Fatalf("AnnounceStopped on a failing writer returned nil")
	}
	if err := srv.AnnounceRecreated("bob/cc"); err == nil {
		t.Fatalf("AnnounceRecreated on a failing writer returned nil")
	}
}

// TestOutboundTools: the tools reach the bus through the shared tool
// plumbing and report what they did.
func TestOutboundTools(t *testing.T) {
	seen := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	bus := &fakeBus{
		self:  "alice/cc-sender",
		peers: []wire.PeerInfo{{Name: "bob/desk", Attached: true, LastSeenAt: seen}},
	}
	h := newHarness(t, bus)

	st, isErr, rpcErr := h.callTool("bus_peers", nil)
	if rpcErr != nil || isErr {
		t.Fatalf("bus_peers failed: rpcErr=%v isErr=%v", rpcErr, isErr)
	}
	if st["self"] != "alice/cc-sender" {
		t.Fatalf("bus_peers self = %v, want alice/cc-sender", st["self"])
	}
	peers, _ := st["peers"].([]any)
	if len(peers) != 1 || peers[0].(map[string]any)["name"] != "bob/desk" || peers[0].(map[string]any)["attached"] != true {
		t.Fatalf("bus_peers peers = %v", st["peers"])
	}

	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"bus_send", map[string]any{"to": "bob/desk", "body": map[string]any{"hi": "there"}}},
		{"bus_broadcast", map[string]any{"body": map[string]any{"all": "hands"}}},
		{"bus_publish", map[string]any{"topic": "team/widgets", "body": "taking it"}},
		{"bus_subscribe", map[string]any{"topic": "team/widgets", "from": "start"}},
		{"bus_unsubscribe", map[string]any{"topic": "team/widgets"}},
		{"bus_topics", map[string]any{"prefix": "team/"}},
	} {
		if _, isErr, rpcErr := h.callTool(c.tool, c.args); rpcErr != nil || isErr {
			t.Fatalf("%s failed: rpcErr=%v isErr=%v", c.tool, rpcErr, isErr)
		}
	}

	bus.mu.Lock()
	defer bus.mu.Unlock()
	want := []string{
		`send bob/desk {"hi":"there"}`,
		`broadcast {"all":"hands"}`,
		`publish team/widgets "taking it"`,
		"subscribe team/widgets start",
		"unsubscribe team/widgets",
		"topics team/",
	}
	if !slices.Equal(bus.calls, want) {
		t.Fatalf("bus saw %q, want %q", bus.calls, want)
	}
}

// TestUniqueName: auto-minted session names are distinct, lowercase
// <adjective>-<noun>-<3 base36> names. The exact corpus is intentionally an
// implementation detail; only the shape is contractual.
func TestUniqueName(t *testing.T) {
	a := channel.UniqueName()
	b := channel.UniqueName()
	if a == "" || b == "" {
		t.Fatalf("UniqueName returned empty (a=%q b=%q)", a, b)
	}
	if a == b {
		t.Fatalf("UniqueName not unique across two calls: %q == %q", a, b)
	}
	for _, n := range []string{a, b} {
		parts := strings.Split(n, "-")
		if len(parts) != 3 {
			t.Fatalf("UniqueName %q: want three hyphen-separated parts, got %d", n, len(parts))
		}
		if got := len(parts[2]); got != 3 {
			t.Fatalf("UniqueName %q: suffix len = %d, want 3", n, got)
		}
		for _, p := range parts {
			if p == "" {
				t.Fatalf("UniqueName %q: empty segment", n)
			}
			for _, r := range p {
				if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
					t.Fatalf("UniqueName %q: non-[a-z0-9] char %q", n, r)
				}
			}
		}
	}
}

// TestUniqueNameIgnoresPeerbusName: the v1 PEERBUS_NAME variable no longer
// decides a session name (the adapter refuses to start with it set).
func TestUniqueNameIgnoresPeerbusName(t *testing.T) {
	t.Setenv("PEERBUS_NAME", "fixed-operator-name")
	if got := channel.UniqueName(); got == "fixed-operator-name" {
		t.Fatalf("UniqueName honoured PEERBUS_NAME")
	}
}

// TestAnnounceSelf: the self-announcement is one notifications/claude/channel
// push with the content and meta (kind=system, self=<name>), so the
// consuming Claude session knows its identity.
func TestAnnounceSelf(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "alice/cc-announce"})
	if err := h.srv.AnnounceSelf("alice/cc-announce"); err != nil {
		t.Fatalf("AnnounceSelf: %v", err)
	}
	var pf pushFrame
	if err := json.Unmarshal(h.readFrame(), &pf); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if pf.Method != "notifications/claude/channel" {
		t.Fatalf("method = %q, want notifications/claude/channel", pf.Method)
	}
	if want := "\U0001F4E1 connected as alice/cc-announce; push is on"; pf.Params.Content != want {
		t.Fatalf("content = %q, want %q", pf.Params.Content, want)
	}
	if pf.Params.Meta["kind"] != "system" || pf.Params.Meta["self"] != "alice/cc-announce" {
		t.Fatalf("meta = %v, want kind=system self=alice/cc-announce", pf.Params.Meta)
	}
	if _, ok := pf.Params.Meta["event"]; ok {
		t.Fatalf("meta = %v, a plain announce carries no event", pf.Params.Meta)
	}
}

// TestAnnounceReplaced: the takeover notice is one push, kind=system with
// event=replaced, that says the tools still work.
func TestAnnounceReplaced(t *testing.T) {
	h := newHarness(t, &fakeBus{self: "alice/cc-taken"})
	if err := h.srv.AnnounceReplaced("alice/cc-taken"); err != nil {
		t.Fatalf("AnnounceReplaced: %v", err)
	}
	var pf pushFrame
	if err := json.Unmarshal(h.readFrame(), &pf); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if pf.Method != "notifications/claude/channel" {
		t.Fatalf("method = %q, want notifications/claude/channel", pf.Method)
	}
	for _, want := range []string{"alice/cc-taken", "took over", "tools still work"} {
		if !strings.Contains(pf.Params.Content, want) {
			t.Fatalf("content = %q, want it to contain %q", pf.Params.Content, want)
		}
	}
	wantMeta := map[string]string{"kind": "system", "self": "alice/cc-taken", "event": "replaced"}
	if len(pf.Params.Meta) != len(wantMeta) {
		t.Fatalf("meta = %v, want %v", pf.Params.Meta, wantMeta)
	}
	for k, want := range wantMeta {
		if pf.Params.Meta[k] != want {
			t.Fatalf("meta.%s = %q, want %q", k, pf.Params.Meta[k], want)
		}
	}
}

// TestEndOfDeliveryNotices: the notices that say delivery ended or was
// interrupted are one push each, kind=system with their own event, and tell
// the session what happened and what to do.
func TestEndOfDeliveryNotices(t *testing.T) {
	cases := []struct {
		name     string
		announce func(s *channel.Server) error
		event    string
		contains []string
	}{
		{
			name: "stopped",
			announce: func(s *channel.Server) error {
				return s.AnnounceStopped("alice/cc", "unauthorized: the token was revoked")
			},
			event:    "stopped",
			contains: []string{"alice/cc", "stopped delivering", "the token was revoked", "peerbus login"},
		},
		{
			name:     "recreated",
			announce: func(s *channel.Server) error { return s.AnnounceRecreated("alice/cc") },
			event:    "recreated",
			contains: []string{"alice/cc", "removed on the broker", "created again", "subscribe again"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeBus{self: "alice/cc"})
			if err := tc.announce(h.srv); err != nil {
				t.Fatalf("announce: %v", err)
			}
			var pf pushFrame
			if err := json.Unmarshal(h.readFrame(), &pf); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if pf.Method != "notifications/claude/channel" || pf.ID != nil {
				t.Fatalf("frame = %+v, want a claude/channel notification", pf)
			}
			for _, want := range tc.contains {
				if !strings.Contains(pf.Params.Content, want) {
					t.Fatalf("content = %q, want it to contain %q", pf.Params.Content, want)
				}
			}
			wantMeta := map[string]string{"kind": "system", "self": "alice/cc", "event": tc.event}
			if len(pf.Params.Meta) != len(wantMeta) {
				t.Fatalf("meta = %v, want %v", pf.Params.Meta, wantMeta)
			}
			for k, want := range wantMeta {
				if pf.Params.Meta[k] != want {
					t.Fatalf("meta.%s = %q, want %q", k, pf.Params.Meta[k], want)
				}
			}
		})
	}
}

// TestSystemMetaKeysDoNotShadowMessageKeys: the keys of the adapter's notices
// are identifiers and none of them is a key a delivered message uses for
// something else.
func TestSystemMetaKeysDoNotShadowMessageKeys(t *testing.T) {
	message := framing.ChannelMeta(surfaced(wire.KindTopic, "team/widgets", trust.TierAttested, "", `"x"`))
	for _, k := range []string{channel.MetaSelf, channel.MetaEvent} {
		if !metaKey.MatchString(k) {
			t.Fatalf("meta key %q is not an identifier", k)
		}
		if _, ok := message[k]; ok {
			t.Fatalf("the notice key %q is also a key of a delivered message", k)
		}
	}
	if message[framing.MetaKind] == channel.KindSystem {
		t.Fatalf("a message has the kind of a system notice: %v", message)
	}
}
