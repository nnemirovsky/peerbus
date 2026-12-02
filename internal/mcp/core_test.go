package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// TestStdioToolsListGolden pins the tools/list reply of the stdio server for
// the two buses that exist (the cc adapter, which cannot drain, and the
// generic one), byte for byte. The file holds the cc reply, a newline, the
// generic reply and a newline.
func TestStdioToolsListGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/tools-list-stdio.golden")
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for _, bus := range []mcp.Bus{&fakeBus{}, drainBus{fakeBus: &fakeBus{}}} {
		got.Write(newHarness(t, bus).send("tools/list", nil))
		got.WriteByte('\n')
	}
	if got.String() != string(want) {
		t.Fatalf("tools/list changed on stdio:\n got: %s\nwant: %s", got.String(), want)
	}
}

// handle runs one raw message through a core and returns the reply text.
func handle(t *testing.T, c *mcp.Core, bus mcp.Bus, raw string) (string, bool) {
	t.Helper()
	reply, ok := c.Handle(context.Background(), bus, []byte(raw))
	return string(reply), ok
}

func TestCoreHandleSingle(t *testing.T) {
	bus := &fakeBus{self: "alice/s1"}
	c := mcp.NewCore()
	tests := []struct {
		name, raw string
		silent    bool
		contains  []string
	}{
		{name: "ping", raw: `{"jsonrpc":"2.0","id":1,"method":"ping"}`, contains: []string{`"id":1`, `"result":{}`}},
		{
			name: "initialize", raw: `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
			contains: []string{`"protocolVersion":"2025-03-26"`, `"tools":{}`},
		},
		{
			name: "tools call", raw: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"bus_peers"}}`,
			contains: []string{`"id":3`, `alice/s1`, `"isError":false`},
		},
		{name: "unknown method", raw: `{"jsonrpc":"2.0","id":4,"method":"nope"}`, contains: []string{`-32601`, `"id":4`}},
		{
			name: "unknown tool", raw: `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"bus_drain"}}`,
			contains: []string{`-32601`, `unknown tool`},
		},
		{name: "parse error", raw: `{`, contains: []string{`-32700`, `"id":null`}},
		{name: "notification", raw: `{"jsonrpc":"2.0","method":"notifications/initialized"}`, silent: true},
		{name: "cancelled", raw: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`, silent: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reply, ok := handle(t, c, bus, tc.raw)
			if ok == tc.silent {
				t.Fatalf("ok = %v, reply %q", ok, reply)
			}
			for _, s := range tc.contains {
				if !strings.Contains(reply, s) {
					t.Fatalf("reply %s lacks %s", reply, s)
				}
			}
		})
	}
}

func TestCoreHandleBatch(t *testing.T) {
	bus := drainBus{fakeBus: &fakeBus{self: "alice/s1"}}
	c := mcp.NewCore()

	reply, ok := handle(t, c, bus, `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"nope"}]`)
	if !ok {
		t.Fatal("a batch with requests got no reply")
	}
	var replies []struct {
		ID    int `json:"id"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(reply), &replies); err != nil {
		t.Fatalf("batch reply %s: %v", reply, err)
	}
	if len(replies) != 2 || replies[0].ID != 1 || replies[1].ID != 2 || replies[1].Error == nil || replies[1].Error.Code != -32601 {
		t.Fatalf("replies = %+v", replies)
	}

	if reply, ok := handle(t, c, bus, `[{"jsonrpc":"2.0","method":"notifications/initialized"}]`); ok {
		t.Fatalf("a batch of notifications got %q", reply)
	}
	if reply, _ := handle(t, c, bus, `[]`); !strings.Contains(reply, "-32600") {
		t.Fatalf("empty batch reply = %q", reply)
	}
	if reply, _ := handle(t, c, bus, `[1]`); !strings.Contains(reply, "-32600") {
		t.Fatalf("invalid member reply = %q", reply)
	}

	// A batch drains once: the second bus_drain is refused, and the next
	// batch drains again.
	drain := `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"bus_drain"}}`
	two := "[" + strings.Replace(drain, "%d", "1", 1) + "," + strings.Replace(drain, "%d", "2", 1) + "]"
	reply, _ = handle(t, c, bus, two)
	if n := strings.Count(reply, `"isError":true`); n != 1 || !strings.Contains(reply, "twice in one batch") {
		t.Fatalf("two drains in a batch: %s", reply)
	}
	reply, _ = handle(t, c, bus, "["+strings.Replace(drain, "%d", "3", 1)+"]")
	if strings.Contains(reply, `"isError":true`) {
		t.Fatalf("drain in a later batch refused: %s", reply)
	}
}

// TestCoreUsesTheBusOfEachCall: the core holds no bus.
func TestCoreUsesTheBusOfEachCall(t *testing.T) {
	a, b := &fakeBus{self: "alice/a"}, &fakeBus{self: "bob/b"}
	c := mcp.NewCore()
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers"}}`
	ra, _ := handle(t, c, a, call)
	rb, _ := handle(t, c, b, call)
	if !strings.Contains(ra, "alice/a") || strings.Contains(ra, "bob/b") || !strings.Contains(rb, "bob/b") {
		t.Fatalf("replies %s / %s", ra, rb)
	}
}

func TestCoreOptions(t *testing.T) {
	c := mcp.NewCore(
		mcp.WithVersions([]string{"2025-11-25", "2025-06-18"}, "2025-11-25"),
		mcp.WithInstructions("rules"),
		mcp.WithServerName("remote"),
	)
	for _, tc := range []struct{ asked, want string }{
		{"2025-06-18", "2025-06-18"}, {"2025-11-25", "2025-11-25"}, {"1999-01-01", "2025-11-25"}, {"", "2025-11-25"},
	} {
		raw := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + tc.asked + `"}}`
		reply, _ := handle(t, c, &fakeBus{}, raw)
		if !strings.Contains(reply, `"protocolVersion":"`+tc.want+`"`) {
			t.Fatalf("asked %q: %s, want %s", tc.asked, reply, tc.want)
		}
		if !strings.Contains(reply, `"instructions":"rules"`) || !strings.Contains(reply, `"name":"remote"`) {
			t.Fatalf("reply lacks options: %s", reply)
		}
	}
}

// TestCoreGatesToolsOnTheBus: tools/list and tools/call follow the interfaces
// the bus implements.
func TestCoreGatesToolsOnTheBus(t *testing.T) {
	c := mcp.NewCore()
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	plain, _ := handle(t, c, &fakeBus{}, list)
	draining, _ := handle(t, c, drainBus{fakeBus: &fakeBus{}}, list)
	if strings.Contains(plain, "bus_drain") || !strings.Contains(draining, "bus_drain") {
		t.Fatalf("bus_drain gating:\n%s\n%s", plain, draining)
	}
}

// bothDrainers is a bus that drains both ways.
type bothDrainers struct {
	drainBus
	gotAck string
}

func (b *bothDrainers) DrainAck(_ context.Context, ack string, _ int) (mcp.AckDrained, error) {
	b.gotAck = ack
	return mcp.AckDrained{Messages: []any{}, Ack: "next"}, nil
}

// TestCoreBusThatDrainsBothWays: a bus that is a Drainer and an AckDrainer
// lists bus_drain once, and a call reaches DrainAck.
func TestCoreBusThatDrainsBothWays(t *testing.T) {
	c := mcp.NewCore()
	bus := &bothDrainers{drainBus: drainBus{fakeBus: &fakeBus{}}}
	list, _ := handle(t, c, bus, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if n := strings.Count(list, `"name":"bus_drain"`); n != 1 {
		t.Fatalf("bus_drain listed %d times: %s", n, list)
	}
	reply, _ := handle(t, c, bus, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_drain","arguments":{"ack":"prev"}}}`)
	if bus.gotAck != "prev" || !strings.Contains(reply, `"ack":"next"`) {
		t.Fatalf("bus_drain went to the stdio drain: ack %q, reply %s", bus.gotAck, reply)
	}
}

// remoteBus is a bus that has the optional message lookup and the webhook
// tools, and records what the tools passed it.
type remoteBus struct {
	*fakeBus
	gotID  string
	gotSet wire.WebhookSetRequest
}

func (b *remoteBus) GetMessage(_ context.Context, id string) (map[string]any, error) {
	b.gotID = id
	return map[string]any{"message": map[string]any{"id": id}, "text": "framed"}, nil
}

func (b *remoteBus) WebhookSet(_ context.Context, req wire.WebhookSetRequest) (wire.WebhookInfo, error) {
	b.gotSet = req
	return wire.WebhookInfo{URL: "https://hooks.example/…", State: wire.WebhookStateActive}, nil
}

func (b *remoteBus) WebhookShow(context.Context) (wire.WebhookInfo, error) {
	return wire.WebhookInfo{}, errors.New("no webhook")
}

func (b *remoteBus) WebhookClear(context.Context) error { return nil }

func (b *remoteBus) WebhookTest(context.Context) (wire.WebhookTestReply, error) {
	return wire.WebhookTestReply{Status: 0, Error: "timeout"}, nil
}

// TestCoreOffersTheRemoteTools: bus_message_get and the bus_webhook_* tools
// exist for a bus that implements MessageGetter and Webhooks, and for no
// other: for any other bus they are unknown tools.
func TestCoreOffersTheRemoteTools(t *testing.T) {
	c := mcp.NewCore()
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	remote := &remoteBus{fakeBus: &fakeBus{}}
	plain, _ := handle(t, c, &fakeBus{}, list)
	full, _ := handle(t, c, remote, list)
	names := []string{"bus_message_get", "bus_webhook_set", "bus_webhook_show", "bus_webhook_clear", "bus_webhook_test"}
	for _, name := range names {
		if strings.Contains(plain, name) || !strings.Contains(full, name) {
			t.Errorf("%s gating:\nplain %s\nfull  %s", name, plain, full)
		}
		call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`
		if reply, _ := handle(t, c, &fakeBus{}, call); !strings.Contains(reply, `"code":-32601`) {
			t.Errorf("%s on a plain bus = %s, want method not found", name, reply)
		}
	}

	get, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_message_get","arguments":{"id":"m1"}}}`)
	if remote.gotID != "m1" || !strings.Contains(get, `"text":"framed"`) || strings.Contains(get, `"isError":true`) {
		t.Errorf("message_get: id %q, reply %s", remote.gotID, get)
	}
	if reply, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_message_get","arguments":{}}}`); !strings.Contains(reply, `"isError":true`) {
		t.Errorf("message_get without an id = %s, want an in-band error", reply)
	}

	set, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_webhook_set","arguments":{"url":"https://hooks.example/a","secret":"abcdefghijklmnop","format":"standard"}}}`)
	if want := (wire.WebhookSetRequest{URL: "https://hooks.example/a", Secret: "abcdefghijklmnop", Format: "standard"}); remote.gotSet != want || strings.Contains(set, "abcdefghijklmnop") {
		t.Errorf("webhook_set: passed %+v, reply %s", remote.gotSet, set)
	}
	if reply, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_webhook_set","arguments":{"url":"https://hooks.example/a"}}}`); !strings.Contains(reply, `"isError":true`) {
		t.Errorf("webhook_set without a secret = %s", reply)
	}
	if reply, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_webhook_show"}}`); !strings.Contains(reply, `"isError":true`) || !strings.Contains(reply, "no webhook") {
		t.Errorf("webhook_show = %s, want the bus error in-band", reply)
	}
	if reply, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_webhook_clear"}}`); !strings.Contains(reply, `"cleared":true`) {
		t.Errorf("webhook_clear = %s", reply)
	}
	if reply, _ := handle(t, c, remote, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_webhook_test"}}`); !strings.Contains(reply, `"error":"timeout"`) {
		t.Errorf("webhook_test = %s", reply)
	}
}

// sendCall is the tools/call of bus_send with the given id.
func sendCall(id int) string {
	return `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) +
		`,"method":"tools/call","params":{"name":"bus_send","arguments":{"to":"bob/s1","body":"hi"}}}`
}

// batchOf joins messages into a batch.
func batchOf(msgs ...string) string { return "[" + strings.Join(msgs, ",") + "]" }

// TestCoreBatchLimits: a batch of more members than allowed is refused whole
// and runs none of them; once the replies reach the byte budget, the members
// left are not run and each request among them is told to come again.
func TestCoreBatchLimits(t *testing.T) {
	t.Run("members", func(t *testing.T) {
		bus := &fakeBus{self: "alice/s1"}
		c := mcp.NewCore(mcp.WithRemote(2, 0))
		reply, ok := handle(t, c, bus, batchOf(sendCall(1), sendCall(2), sendCall(3)))
		if !ok || strings.HasPrefix(reply, "[") || !strings.Contains(reply, "-32600") ||
			!strings.Contains(reply, "at most 2") {
			t.Fatalf("an oversized batch got %s, want one -32600 error", reply)
		}
		if calls := bus.seen(); len(calls) != 0 {
			t.Fatalf("an oversized batch ran %d calls", len(calls))
		}
		if reply, _ := handle(t, c, bus, batchOf(sendCall(1), sendCall(2))); strings.Contains(reply, "-32600") {
			t.Fatalf("a batch at the limit was refused: %s", reply)
		}
	})
	t.Run("reply bytes", func(t *testing.T) {
		bus := &fakeBus{self: "alice/s1"}
		// One reply of bus_send is far above 10 bytes: the first member runs,
		// and every member after it is refused unrun.
		c := mcp.NewCore(mcp.WithRemote(0, 10))
		reply, ok := handle(t, c, bus, batchOf(sendCall(1),
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`, sendCall(2), `[1]`, sendCall(3)))
		if !ok {
			t.Fatal("no reply")
		}
		var replies []struct {
			ID     *int            `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code int    `json:"code"`
				Data string `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(reply), &replies); err != nil {
			t.Fatalf("batch reply %s: %v", reply, err)
		}
		if len(replies) != 4 || replies[0].Error != nil || *replies[0].ID != 1 {
			t.Fatalf("replies = %s", reply)
		}
		for i, wantID := range map[int]int{1: 2, 3: 3} {
			r := replies[i]
			if r.ID == nil || *r.ID != wantID || r.Error == nil || r.Error.Code != -32600 ||
				!strings.Contains(r.Error.Data, "send it again") {
				t.Fatalf("member %d: %s", wantID, reply)
			}
		}
		if replies[2].ID != nil || replies[2].Error == nil {
			t.Fatalf("an invalid member past the budget: %s", reply)
		}
		if calls := bus.seen(); len(calls) != 1 {
			t.Fatalf("the bus saw %d calls, want only the first", len(calls))
		}
	})
	t.Run("off", func(t *testing.T) {
		bus := &fakeBus{self: "alice/s1"}
		reply, _ := handle(t, mcp.NewCore(), bus, batchOf(sendCall(1), sendCall(2), sendCall(3)))
		if strings.Contains(reply, "-32600") || len(bus.seen()) != 3 {
			t.Fatalf("a core without limits refused: %s", reply)
		}
	})
}

// TestCoreResponses: with WithRemote a JSON-RPC response gets no
// reply, alone, in a batch or under the header of the stateless revision; a
// core without it (the stdio server) answers it as an unknown method.
func TestCoreResponses(t *testing.T) {
	const resp = `{"jsonrpc":"2.0","id":1,"result":{}}`
	const errResp = `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no"}}`
	const notice = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	bus := &fakeBus{self: "alice/s1"}
	c := mcp.NewCore(mcp.WithRemote(0, 0))
	for name, raw := range map[string]string{
		"result":                 resp,
		"error":                  errResp,
		"responses and a notice": batchOf(resp, notice, errResp),
	} {
		t.Run(name, func(t *testing.T) {
			if reply, ok := handle(t, c, bus, raw); ok {
				t.Fatalf("got %s, want no reply", reply)
			}
			if reply, _, ok := c.HandleHTTP(context.Background(), bus, []byte(raw),
				mcp.RequestHeaders{ProtocolVersion: mcp.StatelessVersion}); ok {
				t.Fatalf("over HTTP with the stateless header got %s, want no reply", reply)
			}
		})
	}
	reply, _ := handle(t, c, bus, batchOf(resp, `{"jsonrpc":"2.0","id":7,"method":"ping"}`))
	if strings.Count(reply, `"id"`) != 1 || !strings.Contains(reply, `"id":7`) {
		t.Fatalf("a batch of a response and a ping: %s", reply)
	}
	// A message with an id and no method that carries neither member is no
	// response; it stays an unknown method.
	if reply, _ := handle(t, c, bus, `{"jsonrpc":"2.0","id":3}`); !strings.Contains(reply, "-32601") {
		t.Fatalf("an id alone: %s", reply)
	}

	if reply, ok := handle(t, mcp.NewCore(), bus, resp); !ok || !strings.Contains(reply, "-32601") {
		t.Fatalf("the stdio core answered a response with %q, want -32601 as before", reply)
	}
}

// TestToolNames: ToolNames lists each tool once and holds the tools a
// document may name, so a document can be checked against it.
func TestToolNames(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range mcp.ToolNames() {
		if seen[n] {
			t.Errorf("ToolNames lists %s twice", n)
		}
		seen[n] = true
	}
	for _, want := range []string{"bus_send", "bus_drain", "bus_peers", "bus_webhook_set"} {
		if !seen[want] {
			t.Errorf("ToolNames misses %s", want)
		}
	}
}
