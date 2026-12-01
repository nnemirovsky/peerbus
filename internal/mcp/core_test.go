package mcp_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/mcp"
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
		mcp.WithCoreInstructions("rules"),
		mcp.WithCoreServerName("remote"),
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
