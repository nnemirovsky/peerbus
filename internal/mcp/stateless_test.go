package mcp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/mcp"
)

// fixture is a message of the specification, with the page it came from.
type fixture struct {
	Source  string         `json:"source"`
	Message map[string]any `json:"message"`
	raw     []byte
}

func loadFixture(t *testing.T, name string) fixture {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "2026-07-28", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !strings.HasPrefix(f.Source, "https://modelcontextprotocol.io/specification/2026-07-28/") {
		t.Fatalf("%s: source %q is no page of the specification", name, f.Source)
	}
	f.raw, _ = json.Marshal(f.Message)
	return f
}

func statelessCore() *mcp.Core {
	return mcp.NewCore(
		mcp.WithVersions([]string{"2025-11-25", "2025-06-18", "2025-03-26"}, "2025-11-25"),
		mcp.WithInstructions("rules"),
		mcp.WithRemote(0, 0),
	)
}

// post runs raw through HandleHTTP and decodes the reply.
func post(t *testing.T, c *mcp.Core, raw []byte, h mcp.RequestHeaders) (map[string]any, int) {
	t.Helper()
	reply, status, ok := c.HandleHTTP(context.Background(), &fakeBus{self: "alice/s1"}, raw, h)
	if !ok {
		t.Fatalf("no reply to %s", raw)
	}
	var out map[string]any
	if err := json.Unmarshal(reply, &out); err != nil {
		t.Fatalf("reply %s: %v", reply, err)
	}
	return out, status
}

func headersFor(version, method, name string) mcp.RequestHeaders {
	return mcp.RequestHeaders{ProtocolVersion: version, Method: method, Name: name}
}

func keysOf(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func sameKeys(t *testing.T, what string, got, want map[string]any) {
	t.Helper()
	if !slices.Equal(keysOf(got), keysOf(want)) {
		t.Errorf("%s members = %v, want %v", what, keysOf(got), keysOf(want))
	}
}

func TestStatelessDiscoverMatchesTheSpecification(t *testing.T) {
	c := statelessCore()
	req, want := loadFixture(t, "discover-request"), loadFixture(t, "discover-response")
	// With the headers the transport requires, and without a transport.
	reply, status := post(t, c, req.raw, headersFor("2026-07-28", "server/discover", ""))
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	if reply["id"] != "discover-1" || reply["jsonrpc"] != "2.0" {
		t.Errorf("envelope = %v", reply)
	}
	res := reply["result"].(map[string]any)
	sameKeys(t, "result", res, want.Message["result"].(map[string]any))
	if res["resultType"] != "complete" || res["cacheScope"] != "public" || res["instructions"] != "rules" {
		t.Errorf("result = %v", res)
	}
	if v := res["supportedVersions"].([]any); v[0] != "2026-07-28" || len(v) != 4 {
		t.Errorf("supportedVersions = %v, want the stateless revision first, then the classic ones", v)
	}
	if _, ok := res["capabilities"].(map[string]any)["tools"]; !ok {
		t.Errorf("capabilities = %v", res["capabilities"])
	}
	info := res["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if info["name"] != "peerbus" || info["version"] == "" {
		t.Errorf("serverInfo = %v", info)
	}

	direct, ok := c.Handle(context.Background(), &fakeBus{}, req.raw)
	if !ok || !strings.Contains(string(direct), `"supportedVersions"`) {
		t.Errorf("Handle without headers = %s", direct)
	}
}

func TestStatelessToolsFollowTheSpecification(t *testing.T) {
	c := statelessCore()
	list := loadFixture(t, "tools-list-request")
	reply, status := post(t, c, list.raw, headersFor("2026-07-28", "tools/list", ""))
	wantList := loadFixture(t, "tools-list-response").Message["result"].(map[string]any)
	res := reply["result"].(map[string]any)
	sameKeys(t, "tools/list result", res, map[string]any{
		"resultType": 0, "tools": 0, "ttlMs": 0, "cacheScope": 0, "_meta": 0,
	})
	if status != http.StatusOK || res["resultType"] != wantList["resultType"] || res["cacheScope"] != "private" {
		t.Errorf("status %d, result %v", status, res)
	}
	if tools := res["tools"].([]any); len(tools) == 0 {
		t.Error("tools/list is empty")
	}

	// The call of the fixture names a tool the fake bus has not; the tool
	// the bus has is called through the same shape.
	call := loadFixture(t, "tools-call-request")
	reply, status = post(t, c, call.raw, headersFor("2026-07-28", "tools/call", "get_weather"))
	if status != http.StatusOK || reply["error"].(map[string]any)["code"] != float64(-32602) {
		t.Errorf("unknown tool: status %d, reply %v, want invalid params", status, reply)
	}
	peers := strings.Replace(string(call.raw), "get_weather", "bus_peers", 1)
	reply, status = post(t, c, []byte(peers), headersFor("2026-07-28", "tools/call", "bus_peers"))
	res = reply["result"].(map[string]any)
	wantCall := loadFixture(t, "tools-call-response").Message["result"].(map[string]any)
	for _, k := range []string{"resultType", "content", "isError"} {
		if _, ok := res[k]; !ok {
			t.Errorf("tools/call result lacks %q: %v", k, res)
		}
		if _, ok := wantCall[k]; !ok {
			t.Fatalf("fixture lacks %q", k)
		}
	}
	if status != http.StatusOK || res["resultType"] != "complete" || res["isError"] != false {
		t.Errorf("status %d, result %v", status, res)
	}
	if !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), "alice/s1") {
		t.Errorf("result = %v", res)
	}
}

func TestStatelessErrors(t *testing.T) {
	c := statelessCore()
	meta := func(version string) string {
		return `"_meta":{"io.modelcontextprotocol/protocolVersion":"` + version +
			`","io.modelcontextprotocol/clientCapabilities":{}}`
	}
	tests := []struct {
		name   string
		raw    string
		h      mcp.RequestHeaders
		status int
		code   float64
	}{
		{
			"unknown version", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta("1900-01-01") + `}}`,
			headersFor("1900-01-01", "tools/list", ""), 400, -32022,
		},
		{
			"missing capabilities", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
			headersFor("2026-07-28", "tools/list", ""), 400, -32602,
		},
		{
			"version is no string", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":7,"io.modelcontextprotocol/clientCapabilities":{}}}}`,
			headersFor("2026-07-28", "tools/list", ""), 400, -32602,
		},
		{
			"header names another version", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta("2026-07-28") + `}}`,
			headersFor("2025-11-25", "tools/list", ""), 400, -32020,
		},
		{
			"no version header", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta("2026-07-28") + `}}`,
			headersFor("", "tools/list", ""), 400, -32020,
		},
		{
			"no method header", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "", ""), 400, -32020,
		},
		{
			"method header differs", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "tools/call", ""), 400, -32020,
		},
		{
			"name header differs", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers",` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "tools/call", "bus_send"), 400, -32020,
		},
		{
			"no name header", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers",` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "tools/call", ""), 400, -32020,
		},
		{
			"bad base64 name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers",` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "tools/call", "=?base64?!!?="), 400, -32020,
		},
		{
			"ping is gone", `{"jsonrpc":"2.0","id":1,"method":"ping","params":{` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "ping", ""), 404, -32601,
		},
		{
			"initialize is gone", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{` + meta("2026-07-28") + `}}`,
			headersFor("2026-07-28", "initialize", ""), 404, -32601,
		},
		{
			"header alone does not make it stateless", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			headersFor("2026-07-28", "tools/list", ""), 400, -32602,
		},
		{
			"discover needs its meta", `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`,
			headersFor("2026-07-28", "server/discover", ""), 400, -32602,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reply, status := post(t, c, []byte(tt.raw), tt.h)
			errObj, _ := reply["error"].(map[string]any)
			if status != tt.status || errObj == nil || errObj["code"] != tt.code {
				t.Fatalf("status %d, reply %v, want %d and code %v", status, reply, tt.status, tt.code)
			}
		})
	}
}

func TestStatelessErrorsMatchTheFixtures(t *testing.T) {
	c := statelessCore()
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`
	reply, _ := post(t, c, []byte(req), headersFor("1900-01-01", "tools/list", ""))
	want := loadFixture(t, "error-unsupported-version").Message["error"].(map[string]any)
	got := reply["error"].(map[string]any)
	if got["code"] != want["code"] || got["message"] != want["message"] {
		t.Errorf("error = %v, want %v", got, want)
	}
	data, wantData := got["data"].(map[string]any), want["data"].(map[string]any)
	sameKeys(t, "data", data, wantData)
	if data["requested"] != wantData["requested"] || data["supported"].([]any)[0] != "2026-07-28" {
		t.Errorf("data = %v", data)
	}

	mismatch := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bar","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	reply, status := post(t, c, []byte(mismatch), headersFor("2026-07-28", "tools/call", "foo"))
	want = loadFixture(t, "error-header-mismatch").Message["error"].(map[string]any)
	got = reply["error"].(map[string]any)
	if status != 400 || got["code"] != want["code"] || !strings.HasPrefix(got["message"].(string), "Header mismatch: ") {
		t.Errorf("status %d, error %v, want %v", status, got, want)
	}
}

func TestStatelessAcceptsABase64Name(t *testing.T) {
	c := statelessCore()
	raw := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bus_peers","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	name := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("bus_peers")) + "?="
	reply, status := post(t, c, []byte(raw), headersFor("2026-07-28", "tools/call", name))
	if status != 200 || reply["result"] == nil {
		t.Errorf("status %d, reply %v", status, reply)
	}
}

func TestStatelessAndClassicShareACore(t *testing.T) {
	c := statelessCore()
	// A classic client on the same core: initialize, ping, tools/list and
	// tools/call answer as before, without resultType or _meta.
	init, status := post(t, c, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`),
		headersFor("", "", ""))
	res := init["result"].(map[string]any)
	if status != 200 || res["protocolVersion"] != "2025-06-18" {
		t.Errorf("classic initialize: status %d, %v", status, res)
	}
	for _, method := range []string{"ping", "tools/list"} {
		reply, status := post(t, c, []byte(`{"jsonrpc":"2.0","id":2,"method":"`+method+`"}`), headersFor("2025-06-18", "", ""))
		res := reply["result"].(map[string]any)
		if _, has := res["resultType"]; status != 200 || has {
			t.Errorf("classic %s: status %d, %v", method, status, res)
		}
		if _, has := res["_meta"]; has {
			t.Errorf("classic %s answers in the stateless shape: %v", method, res)
		}
	}
	// A classic notification gets no reply; so does a stateless one.
	for _, raw := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
	} {
		if _, _, ok := c.HandleHTTP(context.Background(), &fakeBus{}, []byte(raw), headersFor("", "", "")); ok {
			t.Errorf("%s was answered", raw)
		}
	}
	// A batch is classic whatever its members.
	if _, status, ok := c.HandleHTTP(context.Background(), &fakeBus{},
		[]byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`), headersFor("", "", "")); !ok || status != 200 {
		t.Errorf("batch: status %d ok %v", status, ok)
	}
}

// TestUnsupportedHeader: an MCP-Protocol-Version header that names no
// revision the core speaks is refused with 400 and -32600 (null id), for a
// classic request and a batch alike, unless the body is one request in the
// stateless shape (a server/discover, or _meta with the protocol version),
// which gets the answer of that revision instead.
func TestUnsupportedHeader(t *testing.T) {
	c := statelessCore()
	for raw, shaped := range map[string]bool{
		`{"jsonrpc":"2.0","id":1,"method":"server/discover"}`:                                                               true,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"x"}}}`: true,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"progressToken":1}}}`:                             false,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`:                          false,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`:                                                                        false,
		`nonsense`: false,
	} {
		reply, status, ok := c.HandleHTTP(context.Background(), &fakeBus{self: "alice/s1"}, []byte(raw), headersFor("1900-01-01", "", ""))
		refused := ok && status == http.StatusBadRequest && strings.Contains(string(reply), `"id":null`) &&
			strings.Contains(string(reply), "-32600") && strings.Contains(string(reply), "unsupported MCP-Protocol-Version")
		if refused == shaped {
			t.Errorf("%s: status %d, reply %s; stateless shape %v", raw, status, reply, shaped)
		}
	}
	// The refusal lists the revisions in the order server/discover does.
	reply, _, _ := c.HandleHTTP(context.Background(), &fakeBus{}, []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`),
		headersFor("1900-01-01", "", ""))
	if want := "this server speaks 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26"; !strings.Contains(string(reply), want) {
		t.Errorf("refusal %s does not say %q", reply, want)
	}
	// A supported header is no refusal.
	if reply, status, _ := c.HandleHTTP(context.Background(), &fakeBus{}, []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
		headersFor("2025-06-18", "", "")); status != http.StatusOK {
		t.Errorf("a supported header: status %d, reply %s", status, reply)
	}
}

// TestStdioDoesNotKnowServerDiscover: the stdio server never enables the
// stateless revision, so server/discover is an unknown method and a request
// with per-request _meta is answered as a classic one.
func TestStdioDoesNotKnowServerDiscover(t *testing.T) {
	h := newHarness(t, &fakeBus{})
	out := string(h.send("server/discover", map[string]any{"_meta": map[string]any{
		"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}}))
	if !strings.Contains(out, `"error"`) || !strings.Contains(out, "-32601") {
		t.Errorf("server/discover on stdio = %s, want method not found", out)
	}
	out = string(h.send("tools/list", map[string]any{"_meta": map[string]any{
		"io.modelcontextprotocol/protocolVersion": "2026-07-28",
	}}))
	if strings.Contains(out, "resultType") || !strings.Contains(out, `"tools"`) {
		t.Errorf("stdio tools/list with _meta = %s", out)
	}
}
