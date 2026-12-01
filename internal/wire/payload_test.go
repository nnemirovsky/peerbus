package wire

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// referencePayload is the example payload of the protocol description, in the
// reference member order.
const referencePayload = `{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"conflict/widgets/12+15","kind":"topic","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"taking the parser change, rebasing after yours"}}`

func basePayload() Payload {
	return Payload{
		ProtocolVersion: ProtocolVersion,
		ID:              "7f3c9a1e52b84d06a1c2e3f405162738",
		From:            "alice/laptop",
		To:              "conflict/widgets/12+15",
		Kind:            KindTopic,
		TS:              "2026-11-27T10:00:00Z",
		Source:          "peer-bus",
		Body:            json.RawMessage(`{"text":"taking the parser change, rebasing after yours"}`),
	}
}

// payloadText renders a payload text from raw member values, in the reference
// order. A member mapped to "" in override is left out; any other override
// replaces the member's raw JSON value.
func payloadText(override map[string]string) string {
	values := map[string]string{
		memberProtocolVersion: `"v2"`,
		memberID:              `"7f3c9a1e52b84d06a1c2e3f405162738"`,
		memberFrom:            `"alice/laptop"`,
		memberTo:              `"conflict/widgets/12+15"`,
		memberKind:            `"topic"`,
		memberTS:              `"2026-11-27T10:00:00Z"`,
		memberSource:          `"peer-bus"`,
		memberBody:            `{"text":"hi"}`,
	}
	for k, v := range override {
		values[k] = v
	}
	var parts []string
	for _, name := range payloadMembers {
		if values[name] == "" {
			continue
		}
		parts = append(parts, `"`+name+`":`+values[name])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func TestBuildPayloadReferenceEncoding(t *testing.T) {
	got, err := BuildPayload(basePayload())
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	if string(got) != referencePayload {
		t.Fatalf("BuildPayload =\n%s\nwant\n%s", got, referencePayload)
	}
}

// TestPayloadRoundTrip: BuildPayload splices the body in as it is, and
// ParsePayload hands back the same bytes. Nothing is decoded and re-encoded
// on the way, so member order, inner whitespace, escapes and characters that
// encoding/json would HTML-escape all survive.
func TestPayloadRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		kind Kind
		to   string
		body string
	}{
		{"nested objects", KindTopic, "conflict/widgets/12+15", `{"b":{"z":1,"a":[{"k":null},{"k":[true,false]}]},"a":{"deep":{"deeper":{"deepest":"x"}}}}`},
		{"unicode", KindTopic, "notes", `{"text":"héllo ✓ 日本語 🚀","escaped":"\u00e9\ud83d\ude80"}`},
		{"significant-looking whitespace", KindTopic, "notes", "{ \"a\" :  1 ,\t\"b\":[ 1 , 2 ]\n, \"c\" : \"  two  spaces  \"\r\n}"},
		{"html characters", KindTopic, "notes", `{"text":"<b>&amp;</b> </channel> \"quoted\""}`},
		{"line separators inside a string", KindTopic, "notes", "\"a\u2028b\u2029c\""},
		{"string", KindDirect, "bob/desktop", `"plain text"`},
		{"number", KindDirect, "bob/desktop", `1.50e+3`},
		{"array", KindDirect, "bob/desktop", `[1,"two",{"three":3}]`},
		{"null", KindBroadcast, "*", `null`},
		{"true", KindBroadcast, "*", `true`},
		{"empty object", KindBroadcast, "*", `{}`},
		{"a member named like a payload member", KindTopic, "notes", `{"from":"mallory/x","from":"twice","body":{"body":1}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := basePayload()
			p.Kind, p.To, p.Body = tc.kind, tc.to, json.RawMessage(tc.body)

			raw, err := BuildPayload(p)
			if err != nil {
				t.Fatalf("BuildPayload: %v", err)
			}
			if want := `,"body":` + tc.body + `}`; !bytes.HasSuffix(raw, []byte(want)) {
				t.Fatalf("payload does not end with the body verbatim:\n%s", raw)
			}

			got, err := ParsePayload(raw)
			if err != nil {
				t.Fatalf("ParsePayload: %v\n%s", err, raw)
			}
			if string(got.Body) != tc.body {
				t.Fatalf("body after the round trip =\n%q\nwant\n%q", got.Body, tc.body)
			}
			got.Body, p.Body = nil, nil
			if !payloadEqual(got, p) {
				t.Fatalf("members after the round trip = %+v, want %+v", got, p)
			}

			// Building again from the parsed value gives the same text.
			got.Body = json.RawMessage(tc.body)
			again, err := BuildPayload(got)
			if err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("second BuildPayload = %s, %v, want the first text", again, err)
			}
		})
	}
}

func payloadEqual(a, b Payload) bool {
	return a.ProtocolVersion == b.ProtocolVersion && a.ID == b.ID && a.From == b.From &&
		a.To == b.To && a.Kind == b.Kind && a.TS == b.TS && a.Source == b.Source &&
		bytes.Equal(a.Body, b.Body)
}

func TestBuildPayloadDefaults(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(*Payload)
		wantBody string
	}{
		{"absent body is null", func(p *Payload) { p.Body = nil }, `null`},
		{"empty body is null", func(p *Payload) { p.Body = json.RawMessage{} }, `null`},
		{"whitespace-only body is null", func(p *Payload) { p.Body = json.RawMessage(" \n\t") }, `null`},
		{"whitespace around the body is dropped", func(p *Payload) { p.Body = json.RawMessage(" \n{ \"a\": 1 }\r\n\t") }, `{ "a": 1 }`},
		{"empty version means the current one", func(p *Payload) { p.ProtocolVersion = "" }, `{"text":"taking the parser change, rebasing after yours"}`},
		{"empty source is allowed", func(p *Payload) { p.Source = "" }, `{"text":"taking the parser change, rebasing after yours"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := basePayload()
			tc.mutate(&p)
			raw, err := BuildPayload(p)
			if err != nil {
				t.Fatalf("BuildPayload: %v", err)
			}
			got, err := ParsePayload(raw)
			if err != nil {
				t.Fatalf("ParsePayload: %v\n%s", err, raw)
			}
			if string(got.Body) != tc.wantBody {
				t.Fatalf("body = %q, want %q", got.Body, tc.wantBody)
			}
			if got.ProtocolVersion != ProtocolVersion {
				t.Fatalf("protocol_version = %q, want %q", got.ProtocolVersion, ProtocolVersion)
			}
		})
	}
}

func TestBuildPayloadRejects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Payload)
		wantErr error
	}{
		{"body is not JSON", func(p *Payload) { p.Body = json.RawMessage(`{"a":`) }, ErrInvalidPayload},
		{"body is two values", func(p *Payload) { p.Body = json.RawMessage(`1 2`) }, ErrInvalidPayload},
		{"body closes the payload early", func(p *Payload) { p.Body = json.RawMessage(`1},"x":{"y":2`) }, ErrInvalidPayload},
		{"body is not UTF-8", func(p *Payload) { p.Body = json.RawMessage("\"\xff\"") }, ErrInvalidPayload},
		{"wrong version", func(p *Payload) { p.ProtocolVersion = "v1" }, ErrInvalidPayload},
		{"empty id", func(p *Payload) { p.ID = "" }, ErrInvalidName},
		{"short id", func(p *Payload) { p.ID = "1234567" }, ErrInvalidName},
		{"id with a quote", func(p *Payload) { p.ID = `1234"5678` }, ErrInvalidName},
		{"from is not a peer name", func(p *Payload) { p.From = "alice" }, ErrInvalidName},
		{"from with an uppercase login", func(p *Payload) { p.From = "Alice/laptop" }, ErrInvalidName},
		{"unknown kind", func(p *Payload) { p.Kind = "msg" }, ErrInvalidPayload},
		{"empty kind", func(p *Payload) { p.Kind = "" }, ErrInvalidPayload},
		{"topic addressed to *", func(p *Payload) { p.To = "*" }, ErrInvalidPayload},
		{"topic with a bad name", func(p *Payload) { p.To = "has space" }, ErrInvalidName},
		{"direct addressed to *", func(p *Payload) { p.Kind, p.To = KindDirect, "*" }, ErrInvalidPayload},
		{"direct to a topic-like name", func(p *Payload) { p.Kind, p.To = KindDirect, "widgets" }, ErrInvalidName},
		{"direct to an uppercase login", func(p *Payload) { p.Kind, p.To = KindDirect, "Bob/desktop" }, ErrInvalidName},
		{"broadcast to a peer", func(p *Payload) { p.Kind, p.To = KindBroadcast, "bob/desktop" }, ErrInvalidPayload},
		{"broadcast to nobody", func(p *Payload) { p.Kind, p.To = KindBroadcast, "" }, ErrInvalidPayload},
		{"ts is not RFC 3339", func(p *Payload) { p.TS = "27 Nov 2026" }, ErrInvalidPayload},
		{"empty ts", func(p *Payload) { p.TS = "" }, ErrInvalidPayload},
		{"source with a space", func(p *Payload) { p.Source = "peer bus" }, ErrInvalidName},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := basePayload()
			tc.mutate(&p)
			raw, err := BuildPayload(p)
			if err == nil {
				t.Fatalf("BuildPayload accepted it: %s", raw)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want it to wrap %v", err, tc.wantErr)
			}
		})
	}
}

func TestParsePayloadAccepts(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want func(*Payload)
	}{
		{"reference", referencePayload, func(p *Payload) {
			p.Body = json.RawMessage(`{"text":"taking the parser change, rebasing after yours"}`)
		}},
		{"any member order", `{"body":{"text":"hi"},"source":"peer-bus","ts":"2026-11-27T10:00:00Z","kind":"topic","to":"conflict/widgets/12+15","from":"alice/laptop","id":"7f3c9a1e52b84d06a1c2e3f405162738","protocol_version":"v2"}`, nil},
		{"whitespace between members", "{\n  \"protocol_version\" : \"v2\",\n  \"id\" : \"7f3c9a1e52b84d06a1c2e3f405162738\",\n  \"from\" : \"alice/laptop\",\n  \"to\" : \"conflict/widgets/12+15\",\n  \"kind\" : \"topic\",\n  \"ts\" : \"2026-11-27T10:00:00Z\",\n  \"source\" : \"peer-bus\",\n  \"body\" : {\"text\":\"hi\"}\n}\n", nil},
		{"whitespace around the object", " \t" + payloadText(nil) + "\r\n", nil},
		{"escaped member name and value", strings.Replace(payloadText(nil), `"from":"alice/laptop"`, `"fr\u006fm":"alice\/l\u0061ptop"`, 1), nil},
		{"direct", payloadText(map[string]string{memberKind: `"direct"`, memberTo: `"bob/desktop"`}), func(p *Payload) {
			p.Kind, p.To = KindDirect, "bob/desktop"
		}},
		{"broadcast", payloadText(map[string]string{memberKind: `"broadcast"`, memberTo: `"*"`}), func(p *Payload) {
			p.Kind, p.To = KindBroadcast, "*"
		}},
		{"a topic that looks like a peer name", payloadText(map[string]string{memberTo: `"alice/laptop"`}), func(p *Payload) {
			p.To = "alice/laptop"
		}},
		{"empty source", payloadText(map[string]string{memberSource: `""`}), func(p *Payload) { p.Source = "" }},
		{"ts with a fraction and an offset", payloadText(map[string]string{memberTS: `"2026-11-27T12:00:00.123456789+02:00"`}), func(p *Payload) {
			p.TS = "2026-11-27T12:00:00.123456789+02:00"
		}},
		{"null body", payloadText(map[string]string{memberBody: `null`}), func(p *Payload) { p.Body = json.RawMessage(`null`) }},
		{"string body", payloadText(map[string]string{memberBody: `"text"`}), func(p *Payload) { p.Body = json.RawMessage(`"text"`) }},
		{"body kept with its inner whitespace", payloadText(map[string]string{memberBody: "{ \"z\" : 1,\n\"a\" : [ ] }"}), func(p *Payload) {
			p.Body = json.RawMessage("{ \"z\" : 1,\n\"a\" : [ ] }")
		}},
		{"repeated member inside the body", payloadText(map[string]string{memberBody: `{"from":1,"from":2}`}), func(p *Payload) {
			p.Body = json.RawMessage(`{"from":1,"from":2}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := basePayload()
			want.Body = json.RawMessage(`{"text":"hi"}`)
			if tc.want != nil {
				tc.want(&want)
			}
			got, err := ParsePayload([]byte(tc.raw))
			if err != nil {
				t.Fatalf("ParsePayload: %v\n%s", err, tc.raw)
			}
			if !payloadEqual(got, want) {
				t.Fatalf("ParsePayload =\n%+v (body %s)\nwant\n%+v (body %s)", got, got.Body, want, want.Body)
			}
		})
	}
}

func TestParsePayloadRejects(t *testing.T) {
	type rejection struct {
		name    string
		raw     string
		wantErr error
	}
	cases := []rejection{
		// Not a payload text at all.
		{"empty", ``, ErrInvalidPayload},
		{"invalid UTF-8 in the body", payloadText(map[string]string{memberBody: "\"\xff\xfe\""}), ErrInvalidPayload},
		{"invalid UTF-8 in a name", payloadText(map[string]string{memberSource: "\"peer\xc3\""}), ErrInvalidPayload},
		{"truncated JSON", referencePayload[:len(referencePayload)-1], ErrInvalidPayload},
		{"trailing comma", strings.TrimSuffix(payloadText(nil), "}") + ",}", ErrInvalidPayload},
		{"a JSON array", `[` + referencePayload + `]`, ErrInvalidPayload},
		{"a JSON string", `"payload"`, ErrInvalidPayload},
		{"null", `null`, ErrInvalidPayload},
		{"two objects", referencePayload + referencePayload, ErrInvalidPayload},
		{"data after the object", referencePayload + ` x`, ErrInvalidPayload},
		{"empty object", `{}`, ErrInvalidPayload},

		// A repeated top-level member name.
		{"repeated from", strings.Replace(payloadText(nil), `"from":"alice/laptop"`, `"from":"alice/laptop","from":"mallory/laptop"`, 1), ErrInvalidPayload},
		{"repeated from with identical values", strings.Replace(payloadText(nil), `"from":"alice/laptop"`, `"from":"alice/laptop","from":"alice/laptop"`, 1), ErrInvalidPayload},
		{"repeated from at the end", strings.TrimSuffix(payloadText(nil), "}") + `,"from":"mallory/laptop"}`, ErrInvalidPayload},
		{"repeated from spelled with an escape", strings.TrimSuffix(payloadText(nil), "}") + `,"fr\u006fm":"mallory/laptop"}`, ErrInvalidPayload},
		{"repeated body", strings.TrimSuffix(payloadText(nil), "}") + `,"body":{"text":"other"}}`, ErrInvalidPayload},
		{"repeated id", strings.TrimSuffix(payloadText(nil), "}") + `,"id":"7f3c9a1e52b84d06a1c2e3f405162738"}`, ErrInvalidPayload},

		// Unknown members. Member names are matched exactly, case included.
		{"unknown member", strings.TrimSuffix(payloadText(nil), "}") + `,"hmac":"00"}`, ErrInvalidPayload},
		{"member name in another case", strings.Replace(payloadText(nil), `"from":`, `"From":`, 1), ErrInvalidPayload},
		{"empty member name", strings.TrimSuffix(payloadText(nil), "}") + `,"":1}`, ErrInvalidPayload},

		// A member of the wrong JSON type.
		{"id is a number", payloadText(map[string]string{memberID: `1234567890`}), ErrInvalidPayload},
		{"from is null", payloadText(map[string]string{memberFrom: `null`}), ErrInvalidPayload},
		{"to is an object", payloadText(map[string]string{memberTo: `{"name":"conflict/widgets/12+15"}`}), ErrInvalidPayload},
		{"kind is an array", payloadText(map[string]string{memberKind: `["topic"]`}), ErrInvalidPayload},
		{"ts is a number", payloadText(map[string]string{memberTS: `1795773600`}), ErrInvalidPayload},
		{"source is true", payloadText(map[string]string{memberSource: `true`}), ErrInvalidPayload},
		{"protocol_version is a number", payloadText(map[string]string{memberProtocolVersion: `2`}), ErrInvalidPayload},

		// The version is matched exactly.
		{"version v1", payloadText(map[string]string{memberProtocolVersion: `"v1"`}), ErrInvalidPayload},
		{"version V2", payloadText(map[string]string{memberProtocolVersion: `"V2"`}), ErrInvalidPayload},
		{"version v2.1", payloadText(map[string]string{memberProtocolVersion: `"v2.1"`}), ErrInvalidPayload},
		{"empty version", payloadText(map[string]string{memberProtocolVersion: `""`}), ErrInvalidPayload},

		// kind and to must fit together.
		{"unknown kind", payloadText(map[string]string{memberKind: `"msg"`}), ErrInvalidPayload},
		{"empty kind", payloadText(map[string]string{memberKind: `""`}), ErrInvalidPayload},
		{"topic addressed to *", payloadText(map[string]string{memberTo: `"*"`}), ErrInvalidPayload},
		{"direct addressed to *", payloadText(map[string]string{memberKind: `"direct"`, memberTo: `"*"`}), ErrInvalidPayload},
		{"broadcast addressed to a topic", payloadText(map[string]string{memberKind: `"broadcast"`}), ErrInvalidPayload},
		{"broadcast addressed to a peer", payloadText(map[string]string{memberKind: `"broadcast"`, memberTo: `"bob/desktop"`}), ErrInvalidPayload},
		{"broadcast addressed to nobody", payloadText(map[string]string{memberKind: `"broadcast"`, memberTo: `""`}), ErrInvalidPayload},

		// Malformed and non-canonical names.
		{"short id", payloadText(map[string]string{memberID: `"1234567"`}), ErrInvalidName},
		{"id with a slash", payloadText(map[string]string{memberID: `"1234/5678"`}), ErrInvalidName},
		{"from without a session", payloadText(map[string]string{memberFrom: `"alice"`}), ErrInvalidName},
		{"from with an uppercase login", payloadText(map[string]string{memberFrom: `"Alice/laptop"`}), ErrInvalidName},
		{"from with an uppercase session", payloadText(map[string]string{memberFrom: `"alice/Laptop"`}), ErrInvalidName},
		{"from with an angle bracket", payloadText(map[string]string{memberFrom: `"alice/lap<top"`}), ErrInvalidName},
		{"from that is *", payloadText(map[string]string{memberFrom: `"*"`}), ErrInvalidName},
		{"empty topic", payloadText(map[string]string{memberTo: `""`}), ErrInvalidName},
		{"topic with a space", payloadText(map[string]string{memberTo: `"has space"`}), ErrInvalidName},
		{"topic with a newline", payloadText(map[string]string{memberTo: `"line\nbreak"`}), ErrInvalidName},
		{"direct to a name without a session", payloadText(map[string]string{memberKind: `"direct"`, memberTo: `"bob"`}), ErrInvalidName},
		{"direct to an uppercase login", payloadText(map[string]string{memberKind: `"direct"`, memberTo: `"Bob/desktop"`}), ErrInvalidName},
		{"source with a quote", payloadText(map[string]string{memberSource: `"peer\"bus"`}), ErrInvalidName},
		{"source too long", payloadText(map[string]string{memberSource: `"` + strings.Repeat("s", 65) + `"`}), ErrInvalidName},

		// ts must be RFC 3339.
		{"ts is a date", payloadText(map[string]string{memberTS: `"2026-11-27"`}), ErrInvalidPayload},
		{"ts with a space", payloadText(map[string]string{memberTS: `"2026-11-27 10:00:00Z"`}), ErrInvalidPayload},
		{"ts without a zone", payloadText(map[string]string{memberTS: `"2026-11-27T10:00:00"`}), ErrInvalidPayload},
		{"ts in words", payloadText(map[string]string{memberTS: `"yesterday"`}), ErrInvalidPayload},
		{"empty ts", payloadText(map[string]string{memberTS: `""`}), ErrInvalidPayload},
	}
	// Every member is required.
	for _, name := range payloadMembers {
		cases = append(cases, rejection{"missing " + name, payloadText(map[string]string{name: ""}), ErrInvalidPayload})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePayload([]byte(tc.raw))
			if err == nil {
				t.Fatalf("ParsePayload accepted it: %+v\n%s", got, tc.raw)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want it to wrap %v", err, tc.wantErr)
			}
			if errors.Is(tc.wantErr, ErrInvalidPayload) && errors.Is(err, ErrInvalidName) {
				t.Fatalf("error = %v wraps ErrInvalidName too, want ErrInvalidPayload only", err)
			}
			if !payloadEqual(got, Payload{}) {
				t.Fatalf("a rejection returned a non-zero payload: %+v", got)
			}
		})
	}
}

// TestParsePayloadErrorIsBounded: an oversized unknown member name or value
// is not repeated in full in the error.
func TestParsePayloadErrorIsBounded(t *testing.T) {
	huge := strings.Repeat("x", 100000)
	for name, raw := range map[string]string{
		"unknown member": strings.TrimSuffix(payloadText(nil), "}") + `,"` + huge + `":1}`,
		"version":        payloadText(map[string]string{memberProtocolVersion: `"` + huge + `"`}),
		"kind":           payloadText(map[string]string{memberKind: `"` + huge + `"`}),
		"ts":             payloadText(map[string]string{memberTS: `"` + huge + `"`}),
		"topic":          payloadText(map[string]string{memberTo: `"` + huge + `"`}),
	} {
		_, err := ParsePayload([]byte(raw))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(err.Error()) > 400 {
			t.Errorf("%s: error is %d bytes long, want it bounded", name, len(err.Error()))
		}
	}
}

func TestNewMessageID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := NewMessageID()
		if err := ValidateMessageID(id); err != nil {
			t.Fatalf("NewMessageID() = %q is not a valid id: %v", id, err)
		}
		if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
			t.Fatalf("NewMessageID() = %q, want 32 lowercase hex characters", id)
		}
		if seen[id] {
			t.Fatalf("NewMessageID() repeated %q", id)
		}
		seen[id] = true
	}
}
