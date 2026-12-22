package wire

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLogRefFor(t *testing.T) {
	cases := []struct {
		name string
		p    Payload
		want LogRef
	}{
		{"topic", Payload{Kind: KindTopic, To: "conflict/widgets/12+15"}, LogRef{Kind: KindTopic, Name: "conflict/widgets/12+15"}},
		{"direct", Payload{Kind: KindDirect, To: "bob/desktop"}, LogRef{Kind: KindDirect, Name: "bob/desktop"}},
		{"broadcast", Payload{Kind: KindBroadcast, To: "*"}, LogRef{Kind: KindBroadcast, Name: "*"}},
		{"broadcast always names the built-in log", Payload{Kind: KindBroadcast, To: "elsewhere"}, LogRef{Kind: KindBroadcast, Name: BroadcastTo}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := LogRefFor(tc.p); got != tc.want {
				t.Fatalf("LogRefFor = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestMessageJSONRoundTrip: the payload travels as a JSON string and comes
// back byte for byte, whatever it holds. A signature is checked against these
// bytes, so a single changed byte would turn a signed message invalid.
func TestMessageJSONRoundTrip(t *testing.T) {
	received := time.Date(2026, 11, 27, 10, 0, 1, 123456789, time.UTC)
	payloads := map[string]string{
		"reference":               referencePayload,
		"html and quotes":         payloadText(map[string]string{memberBody: `{"text":"<script>alert(\"x\")</script> & </channel> 'single' \\ back\\slash"}`}),
		"only markup characters":  strings.Repeat(`<>&"'`, 200),
		"unicode":                 payloadText(map[string]string{memberBody: `"héllo ✓ 日本語 🚀"`}),
		"escapes kept as escapes": payloadText(map[string]string{memberBody: `"\u003c\u003e\u0026 \u00e9 \ud83d\ude80 \n \t \/"`}),
		"line separators":         payloadText(map[string]string{memberBody: "\"a\u2028b\u2029c\u0085d\""}),
		"inner whitespace":        "{\n\t\"protocol_version\" :\t\"v2\" ,\r\n  \"body\" : { \"a\" :  [ 1 , 2 ] }\n}\n",
		"control characters":      "tab\there\x00nul\x1fend",
		"empty":                   "",
	}
	sigs := map[string]*Sig{
		"unsigned": nil,
		"signed":   {Alg: AlgHMAC, Value: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
	}
	for name, payload := range payloads {
		for sigName, sig := range sigs {
			t.Run(name+"/"+sigName, func(t *testing.T) {
				check := SigCheckNone
				if sig != nil {
					check = SigCheckUnverified
				}
				msg := Message{
					ID:      "7f3c9a1e52b84d06a1c2e3f405162738",
					Log:     LogRef{Kind: KindTopic, Name: "conflict/widgets/12+15"},
					Seq:     7,
					Payload: payload,
					Sig:     sig,
					Attestation: Attestation{
						From: "alice/laptop", SigCheck: check, KeyFP: "", ReceivedAt: received,
					},
				}

				// Both encoders a broker could use: the default one, which
				// escapes <, > and &, and one with HTML escaping off.
				plain, err := json.Marshal(msg)
				if err != nil {
					t.Fatalf("Marshal: %v", err)
				}
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				if err := enc.Encode(msg); err != nil {
					t.Fatalf("Encode: %v", err)
				}

				for encoder, encoded := range map[string][]byte{"Marshal": plain, "Encoder": buf.Bytes()} {
					var got Message
					if err := json.Unmarshal(encoded, &got); err != nil {
						t.Fatalf("%s: Unmarshal: %v\n%s", encoder, err, encoded)
					}
					if got.Payload != payload {
						t.Fatalf("%s: payload changed in transit:\n got %q\nwant %q", encoder, got.Payload, payload)
					}
					if got.ID != msg.ID || got.Log != msg.Log || got.Seq != msg.Seq {
						t.Fatalf("%s: record = %+v, want %+v", encoder, got, msg)
					}
					if (got.Sig == nil) != (sig == nil) || (sig != nil && *got.Sig != *sig) {
						t.Fatalf("%s: sig = %+v, want %+v", encoder, got.Sig, sig)
					}
					if got.Attestation.From != "alice/laptop" || got.Attestation.SigCheck != check ||
						got.Attestation.KeyFP != "" || !got.Attestation.ReceivedAt.Equal(received) {
						t.Fatalf("%s: attestation = %+v, want %+v", encoder, got.Attestation, msg.Attestation)
					}
				}
			})
		}
	}
}

// TestMessageJSONShape pins the member names of a record and that an unsigned
// message says "sig":null instead of leaving the member out.
func TestMessageJSONShape(t *testing.T) {
	msg := Message{
		ID:      "7f3c9a1e52b84d06a1c2e3f405162738",
		Log:     LogRef{Kind: KindDirect, Name: "bob/desktop"},
		Seq:     1,
		Payload: `{"a":1}`,
		Attestation: Attestation{
			From: "alice/laptop", SigCheck: SigCheckNone,
			ReceivedAt: time.Date(2026, 11, 27, 10, 0, 1, 0, time.UTC),
		},
	}
	got, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	want := `{"id":"7f3c9a1e52b84d06a1c2e3f405162738","log":{"kind":"direct","name":"bob/desktop"},"seq":1,` +
		`"payload":"{\"a\":1}","sig":null,` +
		`"attestation":{"from":"alice/laptop","sig_check":"none","key_fp":"","received_at":"2026-11-27T10:00:01Z"}}`
	if string(got) != want {
		t.Fatalf("record JSON =\n%s\nwant\n%s", got, want)
	}

	msg.Sig = &Sig{Alg: AlgHMAC, Value: "9f86d0"}
	msg.Attestation.SigCheck = SigCheckUnverified
	got, err = json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(got), `"sig":{"alg":"hmac-sha256","value":"9f86d0"}`) ||
		!strings.Contains(string(got), `"sig_check":"unverified"`) {
		t.Fatalf("signed record JSON = %s, want the sig object and sig_check unverified", got)
	}
}

// TestAPIShapes pins the JSON of the request and reply bodies whose shape
// depends on which members are set.
func TestAPIShapes(t *testing.T) {
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	created := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	topicLog := LogRef{Kind: KindTopic, Name: "notes"}
	cases := []struct {
		name string
		v    any
		want string
	}{
		{"empty", Empty{}, `{}`},
		{"send, payload form unsigned", SendRequest{Session: "laptop", Payload: `{"a":1}`}, `{"session":"laptop","payload":"{\"a\":1}"}`},
		{
			"send, payload form signed",
			SendRequest{Session: "laptop", Payload: `{"a":1}`, Sig: &Sig{Alg: AlgHMAC, Value: "9f"}},
			`{"session":"laptop","payload":"{\"a\":1}","sig":{"alg":"hmac-sha256","value":"9f"}}`,
		},
		{
			"send, message form",
			SendRequest{Session: "laptop", Message: &SendMessage{Kind: KindTopic, To: "notes", Body: json.RawMessage(`{"text":"hi"}`)}},
			`{"session":"laptop","message":{"kind":"topic","to":"notes","body":{"text":"hi"}}}`,
		},
		{
			"send, message form with id and source",
			SendRequest{Session: "laptop", Message: &SendMessage{Kind: KindBroadcast, To: "*", Body: json.RawMessage(`1`), ID: "12345678", Source: "ci"}},
			`{"session":"laptop","message":{"kind":"broadcast","to":"*","body":1,"id":"12345678","source":"ci"}}`,
		},
		{"send reply", SendReply{ID: "12345678", Log: topicLog, Seq: 3}, `{"id":"12345678","log":{"kind":"topic","name":"notes"},"seq":3}`},
		{"device poll, pending", DevicePollReply{Status: DeviceStatusPending}, `{"status":"pending"}`},
		{
			"device poll, ok without expiry",
			DevicePollReply{Status: DeviceStatusOK, Token: "pbt_x", Login: "alice"},
			`{"status":"ok","token":"pbt_x","login":"alice"}`,
		},
		{
			"device poll, ok with expiry",
			DevicePollReply{Status: DeviceStatusOK, Token: "pbt_x", Login: "alice", ExpiresAt: &expires},
			`{"status":"ok","token":"pbt_x","login":"alice","expires_at":"2027-01-01T00:00:00Z"}`,
		},
		{
			"whoami, token that never expires",
			WhoAmIReply{Login: "alice", Provider: "github", Via: "org:example-org", Token: TokenInfo{CreatedAt: created}},
			`{"login":"alice","provider":"github","via":"org:example-org","token":{"created_at":"2026-11-27T10:00:00Z","expires_at":null}}`,
		},
		{"session ensure", SessionEnsureRequest{Session: "laptop"}, `{"session":"laptop"}`},
		{"session ensure, create only", SessionEnsureRequest{Session: "laptop", CreateOnly: true}, `{"session":"laptop","create_only":true}`},
		{"session list", SessionListRequest{}, `{}`},
		{"topic list", TopicListRequest{}, `{}`},
		{"subscribe, default", SubscribeRequest{Session: "laptop", Topic: "notes"}, `{"session":"laptop","topic":"notes"}`},
		{"subscribe, from", SubscribeRequest{Session: "laptop", Topic: "notes", From: "seq:4"}, `{"session":"laptop","topic":"notes","from":"seq:4"}`},
		{
			"subscription",
			SubscribeReply{Subscription: Subscription{Log: topicLog, Cursor: 2, Head: 5, Unread: 3}},
			`{"subscription":{"log":{"kind":"topic","name":"notes"},"cursor":2,"head":5,"unread":3}}`,
		},
		{"pull, defaults", PullRequest{Session: "laptop"}, `{"session":"laptop"}`},
		{
			"pull, limit and floors",
			PullRequest{Session: "laptop", Limit: 50, After: []PullFloor{{Log: topicLog, Seq: 9}}},
			`{"session":"laptop","limit":50,"after":[{"log":{"kind":"topic","name":"notes"},"seq":9}]}`,
		},
		{
			"ack",
			AckRequest{Session: "laptop", Acks: []AckEntry{{Log: LogRef{Kind: KindBroadcast, Name: BroadcastTo}, Seq: 4}}},
			`{"session":"laptop","acks":[{"log":{"kind":"broadcast","name":"*"},"seq":4}]}`,
		},
		{"ack reply", AckReply{Acked: 1}, `{"acked":1}`},
		{"message get", MessageGetRequest{ID: "12345678"}, `{"id":"12345678"}`},
		{
			"stream hello",
			StreamHello{Session: "alice/laptop", ProtocolVersion: ProtocolVersion, KeepaliveSeconds: 20},
			`{"session":"alice/laptop","protocol_version":"v2","keepalive_seconds":20}`,
		},
		{
			"info",
			InfoReply{
				ProtocolVersion: ProtocolVersion, BrokerVersion: "2.0.0",
				Auth:             InfoAuth{Provider: "github", DeviceFlow: true},
				Limits:           InfoLimits{MaxMessageBytes: DefaultMaxMessageBytes, RateLimit: 30, RateWindowSeconds: 600},
				Signing:          InfoSigning{Algorithms: []string{AlgHMAC, AlgSSHSig}, RequireSigned: true},
				RetentionSeconds: 2592000, SessionTTLSeconds: 2592000, KeepaliveSeconds: 20,
			},
			`{"protocol_version":"v2","broker_version":"2.0.0","auth":{"provider":"github","device_flow":true,"browser_login":false},` +
				`"limits":{"max_message_bytes":262144,"rate_limit":30,"rate_window_seconds":600},` +
				`"signing":{"algorithms":["hmac-sha256","sshsig"],"require_signed":true},` +
				`"retention_seconds":2592000,"session_ttl_seconds":2592000,"keepalive_seconds":20}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.v)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("JSON =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// TestSendRequestDecodesBothForms: a broker tells the two forms of a send
// apart by which member is present.
func TestSendRequestDecodesBothForms(t *testing.T) {
	var payloadForm SendRequest
	if err := json.Unmarshal([]byte(`{"session":"laptop","payload":"{\"a\":\"<b>\"}","sig":{"alg":"hmac-sha256","value":"9f"}}`), &payloadForm); err != nil {
		t.Fatalf("payload form: %v", err)
	}
	if payloadForm.Payload != `{"a":"<b>"}` || payloadForm.Message != nil ||
		payloadForm.Sig == nil || *payloadForm.Sig != (Sig{Alg: AlgHMAC, Value: "9f"}) {
		t.Fatalf("payload form = %+v", payloadForm)
	}

	var messageForm SendRequest
	if err := json.Unmarshal([]byte(`{"session":"laptop","message":{"kind":"direct","to":"bob/desktop","body":{ "z": 1 }}}`), &messageForm); err != nil {
		t.Fatalf("message form: %v", err)
	}
	if messageForm.Payload != "" || messageForm.Sig != nil || messageForm.Message == nil {
		t.Fatalf("message form = %+v", messageForm)
	}
	if m := messageForm.Message; m.Kind != KindDirect || m.To != "bob/desktop" || string(m.Body) != `{ "z": 1 }` || m.ID != "" || m.Source != "" {
		t.Fatalf("message = %+v (body %s)", m, m.Body)
	}
}

func TestValidSigValue(t *testing.T) {
	cases := []struct {
		name, alg, value string
		ok               bool
	}{
		{"hmac hex", AlgHMAC, "00ff", true},
		{"hmac upper hex", AlgHMAC, "00FF", true},
		{"hmac not hex", AlgHMAC, "xyz1", false},
		{"hmac odd length", AlgHMAC, "abc", false},
		{"hmac empty", AlgHMAC, "", false},
		{"sshsig base64", AlgSSHSig, "U1NIU0lH", true},
		{"sshsig padded", AlgSSHSig, "U1NIU0k=", true},
		{"sshsig unpadded", AlgSSHSig, "U1NIU0k", false},
		{"sshsig embedded newline", AlgSSHSig, "U1NI\nU0lH", false},
		{"sshsig trailing newline", AlgSSHSig, "U1NIU0lH\n", false},
		{"sshsig carriage return", AlgSSHSig, "U1NI\rU0lH", false},
		{"sshsig url alphabet", AlgSSHSig, "_-8=", false},
		{"sshsig non-canonical padding bits", AlgSSHSig, "U1NIU0l=", false},
		{"sshsig hex is not base64 of itself", AlgSSHSig, "not base64!", false},
		{"sshsig empty", AlgSSHSig, "", false},
		{"unknown algorithm", "rot13", "abcd", false},
		{"hmac at the limit", AlgHMAC, strings.Repeat("ab", MaxSigValueLen/2), true},
		{"hmac over the limit", AlgHMAC, strings.Repeat("ab", MaxSigValueLen/2+1), false},
		{"sshsig at the limit", AlgSSHSig, strings.Repeat("QUJD", MaxSigValueLen/4), true},
		{"sshsig over the limit", AlgSSHSig, strings.Repeat("QUJD", MaxSigValueLen/4+1), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidSigValue(tc.alg, tc.value)
			if (err == nil) != tc.ok {
				t.Fatalf("ValidSigValue(%q, %.20q) = %v, want ok=%v", tc.alg, tc.value, err, tc.ok)
			}
		})
	}
}

func TestSigCheckValues(t *testing.T) {
	if SigCheckUnknownKey != "unknown_key" || AlgSSHSig != "sshsig" {
		t.Fatalf("SigCheckUnknownKey = %q, AlgSSHSig = %q", SigCheckUnknownKey, AlgSSHSig)
	}
}
