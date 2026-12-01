package trust

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/hmac"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

var (
	secret      = []byte("0123456789abcdef0123456789abcdef")
	otherSecret = []byte("fedcba9876543210fedcba9876543210")
)

const (
	alice = "alice/laptop"
	bob   = "bob/desktop"
	carol = "carol/server"
	topic = "conflict/widgets/12+15"
	msgID = "7f3c9a1e52b84d06a1c2e3f405162738"

	// algFuture stands for an algorithm this build has no verifier for.
	algFuture = "sshsig"
)

// record builds a consistent message record for a payload from alice: what an
// honest broker returns. sign may be nil for an unsigned message.
func record(t *testing.T, kind wire.Kind, to string, sign Signer) wire.Message {
	t.Helper()
	raw, err := wire.BuildPayload(wire.Payload{
		ID:     msgID,
		From:   alice,
		To:     to,
		Kind:   kind,
		TS:     "2026-11-27T10:00:00Z",
		Source: "peer-bus",
		Body:   json.RawMessage(`{"text":"taking the parser change, rebasing after yours"}`),
	})
	if err != nil {
		t.Fatalf("BuildPayload: %v", err)
	}
	p, err := wire.ParsePayload(raw)
	if err != nil {
		t.Fatalf("ParsePayload: %v", err)
	}
	msg := wire.Message{
		ID:      msgID,
		Log:     wire.LogRefFor(p),
		Seq:     7,
		Payload: string(raw),
		Attestation: wire.Attestation{
			From:       alice,
			SigCheck:   wire.SigCheckNone,
			ReceivedAt: time.Date(2026, 11, 27, 10, 0, 1, 0, time.UTC),
		},
	}
	if sign != nil {
		sig, err := sign.Sign(raw)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		msg.Sig = &sig
		msg.Attestation.SigCheck = wire.SigCheckUnverified
	}
	return msg
}

func signer(t *testing.T, secret []byte) HMACSigner {
	t.Helper()
	s, err := NewHMACSigner(secret)
	if err != nil {
		t.Fatalf("NewHMACSigner: %v", err)
	}
	return s
}

func verifier(t *testing.T, secret []byte) HMACVerifier {
	t.Helper()
	v, err := NewHMACVerifier(secret)
	if err != nil {
		t.Fatalf("NewHMACVerifier: %v", err)
	}
	return v
}

// stubVerifier is a verifier of any algorithm with a fixed answer. It records
// what it was asked to verify.
type stubVerifier struct {
	alg     string
	err     error
	binding Binding
	calls   int
	from    string
	raw     string
}

func (s *stubVerifier) Alg() string { return s.alg }

func (s *stubVerifier) Verify(_ context.Context, payload []byte, _ wire.Sig, from string) (Binding, error) {
	s.calls++
	s.from = from
	s.raw = string(payload)
	return s.binding, s.err
}

func TestClassify(t *testing.T) {
	right := verifier(t, secret)
	wrong := verifier(t, otherSecret)
	errStub := errors.New("stub says no")

	cases := []struct {
		name string
		// msg builds the record, starting from a consistent one.
		msg       func(t *testing.T) wire.Message
		self      string
		verifiers []Verifier

		wantTier Tier
		wantAlg  string
		// wantNote is matched as a substring; empty means the note is empty.
		wantNote string
		// wantNoPayload: the payload did not parse, so Result.Payload is zero.
		wantNoPayload bool
	}{
		// rule 1: the record contradicts itself
		{
			name: "unparsable payload",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Payload = "not json"
				return m
			},
			self:          bob,
			wantTier:      TierInvalid,
			wantNote:      "payload does not parse",
			wantNoPayload: true,
		},
		{
			name: "empty payload",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Payload = ""
				return m
			},
			self:          bob,
			wantTier:      TierInvalid,
			wantNote:      "payload does not parse",
			wantNoPayload: true,
		},
		{
			name: "payload with a repeated from member",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Payload = strings.Replace(m.Payload, `"from":"alice/laptop"`, `"from":"alice/laptop","from":"carol/server"`, 1)
				return m
			},
			self:          bob,
			wantTier:      TierInvalid,
			wantNote:      "payload does not parse",
			wantNoPayload: true,
		},
		{
			name: "payload of protocol v1",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Payload = strings.Replace(m.Payload, `"protocol_version":"v2"`, `"protocol_version":"v1"`, 1)
				return m
			},
			self:          bob,
			wantTier:      TierInvalid,
			wantNote:      "payload does not parse",
			wantNoPayload: true,
		},
		{
			name: "unparsable payload stays invalid with a valid-looking signature",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Payload = "not json"
				sig, err := signer(t, secret).Sign([]byte(m.Payload))
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				m.Sig = &sig
				return m
			},
			self:          bob,
			verifiers:     []Verifier{right},
			wantTier:      TierInvalid,
			wantAlg:       wire.AlgHMAC,
			wantNote:      "payload does not parse",
			wantNoPayload: true,
		},
		{
			name: "id mismatch",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.ID = "00000000000000000000000000000000"
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "is not the record id",
		},
		{
			name: "id mismatch wins over a good signature",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.ID = "00000000000000000000000000000000"
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "is not the record id",
		},
		{
			name: "from differs from the attestation",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Attestation.From = carol
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "is not the attested sender",
		},
		{
			name: "from differs from the attestation, good signature",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Attestation.From = carol
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "is not the attested sender",
		},
		{
			name: "empty attestation",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Attestation = wire.Attestation{}
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "is not the attested sender",
		},
		{
			name: "topic message filed under another topic",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Log.Name = "another/topic"
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "the record is in log",
		},
		{
			name: "topic message filed as a direct message",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Log = wire.LogRef{Kind: wire.KindDirect, Name: bob}
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "the record is in log",
		},
		{
			name: "topic message filed in the broadcast log",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Log = wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "the record is in log",
		},
		{
			name: "log kind differs, name is the same",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Log.Kind = wire.KindDirect
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "the record is in log",
		},
		{
			name: "empty log ref",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindBroadcast, wire.BroadcastTo, nil)
				m.Log = wire.LogRef{}
				return m
			},
			self:     bob,
			wantTier: TierInvalid,
			wantNote: "the record is in log",
		},
		{
			name: "signed direct message replayed into another inbox",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindDirect, bob, signer(t, secret))
				m.Log.Name = carol
				return m
			},
			self:      carol,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "the record is in log",
		},
		{
			name:      "direct message for another session, received by self",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, signer(t, secret)) },
			self:      carol,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "direct message addressed to",
		},
		{
			name:     "unsigned direct message for another session, received by self",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, nil) },
			self:     carol,
			wantTier: TierInvalid,
			wantNote: "direct message addressed to",
		},
		{
			name:     "direct message for another session of the same login",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, nil) },
			self:     "bob/laptop",
			wantTier: TierInvalid,
			wantNote: "direct message addressed to",
		},
		{
			name:      "direct message for another session, looked up by id",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, signer(t, secret)) },
			self:      "",
			verifiers: []Verifier{right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name:     "unsigned direct message, looked up by id",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, nil) },
			self:     "",
			wantTier: TierAttested,
		},

		// rule 2: no signature
		{
			name:     "unsigned topic message",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, nil) },
			self:     bob,
			wantTier: TierAttested,
		},
		{
			name:      "unsigned topic message with a verifier configured",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, nil) },
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierAttested,
		},
		{
			name:     "unsigned direct message to self",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, nil) },
			self:     bob,
			wantTier: TierAttested,
		},
		{
			name:     "unsigned broadcast",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindBroadcast, wire.BroadcastTo, nil) },
			self:     bob,
			wantTier: TierAttested,
		},
		{
			name: "unsigned message the broker calls verified",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Attestation.SigCheck = wire.SigCheckVerified
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierAttested,
		},

		// rule 3: a verifier for the algorithm decides
		{
			name:      "signed topic message, right secret",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name:      "signed direct message to self, right secret",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindDirect, bob, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name: "signed broadcast, right secret",
			msg: func(t *testing.T) wire.Message {
				return record(t, wire.KindBroadcast, wire.BroadcastTo, signer(t, secret))
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name:      "signed with the wrong secret",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, otherSecret)) },
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name: "payload changed after signing",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Payload = strings.Replace(m.Payload, "taking the parser change", "dropping the parser change", 1)
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name: "payload re-encoded after signing",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Payload = strings.Replace(m.Payload, `"body":{`, `"body": {`, 1)
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name: "signature value is not hex",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Sig.Value = "not-hex"
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name: "signature value is empty",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Sig.Value = ""
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name:      "one of two verifiers of the algorithm accepts",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{wrong, right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name:      "every verifier of the algorithm refuses",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{wrong, &stubVerifier{alg: wire.AlgHMAC, err: errStub}},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name:      "a verifier of another algorithm is not consulted",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{&stubVerifier{alg: algFuture, err: errStub}, right},
			wantTier:  TierSigned,
			wantAlg:   wire.AlgHMAC,
		},
		{
			name:      "a verifier without a secret refuses",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{HMACVerifier{}},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},
		{
			name: "the broker calling it verified does not make it signed",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, otherSecret))
				m.Attestation.SigCheck = wire.SigCheckVerified
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierInvalid,
			wantAlg:   wire.AlgHMAC,
			wantNote:  "signature check failed",
		},

		// rule 4: nobody here can check the signature
		{
			name:     "signature present, no verifier",
			msg:      func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:     bob,
			wantTier: TierAttested,
			wantAlg:  wire.AlgHMAC,
			wantNote: NoteSigUnchecked,
		},
		{
			name:      "signature present, only a nil verifier",
			msg:       func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, signer(t, secret)) },
			self:      bob,
			verifiers: []Verifier{nil},
			wantTier:  TierAttested,
			wantAlg:   wire.AlgHMAC,
			wantNote:  NoteSigUnchecked,
		},
		{
			name: "unknown algorithm",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Sig = &wire.Sig{Alg: algFuture, Value: "AAAA"}
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierAttested,
			wantAlg:   algFuture,
			wantNote:  NoteSigUnchecked,
		},
		{
			name: "algorithm name differs in case only",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, signer(t, secret))
				m.Sig.Alg = "HMAC-SHA256"
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierAttested,
			wantAlg:   "HMAC-SHA256",
			wantNote:  NoteSigUnchecked,
		},
		{
			name: "signature object without an algorithm",
			msg: func(t *testing.T) wire.Message {
				m := record(t, wire.KindTopic, topic, nil)
				m.Sig = &wire.Sig{}
				return m
			},
			self:      bob,
			verifiers: []Verifier{right},
			wantTier:  TierAttested,
			wantNote:  NoteSigUnchecked,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.msg(t)
			got := Classify(msg, tc.self, tc.verifiers...)
			if got.Tier != tc.wantTier {
				t.Fatalf("tier = %q (note %q), want %q", got.Tier, got.Note, tc.wantTier)
			}
			if got.SigAlg != tc.wantAlg {
				t.Errorf("SigAlg = %q, want %q", got.SigAlg, tc.wantAlg)
			}
			switch {
			case tc.wantNote == "" && got.Note != "":
				t.Errorf("Note = %q, want it empty", got.Note)
			case !strings.Contains(got.Note, tc.wantNote):
				t.Errorf("Note = %q, want it to contain %q", got.Note, tc.wantNote)
			}
			if tc.wantNoPayload {
				if got.Payload.ID != "" || got.Payload.From != "" || got.Payload.Body != nil {
					t.Errorf("Payload = %+v, want the zero value", got.Payload)
				}
				return
			}
			if got.Payload.ID != msgID || got.Payload.From != alice {
				t.Errorf("Payload = %+v, want the parsed payload", got.Payload)
			}
			if want := `{"text":"`; !strings.HasPrefix(string(got.Payload.Body), want) {
				t.Errorf("Payload.Body = %s, want it to start with %s", got.Payload.Body, want)
			}
		})
	}
}

// TestClassifyVerifierInput: a verifier gets the payload text exactly as the
// record carries it, and the payload's sender.
func TestClassifyVerifierInput(t *testing.T) {
	// A payload that is valid but not in the reference encoding: another
	// member order and whitespace a re-encoder would drop.
	payload := "{ \"body\" : { \"b\" : 1 , \"a\" : \"<&>\" } ,\n \"source\":\"\",\"ts\":\"2026-11-27T10:00:00+02:00\"," +
		"\"kind\":\"topic\",\"to\":\"" + topic + "\",\"from\":\"" + alice + "\",\"id\":\"" + msgID + "\",\"protocol_version\":\"v2\" }"
	msg := wire.Message{
		ID:          msgID,
		Log:         wire.LogRef{Kind: wire.KindTopic, Name: topic},
		Seq:         1,
		Payload:     payload,
		Sig:         &wire.Sig{Alg: algFuture, Value: "AAAA"},
		Attestation: wire.Attestation{From: alice, SigCheck: wire.SigCheckUnverified},
	}

	stub := &stubVerifier{alg: algFuture}
	got := Classify(msg, bob, stub)
	if got.Tier != TierSigned {
		t.Fatalf("tier = %q (note %q), want %q", got.Tier, got.Note, TierSigned)
	}
	if got.SigAlg != algFuture {
		t.Errorf("SigAlg = %q, want %q", got.SigAlg, algFuture)
	}
	if stub.calls != 1 {
		t.Fatalf("the verifier was called %d times, want 1", stub.calls)
	}
	if stub.raw != payload {
		t.Errorf("the verifier got\n%s\nwant the received text\n%s", stub.raw, payload)
	}
	if stub.from != alice {
		t.Errorf("the verifier got from %q, want %q", stub.from, alice)
	}

	// The same text under a real HMAC signature: signed over these bytes.
	sig, err := signer(t, secret).Sign([]byte(payload))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	msg.Sig = &sig
	if got := Classify(msg, bob, verifier(t, secret)); got.Tier != TierSigned {
		t.Fatalf("tier = %q (note %q), want %q", got.Tier, got.Note, TierSigned)
	}
}

// TestClassifyInvalidSkipsVerifiers: a record that fails rule 1 is never
// handed to a verifier.
func TestClassifyInvalidSkipsVerifiers(t *testing.T) {
	stub := &stubVerifier{alg: wire.AlgHMAC}
	msg := record(t, wire.KindDirect, bob, signer(t, secret))
	if got := Classify(msg, carol, stub); got.Tier != TierInvalid {
		t.Fatalf("tier = %q, want %q", got.Tier, TierInvalid)
	}
	if stub.calls != 0 {
		t.Fatalf("the verifier was called %d times, want 0", stub.calls)
	}
}

// TestClassifyNoteIsBounded: a note repeats values of the record, which the
// broker controls, so an oversized one must not produce an oversized note.
func TestClassifyNoteIsBounded(t *testing.T) {
	huge := strings.Repeat("x", 1<<20)
	cases := []struct {
		name string
		edit func(m *wire.Message)
		self string
	}{
		{"record id", func(m *wire.Message) { m.ID = huge }, bob},
		{"attested sender", func(m *wire.Message) { m.Attestation.From = huge }, bob},
		{"log name", func(m *wire.Message) { m.Log.Name = huge }, bob},
		{"log kind", func(m *wire.Message) { m.Log.Kind = wire.Kind(huge) }, bob},
		{"self", func(*wire.Message) {}, huge},
		{"payload", func(m *wire.Message) { m.Payload = `{"` + huge + `":1}` }, bob},
		{"signature algorithm", func(m *wire.Message) { m.Sig = &wire.Sig{Alg: huge} }, bob},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := record(t, wire.KindDirect, bob, nil)
			tc.edit(&msg)
			got := Classify(msg, tc.self, verifier(t, secret))
			if len(got.Note) > 1024 {
				t.Fatalf("note is %d bytes long", len(got.Note))
			}
		})
	}
}

func TestHMACSigner(t *testing.T) {
	payload := []byte(`{"any":"bytes"}`)
	sig, err := signer(t, secret).Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.Alg != wire.AlgHMAC {
		t.Errorf("Alg = %q, want %q", sig.Alg, wire.AlgHMAC)
	}
	want, err := hmac.Sign(secret, payload)
	if err != nil {
		t.Fatalf("hmac.Sign: %v", err)
	}
	if sig.Value != want {
		t.Errorf("Value = %q, want %q", sig.Value, want)
	}

	if _, err := (HMACSigner{}).Sign(payload); !errors.Is(err, hmac.ErrShortSecret) {
		t.Errorf("zero HMACSigner: Sign error = %v, want ErrShortSecret", err)
	}
}

func TestHMACConstructorsRejectShortSecret(t *testing.T) {
	cases := []struct {
		name   string
		secret []byte
		want   error
	}{
		{"nil", nil, hmac.ErrShortSecret},
		{"empty", []byte{}, hmac.ErrShortSecret},
		{"one byte short", secret[:hmac.MinSecretLen-1], hmac.ErrShortSecret},
		{"minimum length", secret, nil},
		{"longer", append([]byte("extra-"), secret...), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewHMACSigner(tc.secret); !errors.Is(err, tc.want) {
				t.Errorf("NewHMACSigner error = %v, want %v", err, tc.want)
			}
			if _, err := NewHMACVerifier(tc.secret); !errors.Is(err, tc.want) {
				t.Errorf("NewHMACVerifier error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestHMACConstructorsCopyTheSecret: changing the caller's slice afterwards
// does not change what the signer and the verifier use.
func TestHMACConstructorsCopyTheSecret(t *testing.T) {
	key := append([]byte(nil), secret...)
	s, err := NewHMACSigner(key)
	if err != nil {
		t.Fatalf("NewHMACSigner: %v", err)
	}
	v, err := NewHMACVerifier(key)
	if err != nil {
		t.Fatalf("NewHMACVerifier: %v", err)
	}
	for i := range key {
		key[i] = 0
	}
	payload := []byte("payload")
	sig, err := s.Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := verifier(t, secret).Verify(context.Background(), payload, sig, alice); err != nil {
		t.Errorf("the signer no longer signs with the original secret: %v", err)
	}
	want, err := signer(t, secret).Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := v.Verify(context.Background(), payload, want, alice); err != nil {
		t.Errorf("the verifier no longer verifies with the original secret: %v", err)
	}
}

func TestHMACVerifier(t *testing.T) {
	v := verifier(t, secret)
	if v.Alg() != wire.AlgHMAC {
		t.Fatalf("Alg = %q, want %q", v.Alg(), wire.AlgHMAC)
	}
	payload := []byte(`{"any":"bytes"}`)
	good, err := signer(t, secret).Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	foreign, err := signer(t, otherSecret).Sign(payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	cases := []struct {
		name     string
		verifier HMACVerifier
		payload  []byte
		sig      wire.Sig
		from     string
		want     error
	}{
		{"good signature", v, payload, good, alice, nil},
		{"the sender plays no part", v, payload, good, "", nil},
		{"tampered payload", v, []byte(`{"any":"other"}`), good, alice, hmac.ErrVerify},
		{"signature of another secret", v, payload, foreign, alice, hmac.ErrVerify},
		{"value is not hex", v, payload, wire.Sig{Alg: wire.AlgHMAC, Value: "zz"}, alice, hmac.ErrBadHex},
		{"another algorithm", v, payload, wire.Sig{Alg: algFuture, Value: good.Value}, alice, ErrWrongAlg},
		{"no algorithm", v, payload, wire.Sig{Value: good.Value}, alice, ErrWrongAlg},
		{"zero verifier", HMACVerifier{}, payload, good, alice, hmac.ErrShortSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.verifier.Verify(context.Background(), tc.payload, tc.sig, tc.from)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestSurfacedPromotesResult: a Surfaced reads like its Result, so a surface
// asks it for the tier and the payload directly.
func TestSurfacedPromotesResult(t *testing.T) {
	msg := record(t, wire.KindTopic, topic, signer(t, secret))
	s := Surfaced{Message: msg, Result: Classify(msg, bob, verifier(t, secret))}
	if s.Tier != TierSigned {
		t.Errorf("Tier = %q, want %q", s.Tier, TierSigned)
	}
	if s.SigAlg != wire.AlgHMAC {
		t.Errorf("SigAlg = %q, want %q", s.SigAlg, wire.AlgHMAC)
	}
	if s.Payload.From != alice || s.Message.ID != s.Payload.ID {
		t.Errorf("Payload = %+v, Message.ID = %q", s.Payload, s.Message.ID)
	}
}
