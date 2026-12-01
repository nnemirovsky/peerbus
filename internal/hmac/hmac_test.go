package hmac

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secret is a fixed test key of exactly MinSecretLen bytes.
var secret = []byte("0123456789abcdef0123456789abcdef")

// referencePayload is the example payload of the protocol description
// (docs/wire-protocol.md, section 3).
const referencePayload = `{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"conflict/widgets/12+15","kind":"topic","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"taking the parser change, rebasing after yours"}}`

// referenceMAC is HMAC-SHA256(secret, referencePayload), computed outside
// this package (openssl dgst -sha256 -hmac).
const referenceMAC = "39c230f88f63187a117bd3d138dca8d4a865eaa9b9aeacf2d3da8779b4f118e8"

// The test vectors docs/wire-protocol.md prints in section 4, which an
// implementer in another language checks against. They were computed with
// openssl, outside this package; a change here is a change of the protocol
// description.
var specSecret = []byte(strings.Repeat("0123456789abcdef", 2) + "0123456789")

const (
	// specDirectPayload is the payload inside the message record of
	// section 5 and of the send example of section 8.
	specDirectPayload = `{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"bob/ci","kind":"direct","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"hello bob"}}`
	specTopicMAC      = "55cf5ffe90e33f9b32d2176a483d68e2ddbcfc40ef6a8f187771d9f2a1e83567"
	specDirectMAC     = "be47149c39be44399dcdf0dd5c546397c8ed3610ce0e56485ca03f3130644bcb"
)

// TestSignKnownAnswer pins Sign to published vectors, so the bytes a peer in
// another language has to produce are fixed by the tests and not only by the
// implementation.
func TestSignKnownAnswer(t *testing.T) {
	longKey := bytes.Repeat([]byte{0xaa}, 131)
	cases := []struct {
		name    string
		secret  []byte
		payload string
		want    string
	}{
		{
			"RFC 4231 test case 7",
			longKey,
			"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
			"9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
		},
		{"reference payload", secret, referencePayload, referenceMAC},
		{"the specification: the topic payload of section 3", specSecret, referencePayload, specTopicMAC},
		{"the specification: the direct payload of section 5", specSecret, specDirectPayload, specDirectMAC},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Sign(tc.secret, []byte(tc.payload))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Sign = %s, want %s", got, tc.want)
			}
			if err := Verify(tc.secret, []byte(tc.payload), tc.want); err != nil {
				t.Fatalf("Verify of the known answer: %v", err)
			}
		})
	}
}

func TestSignOutputShape(t *testing.T) {
	cases := []struct {
		name    string
		payload []byte
	}{
		{"reference payload", []byte(referencePayload)},
		{"empty payload", []byte{}},
		{"nil payload", nil},
		{"binary payload", []byte{0x00, 0xff, 0x0a, 0x80}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Sign(secret, tc.payload)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(got) != 64 {
				t.Fatalf("Sign returned %d characters, want 64", len(got))
			}
			if got != strings.ToLower(got) {
				t.Fatalf("Sign = %s, want lowercase hex", got)
			}
			if err := Verify(secret, tc.payload, got); err != nil {
				t.Fatalf("Verify of a fresh MAC: %v", err)
			}
		})
	}
}

func TestSignShortSecret(t *testing.T) {
	cases := []struct {
		name   string
		secret []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"one byte short", secret[:MinSecretLen-1]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Sign(tc.secret, []byte(referencePayload))
			if !errors.Is(err, ErrShortSecret) {
				t.Fatalf("Sign error = %v, want ErrShortSecret", err)
			}
			if got != "" {
				t.Fatalf("Sign returned %q next to an error", got)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	payload := []byte(referencePayload)
	otherSecret := []byte("fedcba9876543210fedcba9876543210")

	tamperedPayload := bytes.Replace(payload, []byte("alice/laptop"), []byte("carol/laptop"), 1)
	trailingSpace := append(bytes.Clone(payload), ' ')
	flippedLastDigit := referenceMAC[:len(referenceMAC)-1] + "9"

	cases := []struct {
		name    string
		secret  []byte
		payload []byte
		mac     string
		want    error
	}{
		{"match", secret, payload, referenceMAC, nil},
		{"match in uppercase hex", secret, payload, strings.ToUpper(referenceMAC), nil},
		{"tampered payload", secret, tamperedPayload, referenceMAC, ErrVerify},
		{"payload with one more byte", secret, trailingSpace, referenceMAC, ErrVerify},
		{"empty payload", secret, nil, referenceMAC, ErrVerify},
		{"tampered mac", secret, payload, flippedLastDigit, ErrVerify},
		{"truncated mac", secret, payload, referenceMAC[:32], ErrVerify},
		{"mac with extra bytes", secret, payload, referenceMAC + "00", ErrVerify},
		{"empty mac", secret, payload, "", ErrVerify},
		{"other secret", otherSecret, payload, referenceMAC, ErrVerify},
		{"mac is not hex", secret, payload, strings.Repeat("z", 64), ErrBadHex},
		{"mac of odd length", secret, payload, referenceMAC[:63], ErrBadHex},
		{"mac with a space", secret, payload, " " + referenceMAC, ErrBadHex},
		{"short secret", secret[:MinSecretLen-1], payload, referenceMAC, ErrShortSecret},
		{"nil secret", nil, payload, referenceMAC, ErrShortSecret},
		{"short secret wins over bad hex", nil, payload, "zz", ErrShortSecret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Verify(tc.secret, tc.payload, tc.mac)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestSignDoesNotMutateInputs: Sign and Verify only read the secret and the
// payload, so a caller may reuse both slices.
func TestSignDoesNotMutateInputs(t *testing.T) {
	key := bytes.Clone(secret)
	payload := []byte(referencePayload)
	mac, err := Sign(key, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(key, payload, mac); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !bytes.Equal(key, secret) {
		t.Fatal("the secret was modified")
	}
	if string(payload) != referencePayload {
		t.Fatal("the payload was modified")
	}
}

// TestSpecificationPrintsTheVectors: the payloads and digests pinned above
// are the ones the protocol description shows, so the document and the
// implementation cannot drift apart unnoticed.
func TestSpecificationPrintsTheVectors(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "wire-protocol.md"))
	if err != nil {
		t.Fatalf("read the protocol description: %v", err)
	}
	text := string(doc)
	escaped := strings.ReplaceAll(specDirectPayload, `"`, `\"`) // as it sits inside a record
	for what, want := range map[string]string{
		"the secret":                       string(specSecret),
		"the topic payload":                referencePayload,
		"the direct payload, in a record":  escaped,
		"the digest of the topic payload":  specTopicMAC,
		"the digest of the direct payload": specDirectMAC,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("docs/wire-protocol.md does not print %s: %s", what, want)
		}
	}
}
