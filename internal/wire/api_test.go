package wire

import (
	"encoding/json"
	"testing"
)

func TestBodyLimit(t *testing.T) {
	if DefaultMaxMessageBytes != 262144 {
		t.Fatalf("DefaultMaxMessageBytes = %d, want 262144", DefaultMaxMessageBytes)
	}
	cases := map[int]int{
		0:                      65536,
		1:                      65542,
		1024:                   71680,
		DefaultMaxMessageBytes: 1638400,
	}
	for maxMessage, want := range cases {
		if got := BodyLimit(maxMessage); got != want {
			t.Errorf("BodyLimit(%d) = %d, want %d", maxMessage, got, want)
		}
	}
}

// TestBodyLimitCoversWorstCaseEscaping: a payload of the maximum size made of
// bytes that JSON escapes as six characters still fits in the request body.
func TestBodyLimitCoversWorstCaseEscaping(t *testing.T) {
	const maxMessage = 4096
	payload := make([]byte, maxMessage)
	for i := range payload {
		payload[i] = '<' // encoded as < by encoding/json
	}
	body, err := json.Marshal(SendRequest{Session: "laptop", Payload: string(payload)})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if len(body) < 6*maxMessage {
		t.Fatalf("request body is %d bytes, expected the payload to grow six times", len(body))
	}
	if len(body) > BodyLimit(maxMessage) {
		t.Fatalf("request body is %d bytes, over BodyLimit(%d) = %d", len(body), maxMessage, BodyLimit(maxMessage))
	}
}
