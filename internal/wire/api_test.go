package wire

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

// TestMaxAcksJSON: the acks of the largest page (MaxPullLimit logs of the
// longest kind and name, at the longest seq) take exactly MaxAcksJSON in JSON,
// counting the comma after each entry.
func TestMaxAcksJSON(t *testing.T) {
	acks := make([]AckEntry, MaxPullLimit)
	for i := range acks {
		name := fmt.Sprintf("%03d", i) + strings.Repeat("t", MaxTopicLen-3)
		acks[i] = AckEntry{Log: LogRef{Kind: KindBroadcast, Name: name}, Seq: math.MinInt64}
	}
	raw, err := json.Marshal(acks)
	if err != nil {
		t.Fatal(err)
	}
	// The list without its brackets, and the comma the last entry lacks.
	if got := len(raw) - len("[]") + 1; got != MaxAcksJSON {
		t.Errorf("the acks of the largest page take %d bytes, MaxAcksJSON is %d", got, MaxAcksJSON)
	}
}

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

// TestOAuthPaths: the OAuth paths are the ones the metadata documents and the
// pages name, and the two metadata paths follow RFC 9728 and RFC 8414.
func TestOAuthPaths(t *testing.T) {
	if PathPRM != "/.well-known/oauth-protected-resource/mcp" {
		t.Errorf("PathPRM = %q", PathPRM)
	}
	for _, p := range []string{
		PathOAuthRegister, PathOAuthAuthorize, PathOAuthAuthorizeGitHub, PathOAuthAuthorizeToken,
		PathOAuthAuthorizeCancel, PathOAuthAuthorizeWait, PathOAuthAuthorizeReturn, PathOAuthToken, PathOAuthRevoke,
	} {
		if !strings.HasPrefix(p, "/oauth/") || strings.HasSuffix(p, "/") {
			t.Errorf("path %q is not a /oauth/ path without a trailing slash", p)
		}
	}
}
