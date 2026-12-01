package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// replyBroker is a server that answers pull with one record whose payload
// has payloadBytes bytes, and info with the payload limit it is given.
type replyBroker struct {
	srv   *httptest.Server
	infos atomic.Int32
	// payload is what the record of the pull reply holds.
	payload string
}

// newReplyBroker starts the server. info is the handler of GET /v2/info; nil
// announces maxMessage as the payload limit.
func newReplyBroker(t *testing.T, payloadBytes, maxMessage int, info http.HandlerFunc) *replyBroker {
	t.Helper()
	b := &replyBroker{payload: strings.Repeat("a", payloadBytes)}
	if info == nil {
		info = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", wire.ContentTypeJSON)
			_ = json.NewEncoder(w).Encode(wire.InfoReply{
				ProtocolVersion: wire.ProtocolVersion,
				Limits:          wire.InfoLimits{MaxMessageBytes: maxMessage},
			})
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, r *http.Request) {
		b.infos.Add(1)
		info(w, r)
	})
	mux.HandleFunc(wire.PathPull, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", wire.ContentTypeJSON)
		_ = json.NewEncoder(w).Encode(wire.PullReply{Messages: []wire.Message{{ID: "large-record", Seq: 1, Payload: b.payload}}})
	})
	b.srv = httptest.NewServer(mux)
	t.Cleanup(b.srv.Close)
	return b
}

// TestReplyLargerThanTheFixedBound: a broker that is configured for large
// messages returns a record whose reply is over the size a client reads
// without asking. The client asks the broker for its payload limit and reads
// the reply when one record of that broker can be that large. With a fixed
// bound the pull of that record failed every time, and nothing behind it in
// the log was ever delivered.
//
// The fixed bound is 64 MiB; the tests lower it, as a reply of that size is
// nothing a test should send.
func TestReplyLargerThanTheFixedBound(t *testing.T) {
	const secret = "pbt_a-token-that-must-not-leak"
	tests := []struct {
		name string
		// bound is the lowered fixed bound.
		bound        int
		payloadBytes int
		maxMessage   int
		info         http.HandlerFunc
		// wantErr is a part of the error, empty for a reply that is read.
		wantErr   string
		wantInfos int32
	}{
		{name: "below the bound nobody is asked", bound: 4096, payloadBytes: 1000, maxMessage: 1 << 20},
		{
			name: "above the bound, inside what the broker allows", bound: 4096, payloadBytes: 200_000,
			maxMessage: 200_000, wantInfos: 1,
		},
		{
			name: "above the bound, a broker that announces no limit has the default", bound: 4096, payloadBytes: 200_000,
			wantInfos: 1,
		},
		{
			name: "above what the broker allows", bound: 4096, payloadBytes: 200_000,
			maxMessage: 1000, wantErr: "more than a message of this broker can take", wantInfos: 1,
		},
		{
			name: "a broker whose messages are smaller than the bound", bound: 100_000, payloadBytes: 200_000,
			maxMessage: 1000, wantErr: "more than a message of this broker can take", wantInfos: 1,
		},
		{
			name: "the broker does not say", bound: 4096, payloadBytes: 200_000,
			info: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "no info for "+r.Header.Get("Authorization")+" "+secret, http.StatusInternalServerError)
			},
			wantErr: "did not say how large", wantInfos: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := newReplyBroker(t, tc.payloadBytes, tc.maxMessage, tc.info)
			c := &Client{BaseURL: b.srv.URL, Token: secret, replyBytes: tc.bound}
			got, err := c.Pull(context.Background(), wire.PullRequest{Session: "laptop"})
			if n := b.infos.Load(); n != tc.wantInfos {
				t.Errorf("the client asked for info %d time(s), want %d", n, tc.wantInfos)
			}
			if tc.wantErr != "" {
				if !wire.IsCode(err, wire.CodeInternal) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Pull = %v, want an internal error that says %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("the error holds the token: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Pull: %v", err)
			}
			if len(got.Messages) != 1 || got.Messages[0].Payload != b.payload {
				t.Fatalf("Pull returned %d record(s) with a payload of %d bytes, want the one record with its %d bytes",
					len(got.Messages), len(got.Messages[0].Payload), len(b.payload))
			}
		})
	}
}

// TestInfoReplyLargerThanTheBound: the reply of info is the one the client
// does not ask info about.
func TestInfoReplyLargerThanTheBound(t *testing.T) {
	b := newReplyBroker(t, 10, 0, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", wire.ContentTypeJSON)
		_ = json.NewEncoder(w).Encode(wire.InfoReply{BrokerVersion: strings.Repeat("v", 10_000)})
	})
	c := &Client{BaseURL: b.srv.URL, replyBytes: 4096}
	if _, err := c.Info(context.Background()); !wire.IsCode(err, wire.CodeInternal) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("Info = %v, want an internal error about the size", err)
	}
	if n := b.infos.Load(); n != 1 {
		t.Fatalf("info was asked for %d time(s), want 1", n)
	}
}

// TestReplyBound: without the override of a test the bound is the fixed one,
// and what a broker can announce reaches beyond it.
func TestReplyBound(t *testing.T) {
	if maxReplyBytes >= eventLimit(wire.MaxMessageBytesLimit) {
		t.Fatalf("the fixed bound %d covers the largest record a broker can send (%d): reading on is dead code",
			maxReplyBytes, eventLimit(wire.MaxMessageBytesLimit))
	}
	if maxReplyBytes < eventLimit(wire.DefaultMaxMessageBytes) {
		t.Fatalf("the fixed bound %d is below a record of a broker with the default limit (%d)",
			maxReplyBytes, eventLimit(wire.DefaultMaxMessageBytes))
	}
}
