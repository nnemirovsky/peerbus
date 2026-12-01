package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// sendRetries is how many times a failed send is repeated after the
	// first attempt.
	sendRetries = 3
	// defaultRetryDelay is the longest pause before the first retry; it
	// doubles for each further one, up to maxRetryDelay. Every pause is
	// jittered (Backoff).
	defaultRetryDelay = 200 * time.Millisecond
	maxRetryDelay     = 5 * time.Second
)

// Sender posts messages as one session. It builds the payload itself, signs
// it when Signer is set and posts the payload form of send, so a retry
// repeats the same bytes and the broker answers it with the original result,
// signed or not.
type Sender struct {
	// Client is the broker client, with the caller's token.
	Client *Client
	// Session is the caller's own session name, as the API takes it.
	Session string
	// Peer is the caller's full peer name "<login>/<session>"; it becomes
	// the `from` of every payload and must match what the broker
	// authenticated.
	Peer string
	// Signer signs the payload bytes. Nil sends unsigned messages.
	Signer trust.Signer
	// Clock is the source of the payload timestamp. Nil means time.Now.
	Clock func() time.Time
	// RetryDelay is the longest pause before the first retry. Zero means
	// 200 ms.
	RetryDelay time.Duration
}

// Send posts one message of the given kind to `to` (a topic, a peer name, or
// wire.BroadcastTo) with body, which must be a JSON value (nil sends null).
//
// A network error or a 5xx reply is retried up to three times with the same
// payload bytes, after a jittered pause that doubles (Backoff): the senders
// that failed together when a broker restarted do not come back together.
// Every other error, a rate_limited one included, is returned at once.
func (s *Sender) Send(ctx context.Context, kind wire.Kind, to string, body json.RawMessage) (wire.SendReply, error) {
	now := time.Now
	if s.Clock != nil {
		now = s.Clock
	}
	payload, err := wire.BuildPayload(wire.Payload{
		ID:     wire.NewMessageID(),
		From:   s.Peer,
		To:     to,
		Kind:   kind,
		TS:     now().UTC().Format(time.RFC3339),
		Source: wire.DefaultSource,
		Body:   body,
	})
	if err != nil {
		return wire.SendReply{}, fmt.Errorf("client: build the payload: %w", err)
	}
	req := wire.SendRequest{Session: s.Session, Payload: string(payload)}
	if s.Signer != nil {
		sig, err := s.Signer.Sign(payload)
		if err != nil {
			return wire.SendReply{}, fmt.Errorf("client: sign the payload: %w", err)
		}
		req.Sig = &sig
	}

	backoff := NewBackoff(s.RetryDelay, 0, defaultRetryDelay, maxRetryDelay)
	for attempt := 0; ; attempt++ {
		reply, err := s.Client.Send(ctx, req)
		if err == nil || attempt >= sendRetries || ctx.Err() != nil || !Retryable(err) {
			return reply, err
		}
		if Sleep(ctx, backoff.Next()) != nil {
			return wire.SendReply{}, err
		}
	}
}

// Retryable reports whether a failed call is worth repeating: the broker
// could not be reached or it answered with a server error. Every other
// answer of the broker (a refused token, a bad request) stays what it is
// however often it is asked.
func Retryable(err error) bool {
	var transport *transportError
	if errors.As(err, &transport) {
		return true
	}
	var we *wire.Error
	return errors.As(err, &we) && we.Status >= http.StatusInternalServerError
}
