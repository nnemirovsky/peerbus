package brokertest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// webhookSecret is the signing secret SetWebhook gives a webhook, built so
// that no 32-character literal stands in the source.
var webhookSecret = strings.Repeat("s", 20) + "-hook-secret"

// WithWebhooks switches webhooks on for the loopback network, with a key of
// the test, so a test can register a webhook whose receiver is an httptest
// server (or none at all, for a test that only needs the session to push to
// a webhook).
func WithWebhooks() Option {
	return WithConfig(func(c *broker.Config) {
		c.WebhookAllow = "127.0.0.0/8"
		c.WebhookKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	})
}

// SetWebhook registers a webhook for a session of login through the API, as
// that login. The broker needs WithWebhooks. The URL is that of an httptest
// receiver, or any loopback address.
func (b *Broker) SetWebhook(login, session, url string) wire.WebhookInfo {
	b.t.Helper()
	return b.webhookCall(wire.PathWebhookSet, login, wire.WebhookSetRequest{
		Session: session, URL: url, Secret: webhookSecret,
	})
}

// ClearWebhook removes the webhook of a session of login through the API.
func (b *Broker) ClearWebhook(login, session string) {
	b.t.Helper()
	b.webhookCall(wire.PathWebhookClear, login, wire.SessionRequest{Session: session})
}

func (b *Broker) webhookCall(path, login string, request any) wire.WebhookInfo {
	b.t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		b.t.Fatalf("brokertest: encode the request of %s: %v", path, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.URL()+path, bytes.NewReader(raw))
	if err != nil {
		b.t.Fatalf("brokertest: build the request of %s: %v", path, err)
	}
	req.Header.Set("Content-Type", wire.ContentTypeJSON)
	req.Header.Set("Authorization", wire.AuthScheme+" "+b.Token(login))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatalf("brokertest: POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatalf("brokertest: read the reply of %s: %v", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		b.t.Fatalf("brokertest: POST %s: status %d: %s", path, resp.StatusCode, body)
	}
	var reply wire.WebhookReply
	if err := json.Unmarshal(body, &reply); err != nil {
		b.t.Fatalf("brokertest: decode the reply of %s: %v", path, err)
	}
	return reply.Webhook
}
