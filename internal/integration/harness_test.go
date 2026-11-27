package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// testTimeout bounds every wait of these tests.
const testTimeout = 10 * time.Second

// secretA is an HMAC secret of more than the minimum length, and secretB is
// another one.
var (
	secretA = strings.Repeat("shared-secret-", 3)
	secretB = strings.Repeat("another-secret-", 3)
)

// fixture is a broker of a test and the helpers that talk to it directly.
type fixture struct {
	t testing.TB
	b *brokertest.Broker
}

// newFixture starts a broker with the static logins alice and bob, or what
// the options say.
func newFixture(t testing.TB, opts ...brokertest.Option) *fixture {
	t.Helper()
	f := &fixture{t: t, b: brokertest.New(t, opts...)}
	// The default transport parks a connection it dialed for a request that
	// found another one free. The server counts such a connection as new
	// for 5 seconds and waits for it when it shuts down, so close the idle
	// ones before the broker stops (cleanups run in reverse order).
	t.Cleanup(http.DefaultClient.CloseIdleConnections)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("broker log:\n%s", f.b.Logs())
		}
	})
	return f
}

// client returns an API client with the token of login.
func (f *fixture) client(login string) *client.Client {
	f.t.Helper()
	return client.New(f.b.URL(), f.b.Token(login))
}

// ensure creates the session of login if it does not exist.
func (f *fixture) ensure(login, session string) *client.Client {
	f.t.Helper()
	c := f.client(login)
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: session}); err != nil {
		f.t.Fatalf("ensure the session %s/%s: %v", login, session, err)
	}
	return c
}

// head returns the seq of the newest message of a topic.
func head(t testing.TB, c *client.Client, topic string) int64 {
	t.Helper()
	reply, err := c.TopicInfo(context.Background(), wire.TopicRequest{Topic: topic})
	if err != nil {
		t.Fatalf("topic info of %s: %v", topic, err)
	}
	return reply.Topic.Head
}

// lossyAcks is a proxy in front of a test broker that refuses the ack calls
// while fail is set, counts them, and passes everything else through.
type lossyAcks struct {
	srv   *httptest.Server
	fail  atomic.Bool
	calls atomic.Int64
}

// newLossyAcks starts the proxy for b; it stops with the test.
func newLossyAcks(t testing.TB, b *brokertest.Broker) *lossyAcks {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	p := &lossyAcks{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == wire.PathAck {
			p.calls.Add(1)
			if p.fail.Load() {
				http.Error(w, "ack lost by the test", http.StatusBadGateway)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// text is the body {"text": s}.
func text(s string) map[string]string { return map[string]string{"text": s} }

// bodiesOf returns the body text of every received message, in order.
func bodiesOf(rs []Received) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Body()
	}
	return out
}

// sameStrings reports whether a and b hold the same strings in the same
// order.
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// wantBodies fails the test unless rs holds exactly the bodies, in order.
func wantBodies(t testing.TB, what string, rs []Received, want ...string) {
	t.Helper()
	got := bodiesOf(rs)
	if !sameStrings(got, want) {
		t.Fatalf("%s: got bodies %q, want %q", what, got, want)
	}
}

// postAll posts every body to the topic through d.
func postAll(t testing.TB, d Driver, topic string, bodies ...string) {
	t.Helper()
	for _, b := range bodies {
		if err := d.Post(topic, text(b)); err != nil {
			t.Fatalf("%s posts %q: %v", d.Self(), b, err)
		}
	}
}
