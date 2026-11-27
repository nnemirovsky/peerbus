package integration

import (
	"context"
	"fmt"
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

// pollInterval is how often a test looks again at a condition that only the
// broker can make true.
const pollInterval = 5 * time.Millisecond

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

// eventually polls cond until it holds. It fails the test after testTimeout.
func eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.NewTimer(testTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// unread returns how many records the session has not acked, over every log
// it reads.
func unread(t testing.TB, c *client.Client, session string) int64 {
	t.Helper()
	reply, err := c.Subscriptions(context.Background(), wire.SessionRequest{Session: session})
	if err != nil {
		t.Fatalf("subscriptions of %s: %v", session, err)
	}
	var n int64
	for _, s := range reply.Subscriptions {
		n += s.Unread
	}
	return n
}

// waitDrained waits until the session of c has acked everything it was sent.
func waitDrained(t testing.TB, c *client.Client, session string) {
	t.Helper()
	eventually(t, "the session "+session+" to ack everything", func() bool {
		return unread(t, c, session) == 0
	})
}

// cursor returns the cursor of the session's subscription to a log.
func cursor(t testing.TB, c *client.Client, session string, log wire.LogRef) int64 {
	t.Helper()
	reply, err := c.Subscriptions(context.Background(), wire.SessionRequest{Session: session})
	if err != nil {
		t.Fatalf("subscriptions of %s: %v", session, err)
	}
	for _, s := range reply.Subscriptions {
		if s.Log == log {
			return s.Cursor
		}
	}
	t.Fatalf("%s has no subscription to %v", session, log)
	return 0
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

// attached reports whether the session peer has a stream attached, in the
// listing the client sees. A session that is not listed has none.
func attached(t testing.TB, c *client.Client, peer string) bool {
	t.Helper()
	list, err := c.SessionList(context.Background(), wire.SessionListRequest{})
	if err != nil {
		t.Fatalf("session list: %v", err)
	}
	for _, p := range list.Sessions {
		if p.Name == peer {
			return p.Attached
		}
	}
	return false
}

// waitAttached waits until the session peer shows the given attached state
// in the listing the client sees.
func waitAttached(t testing.TB, c *client.Client, peer string, want bool) {
	t.Helper()
	eventually(t, fmt.Sprintf("%s to be attached=%v", peer, want), func() bool {
		return attached(t, c, peer) == want
	})
}
