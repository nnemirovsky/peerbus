package integration

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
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
// the options say. The OAuth facade is off, as in the default deployment (no
// PEERBUS_PUBLIC_URL), unless the options turn it on: facadeFor does for the
// rows of the remote MCP drivers that sign in through it.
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

// facadeFor returns the option that turns the OAuth facade on when one of the
// surfaces signs in through it, and none otherwise, so every other row runs
// as the default deployment does.
func facadeFor(fs ...factory) []brokertest.Option {
	if slices.ContainsFunc(fs, usesFacade) {
		return []brokertest.Option{brokertest.WithOAuth()}
	}
	return nil
}

// wantFacade fails the test unless the OAuth facade of the broker is on or
// off as on says: its protected resource metadata is served, or the path is
// not_found like any other.
func (f *fixture) wantFacade(t testing.TB, on bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.b.URL()+wire.PathPRM, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", wire.PathPRM, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	want := http.StatusNotFound
	if on {
		want = http.StatusOK
	}
	if resp.StatusCode != want {
		t.Fatalf("GET %s answered %d, want %d: the facade is not %s", wire.PathPRM, resp.StatusCode, want,
			map[bool]string{true: "on", false: "off"}[on])
	}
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

// ---- ssh keys and key servers ------------------------------------------------

// sshKey is an ed25519 key made for a test.
type sshKey struct {
	priv   ed25519.PrivateKey
	pub    ssh.PublicKey
	signer ssh.Signer
	fp     string

	once sync.Once
	path string
}

// newSSHKey makes a key.
func newSSHKey(t testing.TB) *sshKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &sshKey{priv: priv, pub: signer.PublicKey(), signer: signer, fp: ssh.FingerprintSHA256(signer.PublicKey())}
}

// file writes the private key to a file of its own, once, and returns its
// path: what PEERBUS_SSH_KEY names for the CLI.
func (k *sshKey) file(t testing.TB) string {
	t.Helper()
	k.once.Do(func() {
		block, err := ssh.MarshalPrivateKey(k.priv, "")
		if err != nil {
			t.Fatal(err)
		}
		k.path = filepath.Join(t.TempDir(), "id_ed25519")
		if err := os.WriteFile(k.path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	return k.path
}

// githubBroker starts a broker that runs the GitHub provider against the fake
// GitHub, with these logins known to it (ids 1, 2, ...).
func githubBroker(t testing.TB, logins []string, opts ...brokertest.Option) *fixture {
	t.Helper()
	opts = append([]brokertest.Option{brokertest.WithGitHub(identity.Policy{AllowedUsers: logins})}, opts...)
	f := newFixture(t, opts...)
	for i, login := range logins {
		f.b.GitHub().AddUser(login, int64(i+1))
	}
	return f
}

// ghProxy is the GitHub API as one receiver sees it: a proxy in front of the
// fake GitHub that can fail the key requests of a test and counts them. The
// broker talks to the fake directly, so a failure here is the receiver's alone.
type ghProxy struct {
	srv *httptest.Server

	mu       sync.Mutex
	status   int
	prefix   string
	keyCalls int
}

// newGHProxy starts the proxy for b's fake GitHub; it stops with the test.
func newGHProxy(t testing.TB, b *brokertest.Broker) *ghProxy {
	t.Helper()
	target, err := url.Parse(b.GitHub().URL())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	// the fake GitHub names itself in the Link header of a page; the way GitHub
	// does under its one host, the proxy names itself instead
	proxy.ModifyResponse = func(r *http.Response) error {
		if link := r.Header.Get("Link"); link != "" {
			r.Header.Set("Link", strings.ReplaceAll(link, target.Host, r.Request.Host))
		}
		return nil
	}
	p := &ghProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.keyCalls++
		status := p.status
		if status != 0 && !strings.HasPrefix(r.URL.Path, p.prefix) {
			status = 0
		}
		p.mu.Unlock()
		if status != 0 {
			http.Error(w, "refused by the test", status)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// URL is the API address of the proxy.
func (p *ghProxy) URL() string { return p.srv.URL }

// fail makes every request whose path starts with prefix ("" for all) fail
// with status until heal.
func (p *ghProxy) fail(status int, prefix string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.prefix = status, prefix
}

// heal ends fail.
func (p *ghProxy) heal() { p.fail(0, "") }

// calls is how many requests reached the proxy.
func (p *ghProxy) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keyCalls
}

// attestationRewriter is a broker that lies: a proxy in front of the real one
// that rewrites the attestation of every record it hands out (pull and the
// event stream alike) to say the signature was verified with a key.
type attestationRewriter struct {
	srv      *httptest.Server
	rewrites atomic.Int64
}

var (
	sigCheckField = regexp.MustCompile(`"sig_check":"[a-z_]*"`)
	keyFPField    = regexp.MustCompile(`"key_fp":"[^"]*"`)
)

// forgedFP is the fingerprint the lying broker claims.
const forgedFP = "SHA256:forgedbythebrokerforgedbythebrokerforged"

// newAttestationRewriter starts the lying broker in front of b.
func newAttestationRewriter(t testing.TB, b *brokertest.Broker) *attestationRewriter {
	t.Helper()
	target, err := url.Parse(b.URL())
	if err != nil {
		t.Fatal(err)
	}
	a := &attestationRewriter{}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.FlushInterval = -1
	proxy.ModifyResponse = func(r *http.Response) error {
		r.Body = &rewriteBody{src: bufio.NewReader(r.Body), closer: r.Body, n: &a.rewrites}
		r.ContentLength = -1
		r.Header.Del("Content-Length")
		return nil
	}
	a.srv = httptest.NewServer(proxy)
	t.Cleanup(a.srv.Close)
	return a
}

// URL is the address of the lying broker.
func (a *attestationRewriter) URL() string { return a.srv.URL }

// rewriteBody rewrites a body line by line, so an event stream is rewritten as
// it flows.
type rewriteBody struct {
	src    *bufio.Reader
	closer io.Closer
	n      *atomic.Int64
	buf    []byte
}

func (r *rewriteBody) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		line, err := r.src.ReadBytes('\n')
		if len(line) > 0 {
			if sigCheckField.Match(line) {
				r.n.Add(1)
			}
			line = sigCheckField.ReplaceAll(line, []byte(`"sig_check":"verified"`))
			line = keyFPField.ReplaceAll(line, []byte(`"key_fp":"`+forgedFP+`"`))
			r.buf = line
		}
		if err != nil && len(r.buf) == 0 {
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *rewriteBody) Close() error { return r.closer.Close() }
