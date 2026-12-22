package webhook

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	err   error
}

func (f *fakeResolver) set(host string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addrs == nil {
		f.addrs = map[string][]netip.Addr{}
	}
	f.addrs[host] = nil
	for _, a := range addrs {
		f.addrs[host] = append(f.addrs[host], netip.MustParseAddr(a))
	}
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	a, ok := f.addrs[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return a, nil
}

// receiver is an httptest server on 127.0.0.1 and the port it listens on.
func receiver(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return srv, u.Port()
}

func ctx5(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestPostLiteralThroughCIDR(t *testing.T) {
	var gotBody, gotHeader string
	srv, _ := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotHeader = string(b), r.Header.Get("X-Test")
		w.WriteHeader(http.StatusAccepted)
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	status, err := c.Post(ctx5(t), srv.URL+"/hook", http.Header{"X-Test": {"yes"}}, []byte(`{"a":1}`))
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("Post = %d, %v", status, err)
	}
	if gotBody != `{"a":1}` || gotHeader != "yes" {
		t.Errorf("received body %q header %q", gotBody, gotHeader)
	}
}

func TestPostLiteralWithoutCIDRIsRefused(t *testing.T) {
	var hits atomic.Int32
	srv, _ := receiver(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	c := NewClient(mustPolicy(t, "hooks.example"), &fakeResolver{})
	_, err := c.Post(ctx5(t), srv.URL, nil, nil)
	if !errors.Is(err, ErrDestinationNotAllowed) || ErrorClass(err, 0) != "destination not allowed" {
		t.Fatalf("Post = %v", err)
	}
	if hits.Load() != 0 {
		t.Error("the receiver was reached")
	}
}

func TestPostByNameRefusesInternalAddresses(t *testing.T) {
	var hits atomic.Int32
	_, port := receiver(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	// The receiver answers on loopback; every address below must be refused
	// before any connection, and the loopback one in particular.
	addrs := []string{
		"127.0.0.1", "169.254.169.254", "10.0.0.5", "172.16.3.4", "192.168.0.9",
		"100.64.1.1", "fc00::1", "0.0.0.1", "198.18.0.7", "64:ff9b::a00:1",
		"::ffff:10.0.0.5", "::ffff:127.0.0.1", "::1",
	}
	for _, a := range addrs {
		res := &fakeResolver{}
		res.set("hooks.example", a)
		c := NewClient(mustPolicy(t, "hooks.example"), res)
		status, err := c.Post(ctx5(t), "http://hooks.example:"+port+"/", nil, nil)
		if ErrorClass(err, status) != "destination not allowed" {
			t.Errorf("%s: class %q (status %d, err %v)", a, ErrorClass(err, status), status, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("receiver reached %d times", hits.Load())
	}
}

func TestPostByNameInsideCIDRIsAllowed(t *testing.T) {
	_, port := receiver(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	res := &fakeResolver{}
	res.set("hooks.example", "127.0.0.1")
	c := NewClient(mustPolicy(t, "hooks.example,127.0.0.0/8"), res)
	status, err := c.Post(ctx5(t), "http://hooks.example:"+port+"/", nil, []byte("x"))
	if err != nil || status != http.StatusOK {
		t.Fatalf("Post = %d, %v", status, err)
	}
}

func TestPostChecksTheAddressAtEveryPost(t *testing.T) {
	_, port := receiver(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	res := &fakeResolver{}
	res.set("hooks.example", "127.0.0.1")
	c := NewClient(mustPolicy(t, "hooks.example,127.0.0.0/8"), res)
	target := "http://hooks.example:" + port + "/"
	if status, err := c.Post(ctx5(t), target, nil, nil); err != nil || status != 200 {
		t.Fatalf("first Post = %d, %v", status, err)
	}
	res.set("hooks.example", "10.0.0.1") // the name now points inside the network, outside every CIDR
	_, err := c.Post(ctx5(t), target, nil, nil)
	if ErrorClass(err, 0) != "destination not allowed" {
		t.Fatalf("after the DNS change: %v", err)
	}
}

func TestPostTriesTheNextAddress(t *testing.T) {
	_, port := receiver(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	res := &fakeResolver{}
	res.set("hooks.example", "10.0.0.1", "127.0.0.1")
	c := NewClient(mustPolicy(t, "hooks.example,127.0.0.0/8"), res)
	status, err := c.Post(ctx5(t), "http://hooks.example:"+port+"/", nil, nil)
	if err != nil || status != 200 {
		t.Fatalf("Post = %d, %v", status, err)
	}
}

func TestPostDNSFailure(t *testing.T) {
	c := NewClient(mustPolicy(t, "hooks.example"), &fakeResolver{})
	status, err := c.Post(ctx5(t), "https://hooks.example/token-abc", nil, nil)
	if got := ErrorClass(err, status); got != "dns lookup failed" {
		t.Fatalf("class %q (%v)", got, err)
	}
	res := &fakeResolver{err: errors.New("resolver exploded for hooks.example")}
	c = NewClient(mustPolicy(t, "hooks.example"), res)
	_, err = c.Post(ctx5(t), "https://hooks.example/token-abc", nil, nil)
	var dnsErr *net.DNSError
	if got := ErrorClass(err, 0); got != "dns lookup failed" || !errors.As(err, &dnsErr) || strings.Contains(dnsErr.Error(), "hooks.example") {
		t.Fatalf("class %q, error %v", got, err)
	}
}

func TestControlRefusesAnAddressAndFailsTheDial(t *testing.T) {
	c := NewClient(mustPolicy(t, "hooks.example"), &fakeResolver{})
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport is not an *http.Transport")
	}
	// A literal that no CIDR covers reaches the dialer only if AllowURL was
	// skipped; Control must still refuse it.
	_, err := tr.DialContext(ctx5(t), "tcp", "127.0.0.1:9")
	if !errors.Is(err, ErrDestinationNotAllowed) {
		t.Fatalf("DialContext = %v, want a refusal", err)
	}
	_, err = tr.DialContext(ctx5(t), "tcp", "no-port")
	if !errors.Is(err, ErrDestinationNotAllowed) {
		t.Fatalf("DialContext without a port = %v", err)
	}
}

func TestNoProxy(t *testing.T) {
	var viaProxy atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { viaProxy.Add(1) }))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var direct atomic.Int32
	_, port := receiver(t, func(w http.ResponseWriter, _ *http.Request) { direct.Add(1); w.WriteHeader(200) })
	res := &fakeResolver{}
	res.set("hooks.example", "127.0.0.1")
	c := NewClient(mustPolicy(t, "hooks.example,127.0.0.0/8"), res)
	if tr := c.http.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("transport has a proxy function")
	}
	if status, err := c.Post(ctx5(t), "http://hooks.example:"+port+"/", nil, nil); err != nil || status != 200 {
		t.Fatalf("Post = %d, %v", status, err)
	}
	if viaProxy.Load() != 0 || direct.Load() != 1 {
		t.Errorf("proxy saw %d requests, receiver %d", viaProxy.Load(), direct.Load())
	}
}

func TestRedirectIsAFailureAndNotFollowed(t *testing.T) {
	var hits atomic.Int32
	other, _ := receiver(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	first, _ := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	status, err := c.Post(ctx5(t), first.URL, nil, nil)
	if err != nil || status != http.StatusFound {
		t.Fatalf("Post = %d, %v", status, err)
	}
	if got := ErrorClass(err, status); got != "redirect not followed" {
		t.Errorf("class %q", got)
	}
	if hits.Load() != 0 {
		t.Error("the redirect target was reached")
	}
}

func TestNon2xxStatusIsReturned(t *testing.T) {
	srv, _ := receiver(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusGone)
		_, _ = w.Write([]byte("secret body token-abc123"))
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	status, err := c.Post(ctx5(t), srv.URL, nil, nil)
	if err != nil || status != http.StatusGone {
		t.Fatalf("Post = %d, %v", status, err)
	}
	if got := ErrorClass(err, status); got != "status 410" || strings.Contains(got, "token") {
		t.Errorf("class %q", got)
	}
}

func TestResponseIsReadUpToTheLimit(t *testing.T) {
	var written atomic.Int64
	srv, _ := receiver(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<10)
		for i := 0; i < 4<<10; i++ { // 4 MiB offered
			n, err := w.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	status, err := c.Post(ctx5(t), srv.URL, nil, nil)
	if err != nil || status != 200 {
		t.Fatalf("Post = %d, %v", status, err)
	}
	if MaxResponseBytes != 4096 {
		t.Errorf("MaxResponseBytes = %d", MaxResponseBytes)
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv, _ := receiver(t, func(http.ResponseWriter, *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	})
	t.Cleanup(func() { close(release) })
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	if c.http.Timeout != PostTimeout || PostTimeout != 10*time.Second {
		t.Errorf("timeout = %v", c.http.Timeout)
	}
	c.http.Timeout = 100 * time.Millisecond
	status, err := c.Post(ctx5(t), srv.URL+"/token-abc", nil, nil)
	if got := ErrorClass(err, status); got != "timeout" {
		t.Fatalf("class %q (%v)", got, err)
	}
}

func TestConnectionRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	status, err := c.Post(ctx5(t), "http://127.0.0.1:"+port+"/", nil, nil)
	if got := ErrorClass(err, status); got != "connection refused" {
		t.Fatalf("class %q (%v)", got, err)
	}
}

func TestPostRefusesBadURLsWithoutQuotingThem(t *testing.T) {
	c := NewClient(mustPolicy(t, "hooks.example"), &fakeResolver{})
	for _, raw := range []string{"::bad token-abc", "ftp://hooks.example/token-abc", "https://u:p@hooks.example/token-abc", "https://other.example/token-abc"} {
		_, err := c.Post(ctx5(t), raw, nil, nil)
		if err == nil {
			t.Errorf("Post(%q) succeeded", raw)
			continue
		}
		if strings.Contains(err.Error(), "token-abc") || strings.Contains(err.Error(), "other.example") {
			t.Errorf("Post(%q) error quotes the URL: %v", raw, err)
		}
	}
}

func TestGet(t *testing.T) {
	var gotAccept, gotCookie, gotAuth string
	srv, _ := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		gotAccept, gotCookie, gotAuth = r.Header.Get("Accept"), r.Header.Get("Cookie"), r.Header.Get("Authorization")
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = io.WriteString(w, `{"a":1}`)
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	resp, err := c.Get(ctx5(t), srv.URL+"/doc", 100)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != 200 || string(resp.Body) != `{"a":1}` || resp.Header.Get("Cache-Control") != "max-age=60" {
		t.Errorf("Get = %d %q %v", resp.Status, resp.Body, resp.Header)
	}
	if gotAccept != "application/json" || gotCookie != "" || gotAuth != "" {
		t.Errorf("request carried Accept=%q Cookie=%q Authorization=%q", gotAccept, gotCookie, gotAuth)
	}
	// Exactly the limit is allowed, one more byte is not.
	if _, err := c.Get(ctx5(t), srv.URL+"/doc", 7); err != nil {
		t.Errorf("Get at the limit: %v", err)
	}
	_, err = c.Get(ctx5(t), srv.URL+"/doc", 6)
	if !errors.Is(err, ErrResponseTooLarge) || ErrorClass(err, 0) != "response too large" {
		t.Errorf("Get over the limit = %v (%q)", err, ErrorClass(err, 0))
	}
}

func TestGetDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	srv, _ := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/target" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	})
	c := NewClient(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{})
	resp, err := c.Get(ctx5(t), srv.URL+"/start", 100)
	if err != nil || resp.Status != http.StatusFound {
		t.Fatalf("Get = %v, %v, want the 302 itself", resp, err)
	}
	if hits.Load() != 1 {
		t.Errorf("the server saw %d requests, want 1", hits.Load())
	}
}

func TestGetPublicOnlyRefusesNonPublicAddresses(t *testing.T) {
	srv, port := receiver(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{}") })
	res := &fakeResolver{}
	res.set("loop.example", "127.0.0.1")
	res.set("private.example", "10.0.0.1")
	res.set("mixed.example", "10.0.0.1", "127.0.0.1")
	c := NewClient(PublicOnly(), res)
	for _, raw := range []string{
		srv.URL + "/x",
		"http://loop.example:" + port + "/x",
		"http://private.example:" + port + "/x",
		"http://mixed.example:" + port + "/x",
	} {
		_, err := c.Get(ctx5(t), raw, 100)
		if got := ErrorClass(err, 0); err == nil || got != "destination not allowed" {
			t.Errorf("Get(%s) = %v (%q), want destination not allowed", raw, err, got)
		}
	}
}

func TestGetInvalidURL(t *testing.T) {
	c := NewClient(PublicOnly(), &fakeResolver{})
	if _, err := c.Get(ctx5(t), "http://[::1", 10); err == nil {
		t.Error("Get of an unparsable URL succeeded")
	}
	if _, err := c.Get(ctx5(t), "ftp://client.example/x", 10); err == nil {
		t.Error("Get of an ftp URL succeeded")
	}
}

// TestSilentTLSServerLeavesNothingBehind: a destination that accepts the
// connection and never answers the TLS handshake costs the request its
// timeout, and the connection the transport goes on with after the request
// ended is closed within the timeout of the handshake too, not left open.
func TestSilentTLSServerLeavesNothingBehind(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	closed := make(chan struct{}, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(io.Discard, conn) // returns when the client closes
		closed <- struct{}{}
	}()
	c := NewClientTimeout(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{}, 200*time.Millisecond)
	if _, err := c.Get(ctx5(t), "https://"+l.Addr().String()+"/doc", 1024); err == nil {
		t.Fatal("Get of a silent TLS server succeeded")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the silent server is still open")
	}
}

func TestClientTimeoutBoundsEachStep(t *testing.T) {
	c := NewClientTimeout(mustPolicy(t, "127.0.0.0/8"), &fakeResolver{}, 3*time.Second)
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.http.Transport)
	}
	if c.http.Timeout != 3*time.Second || tr.TLSHandshakeTimeout != 3*time.Second || tr.ResponseHeaderTimeout != 3*time.Second {
		t.Errorf("timeouts: request %v, handshake %v, headers %v", c.http.Timeout, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if d := NewClient(mustPolicy(t, "127.0.0.0/8"), nil); d.timeout != PostTimeout {
		t.Errorf("NewClient timeout = %v, want %v", d.timeout, PostTimeout)
	}
}
