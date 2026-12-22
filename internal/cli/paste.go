package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/oauth"
)

const (
	// pasteTimeout bounds the delivery of a sign-in address to a client.
	pasteTimeout = 10 * time.Second
	// pasteBodyLimit is how much of the client's answer is read.
	pasteBodyLimit = 4 << 10
	// pasteSlack is how many bytes beyond the limit a line may carry as
	// surrounding spaces and line end.
	pasteSlack = 256
	// pastePrompt is what `login --paste` asks for on stderr.
	pastePrompt = "paste a peerbus token, or the address the broker's sign-in page showed, and press Enter: "
	// msgNotASignIn is the whole message for a line that holds "://" and is
	// no sign-in address. It never repeats the line or a parse error: the
	// line may hold a code.
	msgNotASignIn = "not a token and not a sign-in address: paste the address from the field of the sign-in page, or a token alone"
)

// errNotLoopback marks a delivery refused because a name resolves, or a
// connection goes, to an address that is not a loopback one.
var errNotLoopback = errors.New("not a loopback address")

// loginPaste implements `login --paste`: one line that is a token, or the
// final redirect URL of a sign-in that a browser on another machine ended
// on, which goes to the client waiting on this machine.
func (a *app) loginPaste(ctx context.Context, o loginOptions) error {
	_, _ = fmt.Fprint(a.stderr(), pastePrompt)
	line, err := a.readLine(ctx, maxSecretStdin)
	_, _ = fmt.Fprintln(a.stderr())
	if err != nil {
		return err
	}
	if target, ok := signInAddress(line); ok {
		return a.deliverSignIn(ctx, target)
	}
	if strings.Contains(line, "://") {
		return usagef("%s", msgNotASignIn)
	}
	if line == "" {
		return usagef("no token pasted: paste a token, or the address the sign-in page showed")
	}
	r, err := a.resolve(Flags{URL: o.url})
	if err != nil {
		return err
	}
	if r.URL == "" {
		return usagef("no broker address: pass --url or set %s", EnvURL)
	}
	info, err := client.New(r.URL, "").Info(ctx)
	if err != nil {
		return failWrap(err, "cannot reach the broker at %s", r.URL)
	}
	return a.loginToken(ctx, r, line, info.Auth.Provider, o.githubAPIURL)
}

// readLine reads one line of stdin, at most limit bytes without its line
// end, and returns it trimmed. It stops waiting when ctx ends. A line that
// is longer is a usage error, and the line is never repeated.
func (a *app) readLine(ctx context.Context, limit int) (string, error) {
	type result struct {
		line string
		long bool
		err  error
	}
	done := make(chan result, 1)
	go func() {
		br := bufio.NewReader(a.stdin())
		var buf []byte
		// room for spaces and the line end around a line of the limit
		for len(buf) < limit+pasteSlack {
			c, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				done <- result{err: err}
				return
			}
			if c == '\n' {
				break
			}
			buf = append(buf, c)
		}
		line := strings.TrimSpace(string(buf))
		done <- result{line: line, long: len(line) > limit || len(buf) >= limit+pasteSlack}
	}()
	select {
	case res := <-done:
		switch {
		case res.err != nil:
			return "", failWrap(res.err, "cannot read stdin")
		case res.long:
			return "", usagef("the line is longer than %d bytes", limit)
		}
		return res.line, nil
	case <-ctx.Done():
		return "", failWrap(errInterrupted, "cannot read stdin")
	}
}

// signInAddress reports whether line is the final redirect URL of an
// authorize page: an http URL on 127.0.0.1, [::1] or localhost with an
// explicit port and a query that holds code or error. It returns the URL.
// The query is the client's registered one (any bytes a registration takes,
// a ";" among them) with the broker's parameters after it, so a pair that
// url.ParseQuery refuses is skipped, not taken for the whole query.
func signInAddress(line string) (*url.URL, bool) {
	if !strings.Contains(line, "://") {
		return nil, false
	}
	u, err := url.Parse(line)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return nil, false
	}
	if !oauth.IsLoopbackHost(strings.ToLower(u.Hostname())) || !oauth.ValidPort(u.Port()) {
		return nil, false
	}
	q, _ := url.ParseQuery(u.RawQuery) // the pairs that parse are kept; the error is dropped
	if !q.Has(oauth.ParamCode) && !q.Has(oauth.ParamError) {
		return nil, false
	}
	return u, true
}

// deliverSignIn sends the sign-in address to the client that waits on it.
// It prints the port and the status, never the address.
func (a *app) deliverSignIn(ctx context.Context, target *url.URL) error {
	port := target.Port()
	timeout := pasteTimeout
	if a.env.pasteTimeout > 0 {
		timeout = a.env.pasteTimeout
	}
	// connected tells a client that took the connection and then gave no
	// answer from one that nobody listens for.
	var connected atomic.Bool
	dial := a.loopbackDialer()
	hc := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dial(ctx, network, addr)
				if err == nil {
					connected.Store(true)
				}
				return conn, err
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return usagef("%s", msgNotASignIn)
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, errNotLoopback) {
			return failf("the sign-in address does not lead to this machine: nothing was sent")
		}
		if ctx.Err() != nil {
			return failWrap(errInterrupted, "cannot deliver the sign-in")
		}
		if connected.Load() {
			return failf("the client on localhost:%s took the connection and gave no answer: is it still waiting?", port)
		}
		return failf("nobody listens on localhost:%s: is the client still waiting?", port)
	}
	_, _ = io.CopyN(io.Discard, resp.Body, pasteBodyLimit)
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return failf("the client on localhost:%s answered HTTP %d", port, resp.StatusCode)
	}
	_, err = fmt.Fprintf(a.stdout(), "delivered the sign-in to the client on localhost:%s (HTTP %d)\n", port, resp.StatusCode)
	return err
}

// loopbackDialer returns a dial function that connects to loopback
// addresses only: a name is resolved first and refused unless every answer
// is a loopback address, and the address of each connection is checked
// again when it is dialed.
func (a *app) loopbackDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	lookup := a.env.LookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	d := &net.Dialer{
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errNotLoopback
			}
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				return errNotLoopback
			}
			return nil
		},
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errNotLoopback
		}
		ips := []net.IP{net.ParseIP(host)}
		if ips[0] == nil {
			if ips, err = lookup(ctx, host); err != nil || len(ips) == 0 {
				return nil, errors.New("cannot resolve the host")
			}
		}
		for _, ip := range ips {
			if !ip.IsLoopback() {
				return nil, errNotLoopback
			}
		}
		var last error
		for _, ip := range ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}
