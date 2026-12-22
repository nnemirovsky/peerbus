package webhook

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"time"
)

const (
	// PostTimeout bounds one webhook POST, dial to last byte.
	PostTimeout = 10 * time.Second
	// MaxResponseBytes is how much of a response is read, and discarded.
	MaxResponseBytes = 4 << 10
)

// ErrResponseTooLarge is the error of a Get whose answer is longer than the
// limit it was given.
var ErrResponseTooLarge = errors.New("response too large")

// Response is what Get returns: the status, the headers and the body, which
// is at most the limit given to Get.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Resolver turns a host name into addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Client posts webhook bodies to destinations the Policy allows. It uses no
// proxy, never follows a redirect and checks the address it connects to, so a
// DNS change after the webhook was set is caught on every POST.
type Client struct {
	policy  *Policy
	http    *http.Client
	timeout time.Duration
}

// NewClient returns a Client for policy whose requests take at most
// PostTimeout. A nil resolver means net.DefaultResolver.
func NewClient(policy *Policy, resolver Resolver) *Client {
	return NewClientTimeout(policy, resolver, PostTimeout)
}

// NewClientTimeout returns a Client for policy whose requests take at most
// timeout, dial to last byte. The transport goes on with a connection it
// started after the request that wanted it ended, so each step of a
// connection is bounded by timeout on its own as well: the dial (the name
// lookup included), the TLS handshake and the wait for the response headers.
// A destination that accepts the connection and never answers leaves nothing
// behind past that. A nil resolver means net.DefaultResolver.
func NewClientTimeout(policy *Policy, resolver Resolver, timeout time.Duration) *Client {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	c := &Client{policy: policy, timeout: timeout}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           c.dialContext(resolver),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	c.http = &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

// Post sends body to rawURL and returns the HTTP status. A 3xx status is
// returned as it came (the redirect is not followed) and the caller treats
// anything outside 2xx as a failure. The error, when any, is for ErrorClass
// and must not be formatted. At most MaxResponseBytes of the answer are read.
func (c *Client) Post(ctx context.Context, rawURL string, header http.Header, body []byte) (int, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, errors.New("webhook url is not valid")
	}
	if err := c.policy.AllowURL(u); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("webhook request could not be built")
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))
	return resp.StatusCode, nil
}

// Get fetches rawURL with a GET that asks for JSON, sends no cookie and no
// credential, and returns the status, the headers and at most maxBytes of the
// body. A 3xx status is returned as it came, not followed. An answer longer
// than maxBytes is ErrResponseTooLarge. The error, when any, is for
// ErrorClass and must not be formatted.
func (c *Client) Get(ctx context.Context, rawURL string, maxBytes int) (*Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("fetch url is not valid")
	}
	if err := c.policy.AllowURL(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("fetch request could not be built")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBytes {
		return nil, ErrResponseTooLarge
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: body}, nil
}

func (c *Client) dialContext(resolver Resolver) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, c.timeout)
		defer cancel()
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, ErrDestinationNotAllowed
		}
		portNum, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, ErrDestinationNotAllowed
		}
		byName := true
		var addrs []netip.Addr
		if a, perr := netip.ParseAddr(host); perr == nil {
			byName = false
			addrs = []netip.Addr{a}
		} else {
			addrs, err = resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, &net.DNSError{Err: "lookup failed", Name: "webhook host"}
			}
			if len(addrs) == 0 {
				return nil, &net.DNSError{Err: "no addresses", Name: "webhook host"}
			}
		}
		d := &net.Dialer{
			Control: func(_, address string, _ syscall.RawConn) error {
				ap, perr := netip.ParseAddrPort(address)
				if perr != nil {
					return ErrDestinationNotAllowed
				}
				return c.policy.AllowAddr(ap.Addr(), byName)
			},
		}
		var lastErr error
		for _, a := range addrs {
			conn, derr := d.DialContext(ctx, network, netip.AddrPortFrom(a.Unmap(), uint16(portNum)).String())
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
}
