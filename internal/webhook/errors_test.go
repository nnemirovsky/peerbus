package webhook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
)

func TestErrorClass(t *testing.T) {
	const secretURL = "https://hooks.example/t3/token-abc123/more?k=secretvalue"
	wrap := func(err error) error {
		return &url.Error{Op: "Post", URL: secretURL, Err: &net.OpError{Op: "dial", Net: "tcp", Err: err}}
	}
	tests := []struct {
		name   string
		err    error
		status int
		want   string
	}{
		{"ok", nil, 200, ""},
		{"no content", nil, 204, ""},
		{"redirect", nil, 302, "redirect not followed"},
		{"gone", nil, 410, "status 410"},
		{"server error", nil, 500, "status 500"},
		{"too large", nil, 413, "status 413"},
		{"destination", wrap(ErrDestinationNotAllowed), 0, "destination not allowed"},
		{"deadline", wrap(context.DeadlineExceeded), 0, "timeout"},
		{"net timeout", wrap(timeoutErr{}), 0, "timeout"},
		{"dns", wrap(&net.DNSError{Err: "no such host", Name: "hooks.example"}), 0, "dns lookup failed"},
		{"refused", wrap(syscall.ECONNREFUSED), 0, "connection refused"},
		{"refused windows", wrap(wsaeconnrefused), 0, "connection refused"},
		{"unknown authority", wrap(x509.UnknownAuthorityError{}), 0, "tls handshake failed"},
		{"hostname", wrap(x509.HostnameError{Host: "hooks.example"}), 0, "tls handshake failed"},
		{"verification", wrap(&tls.CertificateVerificationError{Err: errors.New("bad")}), 0, "tls handshake failed"},
		{"record header", wrap(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), 0, "tls handshake failed"},
		{"response too large", wrap(ErrResponseTooLarge), 0, "response too large"},
		{"other", wrap(errors.New("connection reset: " + secretURL)), 0, "connection failed"},
	}
	for _, tc := range tests {
		got := ErrorClass(tc.err, tc.status)
		if got != tc.want {
			t.Errorf("%s: ErrorClass = %q, want %q", tc.name, got, tc.want)
		}
		for _, leak := range []string{"hooks.example", "token-abc123", "secretvalue", "t3/"} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: class %q leaks %q", tc.name, got, leak)
			}
		}
	}
	if got := ErrorClass(fmt.Errorf("wrapped: %w", ErrDestinationNotAllowed), 0); got != "destination not allowed" {
		t.Errorf("wrapped destination = %q", got)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
