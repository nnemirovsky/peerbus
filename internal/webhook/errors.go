package webhook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// wsaeconnrefused is the Windows socket error for a refused connection, which
// does not compare equal to syscall.ECONNREFUSED there.
const wsaeconnrefused = syscall.Errno(10061)

// ErrorClass reduces a failed delivery to one fixed phrase: the only text of a
// webhook failure that reaches last_error, a test reply, a disable reason or a
// log. It never formats err, so the URL (a *url.Error carries it), its path
// token and any response body stay out. A nil err with a 2xx status is no
// failure and gives "".
func ErrorClass(err error, status int) string {
	if err == nil {
		switch {
		case status >= 200 && status < 300:
			return ""
		case status >= 300 && status < 400:
			return "redirect not followed"
		default:
			return fmt.Sprintf("status %d", status)
		}
	}
	var (
		dnsErr   *net.DNSError
		netErr   net.Error
		errno    syscall.Errno
		unknown  x509.UnknownAuthorityError
		hostname x509.HostnameError
		invalid  x509.CertificateInvalidError
		verify   *tls.CertificateVerificationError
		header   tls.RecordHeaderError
		alert    tls.AlertError
	)
	switch {
	case errors.Is(err, ErrDestinationNotAllowed):
		return "destination not allowed"
	case errors.Is(err, ErrResponseTooLarge):
		return "response too large"
	case errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns lookup failed"
	case errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == wsaeconnrefused):
		return "connection refused"
	case errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid),
		errors.As(err, &verify), errors.As(err, &header), errors.As(err, &alert):
		return "tls handshake failed"
	default:
		return "connection failed"
	}
}
