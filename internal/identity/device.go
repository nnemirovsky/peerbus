package identity

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
	"time"
)

const (
	// defaultPollInterval is the time between two token polls when the
	// provider names none (RFC 8628, section 3.2).
	defaultPollInterval = 5 * time.Second
	// slowDownStep is what a slow_down answer adds to the poll interval when
	// it names no new one (RFC 8628, section 3.5).
	slowDownStep = 5 * time.Second
	// deviceGrantType is the grant type of a device-flow token request.
	deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
)

// The error codes of a device-flow token poll that are not a failure of the
// request (RFC 8628, section 3.5).
const (
	oauthAuthorizationPending = "authorization_pending"
	oauthSlowDown             = "slow_down"
	oauthExpiredToken         = "expired_token"
	oauthAccessDenied         = "access_denied"
)

// pollOutcome is what one token poll found out.
type pollOutcome int

// The outcomes of one token poll.
const (
	pollPending pollOutcome = iota
	pollSlowDown
	pollGone
	pollGranted
	pollFailed
)

// deviceLogin is a started device-flow login the user has not completed yet.
type deviceLogin struct {
	deviceCode string
	// interval is the shortest time the provider allows between two polls.
	interval time.Duration
	// nextPoll is the earliest time the provider may be asked again.
	nextPoll time.Time
	expires  time.Time
	// polling is set while a poll is on its way to the provider, so a second
	// caller does not send another one.
	polling bool
}

// deviceLogins is the state machine of the RFC 8628 device flow that the
// providers share: the pending logins by handle, the poll throttle, the
// slow_down rule and the rule that a handle is spent once a token arrives.
// It makes no request: each provider brings the request and the decoding of
// the answer (an exchange function) and turns a granted answer (of type T)
// into an identity.
type deviceLogins[T any] struct {
	now func() time.Time

	mu      sync.Mutex
	pending map[string]*deviceLogin // by handle
}

func newDeviceLogins[T any](now func() time.Time) *deviceLogins[T] {
	return &deviceLogins[T]{now: now, pending: make(map[string]*deviceLogin)}
}

// add records a started login under a fresh random handle and forgets the
// logins that expired without being completed.
func (d *deviceLogins[T]) add(deviceCode string, interval, expiresIn time.Duration) string {
	handle := rand.Text()
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for h, p := range d.pending {
		if !now.Before(p.expires) {
			delete(d.pending, h)
		}
	}
	d.pending[handle] = &deviceLogin{
		deviceCode: deviceCode,
		interval:   interval,
		nextPoll:   now,
		expires:    now.Add(expiresIn),
	}
	return handle
}

// poll asks exchange whether the user has approved the login behind handle.
//
// The provider is asked no more often than the interval it set: a poll that
// comes early, or while another poll for the same handle is on its way,
// answers pending without a request. A slow_down answer lengthens the
// interval. exchange returns the outcome, the answer of a pollGranted, the
// interval a pollSlowDown named (zero when it named none) and the error of a
// pollGone or a pollFailed.
//
// Once a token is granted the handle is spent, whatever happens next: the
// granted answer is returned and the caller identifies the user. A code the
// user refused or let expire answers ErrUnknownHandle, like a handle that was
// never issued.
func (d *deviceLogins[T]) poll(
	ctx context.Context, handle string,
	exchange func(ctx context.Context, deviceCode string) (pollOutcome, T, time.Duration, error),
) (granted T, pending bool, err error) {
	var zero T
	now := d.now()
	d.mu.Lock()
	p, ok := d.pending[handle]
	if !ok {
		d.mu.Unlock()
		return zero, false, ErrUnknownHandle
	}
	if !now.Before(p.expires) {
		delete(d.pending, handle)
		d.mu.Unlock()
		return zero, false, fmt.Errorf("%w: the device code expired", ErrUnknownHandle)
	}
	if p.polling || now.Before(p.nextPoll) {
		d.mu.Unlock()
		return zero, true, nil
	}
	p.polling = true
	// The interval is counted from before the request, so a client that
	// polls the broker at this interval is never early.
	p.nextPoll = now.Add(p.interval)
	deviceCode := p.deviceCode
	d.mu.Unlock()

	outcome, answer, interval, err := exchange(ctx, deviceCode)

	d.mu.Lock()
	p.polling = false
	switch outcome {
	case pollSlowDown:
		if interval <= p.interval {
			interval = p.interval + slowDownStep
		}
		p.interval = interval
		p.nextPoll = now.Add(interval)
	case pollGone, pollGranted:
		if d.pending[handle] == p {
			delete(d.pending, handle)
		}
	}
	d.mu.Unlock()

	switch outcome {
	case pollPending, pollSlowDown:
		return zero, true, nil
	case pollGranted:
		return answer, false, nil
	default:
		return zero, false, err
	}
}

// oauthCode returns an OAuth error code for an error message. A value that
// does not look like a code is not repeated: it comes from a reply that can
// hold anything.
func oauthCode(code string) string {
	if len(code) > 64 {
		return "an unrecognised error"
	}
	for i := 0; i < len(code); i++ {
		if c := code[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "an unrecognised error"
		}
	}
	return code
}
