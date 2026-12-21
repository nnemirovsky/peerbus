package broker

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	// maxPending is how many pending authorizations the broker keeps.
	maxPending = 1000
	// pendingLife is how long a pending authorization lives from its start.
	pendingLife = 15 * time.Minute
	// pendingMaxLife is the longest a pending authorization lives, however
	// far a device code or an approved code pushes its expiry.
	pendingMaxLife = 30 * time.Minute
)

// pendingStatus is where a pending authorization stands.
type pendingStatus string

// The statuses of a pending authorization.
const (
	statusChoose    pendingStatus = "choose"
	statusDevice    pendingStatus = "device"
	statusApproved  pendingStatus = "approved"
	statusUsed      pendingStatus = "used"
	statusDenied    pendingStatus = "denied"
	statusFailed    pendingStatus = "failed"
	statusCancelled pendingStatus = "cancelled"
)

var errPendingFull = errors.New("oauth: too many pending authorizations")

// pendingDevice is the device flow of a pending authorization in status
// device.
type pendingDevice struct {
	Handle          string
	UserCode        string
	VerificationURI string
	Interval        time.Duration
	Expires         time.Time
}

// pendingRequest is what an authorization request asks for, as the broker
// accepted it.
type pendingRequest struct {
	ClientID     string
	ClientName   string
	DocumentHost string
	RedirectURI  string
	State        string
	Challenge    string
	Resource     string
	Scope        string
}

// pendingAuth is one authorization on its way: the request, the secrets that
// bind it to a browser, and where the sign-in stands. A copy of it is a
// snapshot: the map changes the original only under its mutex.
type pendingAuth struct {
	ID string
	// Binding is the value of the browser's cookie, CSRF the hidden field of
	// every form. Neither is shown anywhere but there.
	Binding string
	CSRF    string
	pendingRequest

	Status pendingStatus
	// Notice is the line the next page shows.
	Notice string
	Device pendingDevice
	// Polling is set while a poll of the device flow is in flight.
	Polling       bool
	PasteFailures int
	// Code is the plain code, from approved until it expires or is used.
	Code    string
	Login   string
	Created time.Time
	Expires time.Time
}

// pendingLookup is what finding a pending authorization came to.
type pendingLookup int

const (
	// pendingFound: the entry exists, is not expired and the browser's
	// binding (and CSRF field, when asked) match.
	pendingFound pendingLookup = iota
	// pendingForeign: no such entry, or another browser's binding or CSRF.
	pendingForeign
	// pendingExpired: the entry is the browser's and has expired.
	pendingExpired
)

// pendingMap holds the pending authorizations, under one mutex: every
// transition is made while it is held, so two tabs cannot both complete one.
type pendingMap struct {
	mu      sync.Mutex
	entries map[string]*pendingAuth
}

// randomToken returns n random bytes in base64url.
func randomToken(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// create adds a pending authorization in status choose and returns a
// snapshot of it. Expired entries go first, and a map that is still full
// refuses with errPendingFull.
func (m *pendingMap) create(now time.Time, req pendingRequest) (pendingAuth, error) {
	id, err := randomToken(16)
	if err != nil {
		return pendingAuth{}, err
	}
	binding, err := randomToken(32)
	if err != nil {
		return pendingAuth{}, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return pendingAuth{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
	if len(m.entries) >= maxPending {
		return pendingAuth{}, errPendingFull
	}
	if m.entries == nil {
		m.entries = make(map[string]*pendingAuth)
	}
	p := &pendingAuth{
		ID: id, Binding: binding, CSRF: csrf, pendingRequest: req,
		Status: statusChoose, Created: now, Expires: now.Add(pendingLife),
	}
	m.entries[id] = p
	return *p, nil
}

// lookup finds the entry id for the browser that presents binding. A
// non-empty csrf must match too (a form post); an empty one asks for no CSRF
// check (a page load). The comparisons take constant time.
func (m *pendingMap) lookup(id, binding, csrf string, check bool, now time.Time) (pendingAuth, pendingLookup) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.entries[id]
	if !ok {
		return pendingAuth{}, pendingForeign
	}
	good := equalSecret(p.Binding, binding)
	if check {
		good = equalSecret(p.CSRF, csrf) && good
	}
	if !good {
		return pendingAuth{}, pendingForeign
	}
	if !now.Before(p.Expires) {
		return pendingAuth{}, pendingExpired
	}
	return *p, pendingFound
}

// update runs fn on the entry id while the mutex is held, if the entry exists
// and has not expired, and reports whether it ran. fn is the transition: it
// checks the status it needs and changes the entry, and what it returns is
// what update returns, so a caller learns whether it won.
func (m *pendingMap) update(id string, now time.Time, fn func(p *pendingAuth) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.entries[id]
	if !ok || !now.Before(p.Expires) {
		return false
	}
	return fn(p)
}

// cancel moves an entry that is still waiting on the user (choose, device,
// denied or failed) to cancelled, and reports whether it did.
func (m *pendingMap) cancel(id string, now time.Time) bool {
	return m.update(id, now, func(p *pendingAuth) bool {
		switch p.Status {
		case statusChoose, statusDevice, statusDenied, statusFailed:
			p.Status = statusCancelled
			return true
		}
		return false
	})
}

// extend moves the expiry of an entry to until, never past the longest life
// of an entry and never earlier than it is now, and reports whether the
// entry exists.
func (m *pendingMap) extend(id string, now, until time.Time) bool {
	return m.update(id, now, func(p *pendingAuth) bool {
		if latest := p.Created.Add(pendingMaxLife); until.After(latest) {
			until = latest
		}
		if until.After(p.Expires) {
			p.Expires = until
		}
		return true
	})
}

// beginPoll marks a poll of the device flow as in flight and returns the
// handle to poll. It does so only for an entry in status device with no poll
// in flight: a second load of the page while one runs polls nothing.
func (m *pendingMap) beginPoll(id string, now time.Time) (handle string, ok bool) {
	ok = m.update(id, now, func(p *pendingAuth) bool {
		if p.Status != statusDevice || p.Polling {
			return false
		}
		p.Polling, handle = true, p.Device.Handle
		return true
	})
	return handle, ok
}

// endPoll clears the in-flight flag and, only while the entry is still in
// status device with that handle and has not expired, runs apply on it (the
// poll's result). It reports whether apply ran. The flag is cleared either
// way; an entry that expired meanwhile is simply gone from the caller's point
// of view.
func (m *pendingMap) endPoll(id, handle string, now time.Time, apply func(p *pendingAuth)) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.entries[id]
	if !ok {
		return false
	}
	p.Polling = false
	if p.Status != statusDevice || p.Device.Handle != handle || !now.Before(p.Expires) {
		return false
	}
	apply(p)
	return true
}

// snapshot returns a copy of the entry id, or false when there is none or it
// has expired. It checks no binding: the caller has done so.
func (m *pendingMap) snapshot(id string, now time.Time) (pendingAuth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.entries[id]
	if !ok || !now.Before(p.Expires) {
		return pendingAuth{}, false
	}
	return *p, true
}

// startDevice moves an entry in status choose to device with the device flow
// dev and extends its expiry to the device code's (see extend). It reports
// whether the entry was still in choose.
func (m *pendingMap) startDevice(id string, now time.Time, dev pendingDevice) bool {
	return m.update(id, now, func(p *pendingAuth) bool {
		if p.Status != statusChoose {
			return false
		}
		p.Status, p.Device, p.Notice, p.Polling = statusDevice, dev, "", false
		if latest := p.Created.Add(pendingMaxLife); dev.Expires.After(p.Expires) {
			p.Expires = dev.Expires
			if p.Expires.After(latest) {
				p.Expires = latest
			}
		}
		return true
	})
}

// setNotice sets the notice of an entry in status choose or device.
func (m *pendingMap) setNotice(id string, now time.Time, notice string) bool {
	return m.update(id, now, func(p *pendingAuth) bool {
		if p.Status != statusChoose && p.Status != statusDevice {
			return false
		}
		p.Notice = notice
		return true
	})
}

// approve moves an entry in status choose or device to approved with the
// plain code, which is good until expires, and reports whether it did. Of two
// tabs completing at once only one wins.
func (m *pendingMap) approve(id string, now time.Time, login, code string, expires time.Time) bool {
	return m.update(id, now, func(p *pendingAuth) bool {
		if p.Status != statusChoose && p.Status != statusDevice {
			return false
		}
		markApproved(p, login, code, expires)
		return true
	})
}

// markApproved is the transition to approved. The caller holds the mutex.
func markApproved(p *pendingAuth, login, code string, expires time.Time) {
	p.Status, p.Code, p.Login, p.Expires = statusApproved, code, login, expires
	p.Notice, p.Device = "", pendingDevice{}
}

// markUsed moves the approved entry whose code is code to used and drops the
// plain code, and reports whether there was one. The token endpoint calls it
// after an exchange, so the done page stops showing a code that is spent.
func (m *pendingMap) markUsed(code string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.entries {
		if p.Status == statusApproved && equalSecret(p.Code, code) {
			p.Status, p.Code = statusUsed, ""
			return true
		}
	}
	return false
}

// pasteFailed counts a failed token paste of an entry in status choose with
// notice, and moves the entry to failed at pasteFailureLimit. It returns the status
// the entry is in afterwards, and whether the entry could take the failure.
func (m *pendingMap) pasteFailed(id string, now time.Time, notice string) (pendingStatus, bool) {
	var status pendingStatus
	ok := m.update(id, now, func(p *pendingAuth) bool {
		if p.Status != statusChoose {
			return false
		}
		p.PasteFailures++
		p.Notice = notice
		if p.PasteFailures >= pasteFailureLimit {
			p.Status, p.Notice = statusFailed, ""
		}
		status = p.Status
		return true
	})
	return status, ok
}

// sweep drops the expired entries.
func (m *pendingMap) sweep(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)
}

func (m *pendingMap) sweepLocked(now time.Time) {
	for id, p := range m.entries {
		if !now.Before(p.Expires) {
			delete(m.entries, id)
		}
	}
}

// count returns how many entries there are, expired ones included.
func (m *pendingMap) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
