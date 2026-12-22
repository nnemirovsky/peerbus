package broker

import (
	"errors"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

var pendingStart = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func newPending(t *testing.T, m *pendingMap, now time.Time) pendingAuth {
	t.Helper()
	p, err := m.create(now, pendingRequest{ClientID: "pbcl_x", RedirectURI: "http://127.0.0.1:1/cb"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return p
}

// within reports whether s lies in the memory of big.
func within(s, big string) bool {
	if len(s) == 0 {
		return false
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(big)))
	at := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return at >= start && at < start+uintptr(len(big))
}

// TestPending_KeepsNoPartOfTheRequest: the values of an authorization
// request are substrings of its raw query, and an entry keeps copies of
// them, so a large parameter the broker ignores is not kept alive with it.
func TestPending_KeepsNoPartOfTheRequest(t *testing.T) {
	raw := "client_id=pbcl_x&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb&state=s1&code_challenge=" +
		strings.Repeat("c", 43) + "&ignored=" + strings.Repeat("x", 1<<20)
	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	req := pendingRequest{
		ClientID: q.Get("client_id"), ClientName: q.Get("client_id"), DocumentHost: q.Get("client_id"),
		RedirectURI: q.Get("client_id"), State: q.Get("state"), Challenge: q.Get("code_challenge"),
		Resource: q.Get("state"), Scope: q.Get("state"),
	}
	if !within(req.State, raw) || !within(req.Challenge, raw) {
		t.Fatal("the parsed values are not substrings of the query: the test proves nothing")
	}
	var m pendingMap
	p, err := m.create(pendingStart, req)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	kept := m.entries[p.ID].pendingRequest
	m.mu.Unlock()
	if !reflect.DeepEqual(kept, req) {
		t.Fatalf("kept %+v, want %+v", kept, req)
	}
	v := reflect.ValueOf(kept)
	for i := range v.NumField() {
		if s := v.Field(i).String(); within(s, raw) {
			t.Errorf("%s is kept in the memory of the request", v.Type().Field(i).Name)
		}
	}
}

func TestPending_CreateAndLookup(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	if p.Status != statusChoose || len(p.ID) != 22 || len(p.Binding) != 43 || len(p.CSRF) != 43 {
		t.Fatalf("entry = %+v", p)
	}
	if !p.Expires.Equal(pendingStart.Add(15 * time.Minute)) {
		t.Errorf("expires = %v", p.Expires)
	}
	other := newPending(t, &m, pendingStart)
	if other.ID == p.ID || other.Binding == p.Binding || other.CSRF == p.CSRF {
		t.Errorf("two entries share a secret")
	}

	tests := []struct {
		name          string
		id, bind, csr string
		check         bool
		now           time.Time
		want          pendingLookup
	}{
		{"page load", p.ID, p.Binding, "", false, pendingStart, pendingFound},
		{"form", p.ID, p.Binding, p.CSRF, true, pendingStart, pendingFound},
		{"form without csrf", p.ID, p.Binding, "", true, pendingStart, pendingForeign},
		{"form with a wrong csrf", p.ID, p.Binding, other.CSRF, true, pendingStart, pendingForeign},
		{"another entry's binding", p.ID, other.Binding, p.CSRF, true, pendingStart, pendingForeign},
		{"no binding", p.ID, "", "", false, pendingStart, pendingForeign},
		{"unknown id", "nope", p.Binding, p.CSRF, true, pendingStart, pendingForeign},
		{"just before expiry", p.ID, p.Binding, "", false, pendingStart.Add(15*time.Minute - time.Nanosecond), pendingFound},
		{"at expiry", p.ID, p.Binding, "", false, pendingStart.Add(15 * time.Minute), pendingExpired},
		{"expired, wrong binding", p.ID, "x", "", false, pendingStart.Add(time.Hour), pendingForeign},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := m.lookup(tc.id, tc.bind, tc.csr, tc.check, tc.now); got != tc.want {
				t.Errorf("lookup = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestPending_Cap(t *testing.T) {
	var m pendingMap
	for range maxPending {
		newPending(t, &m, pendingStart)
	}
	if _, err := m.create(pendingStart, pendingRequest{}); !errors.Is(err, errPendingFull) {
		t.Fatalf("create at the cap: %v", err)
	}
	// An insert removes the expired entries first.
	if _, err := m.create(pendingStart.Add(15*time.Minute), pendingRequest{}); err != nil {
		t.Fatalf("create after expiry: %v", err)
	}
	if n := m.count(); n != 1 {
		t.Errorf("count = %d, want 1", n)
	}
}

func TestPending_Sweep(t *testing.T) {
	var m pendingMap
	a := newPending(t, &m, pendingStart)
	b := newPending(t, &m, pendingStart.Add(10*time.Minute))
	m.sweep(pendingStart.Add(14 * time.Minute))
	if m.count() != 2 {
		t.Fatalf("count = %d before expiry", m.count())
	}
	m.sweep(pendingStart.Add(15 * time.Minute))
	if _, res := m.lookup(a.ID, a.Binding, "", false, pendingStart); res != pendingForeign {
		t.Errorf("the expired entry is still there")
	}
	if _, res := m.lookup(b.ID, b.Binding, "", false, pendingStart.Add(15*time.Minute)); res != pendingFound {
		t.Errorf("the live entry is gone")
	}
}

// count returns how many entries there are, expired ones included.
func (m *pendingMap) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

func TestPending_CancelTransitions(t *testing.T) {
	for _, tc := range []struct {
		status pendingStatus
		want   bool
	}{
		{statusChoose, true},
		{statusDevice, true},
		{statusDenied, true},
		{statusFailed, true},
		{statusApproved, false},
		{statusUsed, false},
		{statusCancelled, false},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			var m pendingMap
			p := newPending(t, &m, pendingStart)
			m.update(p.ID, pendingStart, func(e *pendingAuth) bool { e.Status = tc.status; return true })
			if got := m.cancel(p.ID, pendingStart); got != tc.want {
				t.Errorf("cancel = %v, want %v", got, tc.want)
			}
		})
	}
}

// Two tabs completing one transition: one wins.
func TestPending_OneTransitionWins(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m.cancel(p.ID, pendingStart) {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d cancels won, want 1", wins.Load())
	}
}

func TestPending_PollFlag(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	if _, ok := m.beginPoll(p.ID, pendingStart); ok {
		t.Fatal("polled an entry in choose")
	}
	m.update(p.ID, pendingStart, func(e *pendingAuth) bool {
		e.Status, e.Device = statusDevice, pendingDevice{Handle: "h1"}
		return true
	})
	handle, ok := m.beginPoll(p.ID, pendingStart)
	if !ok || handle != "h1" {
		t.Fatalf("beginPoll = %q, %v", handle, ok)
	}
	if _, ok := m.beginPoll(p.ID, pendingStart); ok {
		t.Fatal("a second poll started while one is in flight")
	}
	applied := m.endPoll(p.ID, "h1", pendingStart, func(e *pendingAuth) { e.Status = statusApproved })
	if !applied {
		t.Fatal("the result was not applied")
	}
	got, _ := m.lookup(p.ID, p.Binding, "", false, pendingStart)
	if got.Status != statusApproved || got.Polling {
		t.Errorf("entry = %+v", got)
	}

	// An entry that moved on meanwhile: the flag clears, the result is not applied.
	q := newPending(t, &m, pendingStart)
	m.update(q.ID, pendingStart, func(e *pendingAuth) bool {
		e.Status, e.Device = statusDevice, pendingDevice{Handle: "h2"}
		return true
	})
	if _, ok := m.beginPoll(q.ID, pendingStart); !ok {
		t.Fatal("beginPoll")
	}
	m.cancel(q.ID, pendingStart)
	if m.endPoll(q.ID, "h2", pendingStart, func(e *pendingAuth) { e.Status = statusApproved }) {
		t.Error("applied a result to a cancelled entry")
	}
	if got, _ := m.lookup(q.ID, q.Binding, "", false, pendingStart); got.Polling || got.Status != statusCancelled {
		t.Errorf("entry = %+v", got)
	}
	// Another handle (the device flow was started again) is not applied either.
	r := newPending(t, &m, pendingStart)
	m.update(r.ID, pendingStart, func(e *pendingAuth) bool {
		e.Status, e.Device = statusDevice, pendingDevice{Handle: "h3"}
		return true
	})
	m.beginPoll(r.ID, pendingStart)
	if m.endPoll(r.ID, "old", pendingStart, func(e *pendingAuth) { e.Status = statusApproved }) {
		t.Error("applied a result for another handle")
	}
}

func TestPending_StartDeviceExtendsAndCaps(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	at := pendingStart.Add(14 * time.Minute)
	if !m.startDevice(p.ID, at, pendingDevice{Handle: "h", Expires: at.Add(15 * time.Minute)}) {
		t.Fatal("startDevice refused an entry in choose")
	}
	got, _ := m.snapshot(p.ID, at)
	if got.Status != statusDevice || !got.Expires.Equal(pendingStart.Add(29*time.Minute)) {
		t.Fatalf("entry = %+v", got)
	}
	if m.startDevice(p.ID, at, pendingDevice{Handle: "again"}) {
		t.Error("startDevice took an entry that is in device already")
	}

	// A device code that outlives the longest life is cut at it.
	q := newPending(t, &m, pendingStart)
	if !m.startDevice(q.ID, pendingStart, pendingDevice{Handle: "h", Expires: pendingStart.Add(2 * time.Hour)}) {
		t.Fatal("startDevice")
	}
	if got, _ := m.snapshot(q.ID, pendingStart); !got.Expires.Equal(pendingStart.Add(pendingMaxLife)) {
		t.Errorf("expires %v, want the longest life", got.Expires)
	}

	// A device code that ends before the entry does leaves the expiry alone.
	r := newPending(t, &m, pendingStart)
	if !m.startDevice(r.ID, pendingStart, pendingDevice{Handle: "h", Expires: pendingStart.Add(time.Minute)}) {
		t.Fatal("startDevice")
	}
	if got, _ := m.snapshot(r.ID, pendingStart); !got.Expires.Equal(pendingStart.Add(pendingLife)) {
		t.Errorf("expires %v, want it unchanged", got.Expires)
	}
}

// An approval late in the life of an entry does not keep it past its longest
// life: the cookie that binds it ends there, so a reload of the done page
// after it would be taken for another browser.
func TestPending_ApproveCapsTheExpiry(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	at := pendingStart.Add(14 * time.Minute)
	if !m.startDevice(p.ID, at, pendingDevice{Handle: "h", Expires: at.Add(15 * time.Minute)}) {
		t.Fatal("startDevice")
	}
	late := pendingStart.Add(28 * time.Minute)
	if !m.approve(p.ID, late, "alice", "code", late.Add(codeLife)) {
		t.Fatal("approve")
	}
	got, _ := m.snapshot(p.ID, late)
	if want := pendingStart.Add(pendingMaxLife); !got.Expires.Equal(want) {
		t.Errorf("expires %v, want the longest life %v", got.Expires, want)
	}
	if time.Duration(cookieMaxAge)*time.Second != pendingMaxLife {
		t.Errorf("the cookie lives %ds, want the longest life of an entry", cookieMaxAge)
	}
}

func TestPending_EndPollIgnoresAnExpiredEntry(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	m.update(p.ID, pendingStart, func(e *pendingAuth) bool {
		e.Status, e.Device = statusDevice, pendingDevice{Handle: "h"}
		return true
	})
	m.beginPoll(p.ID, pendingStart)
	if m.endPoll(p.ID, "h", pendingStart.Add(pendingLife), func(e *pendingAuth) { e.Status = statusApproved }) {
		t.Error("a result was applied to an expired entry")
	}
	if _, ok := m.snapshot(p.ID, pendingStart.Add(pendingLife)); ok {
		t.Error("an expired entry has a snapshot")
	}
}

func TestPending_ApproveAndPasteFailures(t *testing.T) {
	var m pendingMap
	p := newPending(t, &m, pendingStart)
	status := func() pendingStatus {
		t.Helper()
		e, ok := m.snapshot(p.ID, pendingStart)
		if !ok {
			t.Fatal("the entry is gone")
		}
		return e.Status
	}
	for i := 1; i < 5; i++ {
		if !m.pasteFailed(p.ID, pendingStart, "no") || status() != statusChoose {
			t.Fatalf("failure %d: %v", i, status())
		}
	}
	if !m.pasteFailed(p.ID, pendingStart, "no") || status() != statusFailed {
		t.Fatalf("fifth failure: %v", status())
	}
	if m.pasteFailed(p.ID, pendingStart, "no") {
		t.Error("a failed entry took another failure")
	}
	if m.approve(p.ID, pendingStart, "alice", "code", pendingStart.Add(5*time.Minute)) {
		t.Error("a failed entry was approved")
	}

	q := newPending(t, &m, pendingStart)
	until := pendingStart.Add(5 * time.Minute)
	if !m.approve(q.ID, pendingStart, "alice", "code", until) {
		t.Fatal("approve")
	}
	if m.approve(q.ID, pendingStart, "bob", "other", until) {
		t.Error("an approved entry was approved again")
	}
	got, _ := m.snapshot(q.ID, pendingStart)
	if got.Status != statusApproved || got.Login != "alice" || got.Code != "code" || !got.Expires.Equal(until) {
		t.Errorf("entry = %+v", got)
	}
	if m.setNotice(q.ID, pendingStart, "x") {
		t.Error("a notice was set on an approved entry")
	}
}
