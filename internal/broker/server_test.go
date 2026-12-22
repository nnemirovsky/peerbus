package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// serving is a Serve or ListenAndServe call that runs in a goroutine of the
// test.
type serving struct {
	// stop ends the context of the call.
	stop context.CancelFunc
	// result receives what the call returned.
	result chan error
}

// serveOn runs Serve on a fresh loopback listener and returns the call and
// the base address of the API there.
func (tb *testBroker) serveOn(t *testing.T) (*serving, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sv := &serving{stop: cancel, result: make(chan error, 1)}
	go func() { sv.result <- tb.svc.Serve(ctx, ln) }()
	return sv, "http://" + ln.Addr().String()
}

// wait returns what the call returned, and fails the test when it does not
// return in time.
func (sv *serving) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-sv.result:
		return err
	case <-time.After(streamTimeout):
		t.Fatal("the server did not return")
		return nil
	}
}

// getInfo reads the info of the broker at base.
func (tb *testBroker) getInfo(t *testing.T, base string) wire.InfoReply {
	t.Helper()
	resp, err := tb.client.Get(base + wire.PathInfo)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET info: status %d", resp.StatusCode)
	}
	var info wire.InfoReply
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	return info
}

// streamAt opens the event stream of a session through the server at base.
func (tb *testBroker) streamAt(t *testing.T, base, token, session string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	target := base + wire.PathStream + "?" + wire.StreamSessionParam + "=" + url.QueryEscape(session)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := tb.streams.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("GET stream: status %d", resp.StatusCode)
	}
	return readStream(ctx, cancel, resp.Header, resp.Body)
}

// TestHTTPServer: the server bounds the time for a request header and the
// time a connection may sit idle, and has no timeout for a whole request,
// which would cut every event stream.
func TestHTTPServer(t *testing.T) {
	tb := newTestBroker(t)
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := tb.svc.httpServer(base)
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("ReadHeaderTimeout = %s, want 10s", srv.ReadHeaderTimeout)
	}
	// Longer than the 90 seconds after which the HTTP client of Go drops an
	// idle connection, so the client closes first.
	if srv.IdleTimeout != 2*time.Minute {
		t.Errorf("IdleTimeout = %s, want 2m: an idle connection must not be held for ever", srv.IdleTimeout)
	}
	if srv.WriteTimeout != 0 || srv.ReadTimeout != 0 {
		t.Errorf("WriteTimeout = %s, ReadTimeout = %s, want none: a stream is one endless reply",
			srv.WriteTimeout, srv.ReadTimeout)
	}
	got := srv.BaseContext(nil)
	if b, _ := got.Value(serverBaseKey{}).(context.Context); b != base {
		t.Error("the requests do not carry the base context for detach")
	}
	cancel()
	select {
	case <-got.Done():
	default:
		t.Error("the requests do not run under the base context")
	}
	if srv.Handler == nil || srv.ErrorLog == nil {
		t.Error("the server has no handler or no error log")
	}
}

// TestServe: Serve answers the API on its listener until its context ends,
// then ends the streams, closes the listener and returns nil.
func TestServe(t *testing.T) {
	tb := twoPeers(t)
	sv, base := tb.serveOn(t)

	if info := tb.getInfo(t, base); info.ProtocolVersion != wire.ProtocolVersion || info.Auth.Provider != identity.ProviderStatic {
		t.Errorf("info = %+v", info)
	}
	s := tb.streamAt(t, base, tb.token(t, "alice"), "laptop")
	s.backlog(t)
	sent := tb.sendDirect(t, "bob", "desk", "alice/laptop", "through the real server")
	if msg := s.message(t); msg.ID != sent.ID {
		t.Errorf("record = %s, want %s", msg.ID, sent.ID)
	}

	sv.stop()
	if err := sv.wait(t); err != nil {
		t.Fatalf("Serve = %v, want nil after a shutdown", err)
	}
	// The stream ended without a closing event, and nobody listens any more.
	s.ended(t)
	tb.wantAttached(t)
	tb.client.CloseIdleConnections()
	if resp, err := tb.client.Get(base + wire.PathInfo); err == nil {
		_ = resp.Body.Close()
		t.Error("the server still answers after Serve returned")
	}
	log := tb.log.String()
	for _, want := range []string{`msg="broker listening" addr=127.0.0.1:`, `msg="broker stopped"`, "reason=shutdown"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log does not hold %q:\n%s", want, log)
		}
	}
}

// blockingFlow is a provider whose device-flow poll waits for the end of the
// request's context.
type blockingFlow struct {
	stubProvider
	entered   chan struct{}
	cancelled chan struct{}
}

func (p *blockingFlow) Start(context.Context) (identity.DeviceStart, error) {
	return identity.DeviceStart{}, errors.New("not used")
}

func (p *blockingFlow) Poll(ctx context.Context, _ string) (identity.Identity, bool, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.cancelled)
	return identity.Identity{}, false, ctx.Err()
}

// TestServe_ShutdownCancelsRequests: a request that is being served when the
// shutdown starts has its context cancelled, so a call that waits for
// somebody else does not hold the shutdown up.
func TestServe_ShutdownCancelsRequests(t *testing.T) {
	flow := &blockingFlow{
		stubProvider: stubProvider{name: identity.ProviderGitHub, allowed: func(identity.Identity) error { return nil }},
		entered:      make(chan struct{}),
		cancelled:    make(chan struct{}),
	}
	tb := newTestBroker(t, withProvider(flow))
	sv, base := tb.serveOn(t)

	status := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, base+wire.PathDevicePoll, strings.NewReader(`{"handle":"h"}`))
		if err != nil {
			status <- 0
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := tb.client.Do(req)
		if err != nil {
			status <- 0
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		status <- resp.StatusCode
	}()
	select {
	case <-flow.entered:
	case <-time.After(streamTimeout):
		t.Fatal("the request never reached the provider")
	}

	sv.stop()
	// The grace period of a shutdown is longer than this wait, so it is the
	// shutdown itself that cancels the request.
	select {
	case <-flow.cancelled:
	case <-time.After(shutdownGrace / 2):
		t.Fatal("the shutdown did not cancel the context of the request")
	}
	if err := sv.wait(t); err != nil {
		t.Fatalf("Serve = %v, want nil", err)
	}
	// The request was answered before its connection went.
	select {
	case got := <-status:
		if got != http.StatusInternalServerError {
			t.Errorf("status of the cancelled request = %d, want 500", got)
		}
	case <-time.After(streamTimeout):
		t.Fatal("the cancelled request got no answer")
	}
}

// TestServe_ListenerFails: a listener that cannot accept is a failure to
// serve.
func TestServe_ListenerFails(t *testing.T) {
	tb := newTestBroker(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	err = tb.svc.Serve(context.Background(), ln)
	if err == nil || !strings.Contains(err.Error(), "broker: serve") || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve on a closed listener = %v, want a serve error", err)
	}
}

// addrHandler is a log handler that reports the address a server says it
// listens on.
type addrHandler struct {
	slog.Handler
	addrs chan string
}

func (h addrHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "broker listening" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "addr" {
				h.addrs <- a.Value.String()
			}
			return true
		})
	}
	return h.Handler.Handle(ctx, r)
}

// TestListenAndServe: ListenAndServe binds the address itself, logs where it
// listens, and serves like Serve.
func TestListenAndServe(t *testing.T) {
	addrs := make(chan string, 1)
	capture := &logCapture{}
	tb := newTestBroker(t, withOption(WithLogger(slog.New(addrHandler{Handler: capture.logger().Handler(), addrs: addrs}))))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- tb.svc.ListenAndServe(ctx, "127.0.0.1:0") }()
	var addr string
	select {
	case addr = <-addrs:
	case err := <-result:
		t.Fatalf("ListenAndServe = %v before it listened", err)
	case <-time.After(streamTimeout):
		t.Fatal("ListenAndServe never listened")
	}
	if info := tb.getInfo(t, "http://"+addr); info.ProtocolVersion != wire.ProtocolVersion {
		t.Errorf("info = %+v", info)
	}

	// The address is taken now: a second server cannot bind it.
	err := tb.svc.ListenAndServe(context.Background(), addr)
	if err == nil || !strings.Contains(err.Error(), "broker: listen on "+addr) {
		t.Errorf("ListenAndServe on a taken address = %v, want a listen error that names it", err)
	}

	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Errorf("ListenAndServe = %v, want nil after a shutdown", err)
		}
	case <-time.After(streamTimeout):
		t.Fatal("ListenAndServe did not return")
	}
}

// TestListenAndServe_BadAddress: an address that cannot be bound is an
// error, at once.
func TestListenAndServe_BadAddress(t *testing.T) {
	tb := newTestBroker(t)
	err := tb.svc.ListenAndServe(context.Background(), "not an address")
	if err == nil || !strings.Contains(err.Error(), `broker: listen on not an address`) {
		t.Fatalf("ListenAndServe = %v, want a listen error", err)
	}
}

// TestDetach: a detached context outlives the caller's context, ends with the
// base context of the server and at its bound.
func TestDetach(t *testing.T) {
	base, stopServer := context.WithCancel(context.Background())
	defer stopServer()
	caller, callerGone := context.WithCancel(context.WithValue(base, serverBaseKey{}, base))
	d, cancel := detach(caller, time.Hour)
	defer cancel()
	callerGone()
	select {
	case <-d.Done():
		t.Fatal("the detached context ended with its caller")
	default:
	}
	stopServer()
	select {
	case <-d.Done():
	case <-time.After(streamTimeout):
		t.Fatal("the detached context outlived the shutdown")
	}
	bounded, cancel2 := detach(context.Background(), time.Nanosecond)
	defer cancel2()
	select {
	case <-bounded.Done():
	case <-time.After(streamTimeout):
		t.Fatal("the detached context outlived its bound")
	}
}
