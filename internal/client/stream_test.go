package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// streamServer serves /v2/info with maxMessage as the payload limit and
// hands the stream request to serve. It lets a test script the exact bytes of
// a stream.
func streamServer(t *testing.T, maxMessage int, serve func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{
			ProtocolVersion: wire.ProtocolVersion,
			Limits:          wire.InfoLimits{MaxMessageBytes: maxMessage},
		})
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		serve(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// emit writes raw bytes to the stream and flushes them.
func emit(t *testing.T, w http.ResponseWriter, raw string) {
	t.Helper()
	if _, err := io.WriteString(w, raw); err != nil {
		t.Errorf("write to the stream: %v", err)
		return
	}
	_ = http.NewResponseController(w).Flush()
}

func openStream(t *testing.T, c *client.Client) *client.EventStream {
	t.Helper()
	s, err := c.Stream(testContext(t), "laptop")
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func messageJSON(t *testing.T, id string) string {
	t.Helper()
	raw, err := json.Marshal(wire.Message{
		ID:  id,
		Log: wire.LogRef{Kind: wire.KindTopic, Name: "t"},
		Seq: 1, Payload: `{"a":1}`,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
}

func TestStreamEventTypes(t *testing.T) {
	msg := messageJSON(t, "msg-0000001")
	srv := streamServer(t, 4096, func(w http.ResponseWriter, _ *http.Request) {
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":20}\n\n")
		emit(t, w, ": ping\n\n")
		emit(t, w, "event: message\ndata: "+msg+"\n\n")
		emit(t, w, "event: from-the-future\ndata: {}\n\n")
		emit(t, w, "id: 7\nretry: 1000\nevent:caught-up\ndata: {}\n\n")
		emit(t, w, "event: error\ndata: {\"code\":\"unauthorized\",\"message\":\"token revoked\"}\n\n")
		emit(t, w, "event: replaced\ndata: {}\n\n")
	})
	s := openStream(t, client.New(srv.URL, secretToken))

	next := func() client.Event {
		t.Helper()
		ev, err := s.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		return ev
	}
	if h, ok := next().(client.Hello); !ok || h.Session != "alice/laptop" || h.KeepaliveSeconds != 20 {
		t.Errorf("first event is not the hello")
	}
	if m, ok := next().(client.Message); !ok || m.ID != "msg-0000001" || m.Payload != `{"a":1}` {
		t.Errorf("second event is not the message")
	}
	if _, ok := next().(client.CaughtUp); !ok {
		t.Error("third event is not caught-up (pings and unknown events are skipped)")
	}
	ev, ok := next().(client.Error)
	if !ok || ev.Err.Code != wire.CodeUnauthorized || ev.Err.Status != http.StatusUnauthorized {
		t.Errorf("fourth event = %+v, want the unauthorized error", ev)
	}
	if _, ok := next().(client.Replaced); !ok {
		t.Error("fifth event is not replaced")
	}
	if _, err := s.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("after the last event err = %v, want io.EOF", err)
	}
}

func TestStreamMultiLineData(t *testing.T) {
	srv := streamServer(t, 4096, func(w http.ResponseWriter, _ *http.Request) {
		emit(t, w, "event: message\ndata: {\"id\":\"msg-0000002\",\ndata:  \"log\":{\"kind\":\"topic\",\"name\":\"t\"},\n"+
			"data: \"seq\":4,\"payload\":\"{}\"}\n\n")
	})
	s := openStream(t, client.New(srv.URL, secretToken))
	ev, err := s.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if m, ok := ev.(client.Message); !ok || m.ID != "msg-0000002" || m.Seq != 4 {
		t.Errorf("event = %+v", ev)
	}
}

// TestStreamOutlivesTheCallTimeout: pings alone keep a stream open for much
// longer than a call may take.
func TestStreamOutlivesTheCallTimeout(t *testing.T) {
	const callTimeout = 50 * time.Millisecond
	srv := streamServer(t, 4096, func(w http.ResponseWriter, r *http.Request) {
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":1}\n\n")
		deadline := time.Now().Add(4 * callTimeout)
		for time.Now().Before(deadline) {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(callTimeout / 10):
			}
			emit(t, w, ": ping\n\n")
		}
		emit(t, w, "event: caught-up\ndata: {}\n\n")
	})
	c := &client.Client{BaseURL: srv.URL, Token: secretToken, CallTimeout: callTimeout}
	s := openStream(t, c)
	start := time.Now()
	if _, err := s.Next(); err != nil {
		t.Fatalf("hello: %v", err)
	}
	ev, err := s.Next()
	if err != nil {
		t.Fatalf("Next after the pings: %v", err)
	}
	if _, ok := ev.(client.CaughtUp); !ok {
		t.Errorf("event = %T, want CaughtUp", ev)
	}
	if time.Since(start) <= callTimeout {
		t.Errorf("the stream ended inside the call timeout; the test proves nothing")
	}
}

func TestStreamOversizedLine(t *testing.T) {
	const maxMessage = 100
	limit := wire.BodyLimit(maxMessage)
	srv := streamServer(t, maxMessage, func(w http.ResponseWriter, r *http.Request) {
		emit(t, w, "event: message\ndata: "+strings.Repeat("x", limit+1)+"\n\n")
		<-r.Context().Done()
	})
	s := openStream(t, client.New(srv.URL, secretToken))
	if _, err := s.Next(); !errors.Is(err, client.ErrLineTooLong) {
		t.Errorf("err = %v, want ErrLineTooLong", err)
	}
}

// TestStreamOversizedEvent: an event is bounded like a line. Data lines that
// stay under the line limit one by one but pass it together end the stream,
// whether or not the event is ever finished, and an event whose data is
// exactly the limit still passes.
func TestStreamOversizedEvent(t *testing.T) {
	const maxMessage = 100
	limit := wire.BodyLimit(maxMessage)
	line := "data: " + strings.Repeat("x", 99) + "\n" // 99 bytes of data, plus the joining newline: 100 per line
	for _, tc := range []struct {
		name  string
		lines int
		last  string // a final, shorter data line
		over  bool
	}{
		{"exactly the limit", limit/100 - 1, "data: " + strings.Repeat("y", limit-(limit/100-1)*100) + "\n", false},
		{"one byte over", limit/100 - 1, "data: " + strings.Repeat("y", limit-(limit/100-1)*100+1) + "\n", true},
		{"far over", 3 * limit / 100, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := streamServer(t, maxMessage, func(w http.ResponseWriter, r *http.Request) {
				// an event name this client ignores, so that an event of
				// a legal size is consumed without being decoded
				// written without emit: the client hangs up as soon as it
				// has seen too much, and the write may fail for that
				_, _ = io.WriteString(w, "event: padding\n"+strings.Repeat(line, tc.lines)+tc.last+"\nevent: caught-up\ndata: {}\n\n")
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
			})
			s := openStream(t, client.New(srv.URL, secretToken))
			ev, err := s.Next()
			if tc.over {
				if !errors.Is(err, client.ErrLineTooLong) {
					t.Fatalf("Next = %T, %v, want ErrLineTooLong", ev, err)
				}
				return
			}
			if _, ok := ev.(client.CaughtUp); !ok || err != nil {
				t.Fatalf("Next = %T, %v, want CaughtUp after an event of exactly the limit", ev, err)
			}
		})
	}
}

// TestStreamMaximumSizeRecord: a record that carries a payload of the
// largest size, made of characters that every layer wants to escape, passes
// the line limit.
func TestStreamMaximumSizeRecord(t *testing.T) {
	const maxMessage = 4096
	ctx := testContext(t)
	b := brokertest.New(t, brokertest.WithConfig(func(c *broker.Config) { c.MaxMessageBytes = maxMessage }))
	alice, bob := loginClient(b, "alice"), loginClient(b, "bob")
	for _, c := range []struct {
		c       *client.Client
		session string
	}{{alice, "laptop"}, {bob, "desk"}} {
		if _, err := c.c.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: c.session}); err != nil {
			t.Fatalf("SessionEnsure: %v", err)
		}
	}

	// Grow the body until the payload is exactly the limit.
	build := func(n int) string {
		return payloadFor(t, "maximum-size-1", "alice/laptop", wire.KindDirect, "bob/desk", `"`+strings.Repeat(`<\"`, n)+`"`)
	}
	n := 1
	for len(build(n+1)) <= maxMessage {
		n++
	}
	payload := build(n)
	if len(payload) > maxMessage || len(payload) <= maxMessage-3 {
		t.Fatalf("payload is %d bytes, want just under %d", len(payload), maxMessage)
	}
	if _, err := alice.Send(ctx, wire.SendRequest{Session: "laptop", Payload: payload}); err != nil {
		t.Fatalf("Send: %v", err)
	}

	s, err := bob.Stream(ctx, "desk")
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	defer func() { _ = s.Close() }()
	for {
		ev, err := s.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if m, ok := ev.(client.Message); ok {
			if m.Payload != payload {
				t.Errorf("the payload came back changed (%d bytes, sent %d)", len(m.Payload), len(payload))
			}
			return
		}
	}
}

func TestStreamCutAndMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want func(error) bool
	}{
		{"cut inside an event", "event: message\ndata: {\"id\":\"msg-0", func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		{"cut after the event name", "event: caught-up\n", func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		{"cut between events", "event: caught-up\ndata: {}\n\n", func(err error) bool { return errors.Is(err, io.EOF) }},
		{"malformed message data", "event: message\ndata: {not json}\n\n", func(err error) bool { return errors.Is(err, client.ErrMalformedEvent) }},
		{"malformed hello data", "event: hello\ndata: nope\n\n", func(err error) bool { return errors.Is(err, client.ErrMalformedEvent) }},
		{"error event without a code", "event: error\ndata: {}\n\n", func(err error) bool { return errors.Is(err, client.ErrMalformedEvent) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := streamServer(t, 4096, func(w http.ResponseWriter, _ *http.Request) { emit(t, w, tc.raw) })
			s := openStream(t, client.New(srv.URL, secretToken))
			var err error
			for range 3 {
				if _, err = s.Next(); err != nil {
					break
				}
			}
			if !tc.want(err) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// TestStreamIdle: a server that accepts the stream and goes silent is
// detected.
func TestStreamIdle(t *testing.T) {
	srv := streamServer(t, 4096, func(w http.ResponseWriter, r *http.Request) {
		emit(t, w, "event: hello\ndata: {\"session\":\"alice/laptop\",\"protocol_version\":\"v2\",\"keepalive_seconds\":20}\n\n")
		<-r.Context().Done()
	})
	c := &client.Client{BaseURL: srv.URL, Token: secretToken, StreamIdle: 150 * time.Millisecond}
	s := openStream(t, c)
	if _, err := s.Next(); err != nil {
		t.Fatalf("hello: %v", err)
	}
	if _, err := s.Next(); !errors.Is(err, client.ErrStreamIdle) {
		t.Errorf("err = %v, want ErrStreamIdle", err)
	}
}

// TestStreamAttachWithoutAnAnswer: a server that accepts the stream request
// and never answers it, not even with the status line, is detected by the
// same watchdog, so Stream does not block for ever.
func TestStreamAttachWithoutAnAnswer(t *testing.T) {
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{ProtocolVersion: wire.ProtocolVersion})
	})
	mux.HandleFunc(wire.PathStream, func(_ http.ResponseWriter, r *http.Request) {
		select { // hold the request without writing anything
		case <-release:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c := &client.Client{BaseURL: srv.URL, Token: secretToken, StreamIdle: 150 * time.Millisecond, CallTimeout: 150 * time.Millisecond}
	errc := make(chan error, 1)
	go func() {
		s, err := c.Stream(context.Background(), "laptop")
		if err == nil {
			_ = s.Close()
		}
		errc <- err
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, client.ErrStreamIdle) {
			t.Fatalf("Stream = %v, want ErrStreamIdle", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("the error holds the token: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("Stream is still waiting for a server that never answers")
	}
}

// TestStreamRefusalWithoutABody: a proxy answers the stream request with the
// header of an error and never sends the body it announced. Stream reads the
// body of a refusal to report it, and that read is under the watchdog like
// the rest of the attach: nothing else bounds it, because a stream request
// has no deadline.
func TestStreamRefusalWithoutABody(t *testing.T) {
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{ProtocolVersion: wire.ProtocolVersion})
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>"))
		_ = http.NewResponseController(w).Flush()
		select { // the rest of the body never comes
		case <-release:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c := &client.Client{BaseURL: srv.URL, Token: secretToken, StreamIdle: 150 * time.Millisecond}
	errc := make(chan error, 1)
	go func() {
		s, err := c.Stream(context.Background(), "laptop")
		if err == nil {
			_ = s.Close()
		}
		errc <- err
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, client.ErrStreamIdle) || !strings.Contains(err.Error(), "502") {
			t.Fatalf("Stream = %v, want ErrStreamIdle that names the status 502", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Fatalf("the error holds the token: %v", err)
		}
	case <-time.After(testTimeout):
		t.Fatal("Stream is still reading the body of a refusal that never arrives")
	}
}

// TestStreamPingsHoldTheWatchdog: a ping counts as a sign of life.
func TestStreamPingsHoldTheWatchdog(t *testing.T) {
	const idle = 200 * time.Millisecond
	srv := streamServer(t, 4096, func(w http.ResponseWriter, r *http.Request) {
		for range 8 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(idle / 4):
			}
			emit(t, w, ": ping\n\n")
		}
		emit(t, w, "event: caught-up\ndata: {}\n\n")
	})
	c := &client.Client{BaseURL: srv.URL, Token: secretToken, StreamIdle: idle}
	s := openStream(t, c)
	ev, err := s.Next()
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if _, ok := ev.(client.CaughtUp); !ok {
		t.Errorf("event = %T, want CaughtUp", ev)
	}
}

// TestStreamALineInPartsHoldsTheWatchdog: the line of a large record crosses
// a slow connection in parts and takes twice as long as the stream may be
// silent. Every part is a sign of life. The broker sends no ping while it
// writes one event, so a watchdog that waits for the end of the line cuts the
// stream in the middle of the record, and cuts it again on every attach,
// because the record that was not acked comes first again.
func TestStreamALineInPartsHoldsTheWatchdog(t *testing.T) {
	const (
		idle  = 400 * time.Millisecond
		parts = 40
		part  = 8 << 10
	)
	raw, err := json.Marshal(wire.Message{
		ID:  "large-1",
		Log: wire.LogRef{Kind: wire.KindTopic, Name: "t"},
		Seq: 1, Payload: strings.Repeat("x", parts*part),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	event := "event: message\ndata: " + string(raw) + "\n\n"
	srv := streamServer(t, 1<<20, func(w http.ResponseWriter, r *http.Request) {
		for len(event) > 0 {
			n := min(part, len(event))
			emit(t, w, event[:n])
			event = event[n:]
			select {
			case <-r.Context().Done():
				return
			case <-time.After(2 * idle / parts):
			}
		}
	})
	c := &client.Client{BaseURL: srv.URL, Token: secretToken, StreamIdle: idle}
	s := openStream(t, c)
	start := time.Now()
	ev, err := s.Next()
	if err != nil {
		t.Fatalf("Next after %s: %v", time.Since(start).Round(time.Millisecond), err)
	}
	if m, ok := ev.(client.Message); !ok || len(m.Payload) != parts*part {
		t.Errorf("event = %T, want the message with its payload of %d bytes", ev, parts*part)
	}
	if took := time.Since(start); took < idle {
		t.Errorf("the line arrived in %s, inside the idle limit (%s): the test shows nothing", took, idle)
	}
}

func TestStreamClose(t *testing.T) {
	srv := streamServer(t, 4096, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	s := openStream(t, client.New(srv.URL, secretToken))
	errc := make(chan error, 1)
	go func() {
		_, err := s.Next()
		errc <- err
	}()
	// Close until Next has returned: Next may not have blocked yet.
	deadline := time.After(testTimeout)
	for {
		_ = s.Close()
		select {
		case err := <-errc:
			if !errors.Is(err, client.ErrStreamClosed) {
				t.Errorf("err = %v, want ErrStreamClosed", err)
			}
			return
		case <-deadline:
			t.Fatal("Next did not return after Close")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestStreamFailures(t *testing.T) {
	ctx := testContext(t)
	b := brokertest.New(t)
	alice := loginClient(b, "alice")
	_, err := alice.Stream(ctx, "no-such-session")
	requireCode(t, err, wire.CodeUnknownSession)

	_, err = client.New(b.URL(), "wrong-token-wrong-token-wrong-token").Stream(ctx, "laptop")
	requireCode(t, err, wire.CodeUnauthorized)

	if _, err := (&client.Client{BaseURL: "ftp://broker.example"}).Stream(ctx, "laptop"); err == nil {
		t.Error("Stream accepted an ftp address")
	}
}

// TestStreamAgainstBroker follows a real session: backlog, caught-up, then a
// live message.
func TestStreamAgainstBroker(t *testing.T) {
	ctx := testContext(t)
	b := brokertest.New(t)
	alice, bob := loginClient(b, "alice"), loginClient(b, "bob")
	for _, c := range []struct {
		c       *client.Client
		session string
	}{{alice, "laptop"}, {bob, "desk"}} {
		if _, err := c.c.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: c.session}); err != nil {
			t.Fatalf("SessionEnsure: %v", err)
		}
	}
	send := func(id, text string) {
		t.Helper()
		_, err := alice.Send(ctx, wire.SendRequest{
			Session: "laptop",
			Payload: payloadFor(t, id, "alice/laptop", wire.KindDirect, "bob/desk", fmt.Sprintf(`{"text":%q}`, text)),
		})
		if err != nil {
			t.Fatalf("Send %s: %v", id, err)
		}
	}
	send("backlog-0001", "before")

	s, err := bob.Stream(ctx, "desk")
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	defer func() { _ = s.Close() }()
	var order []string
	for len(order) < 4 {
		ev, err := s.Next()
		if err != nil {
			t.Fatalf("Next: %v (so far %v)", err, order)
		}
		switch e := ev.(type) {
		case client.Hello:
			order = append(order, "hello")
			if e.Session != "bob/desk" {
				t.Errorf("hello session = %q", e.Session)
			}
		case client.Message:
			order = append(order, e.ID)
		case client.CaughtUp:
			order = append(order, "caught-up")
			send("live-000002", "after")
		default:
			t.Fatalf("unexpected event %T", ev)
		}
	}
	// The live message arrives after caught-up.
	want := []string{"hello", "backlog-0001", "caught-up", "live-000002"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("events = %v, want %v", order, want)
	}
}
