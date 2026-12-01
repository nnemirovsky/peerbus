package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// preHelloIdle is the idle limit of a stream before its hello event
	// has told the keep-alive interval.
	preHelloIdle = 60 * time.Second
	// idleIntervals is how many keep-alive intervals of silence make a
	// stream dead.
	idleIntervals = 3
	// readerBufferBytes is the size of the buffer the stream is read through.
	readerBufferBytes = 4096
)

var (
	// ErrStreamIdle is what Next returns when neither an event nor a ping
	// arrived for three keep-alive intervals, and what Stream returns when
	// the broker did not answer the attach request within the limit of a
	// stream that has not said hello, or answered it with the header of a
	// refusal and no body. The stream is dead; attach again.
	ErrStreamIdle = errors.New("client: the event stream went silent")
	// ErrStreamClosed is what Next returns after Close.
	ErrStreamClosed = errors.New("client: the event stream is closed")
	// ErrLineTooLong is what Next returns for a line over the limit that
	// comes from the broker's maximum message size, and for an event whose
	// data lines together are over it.
	ErrLineTooLong = errors.New("client: a line or an event of the stream is over the size limit")
	// ErrMalformedEvent is what Next returns for an event whose data is
	// not the JSON its name promises.
	ErrMalformedEvent = errors.New("client: malformed event")
)

// Event is one event of the stream: Hello, Message, CaughtUp, Replaced or
// Error.
type Event interface {
	isEvent()
}

// Hello is the first event of a stream.
type Hello struct{ wire.StreamHello }

// Message carries one record of a log the session reads.
type Message struct{ wire.Message }

// CaughtUp ends the backlog: what follows is live.
type CaughtUp struct{}

// Replaced says another stream took the session over. The broker closes
// this one; do not reconnect.
type Replaced struct{}

// Error says the broker will not serve this stream any longer. After
// Unauthorized and Forbidden codes do not reconnect.
type Error struct{ Err *wire.Error }

func (Hello) isEvent()    {}
func (Message) isEvent()  {}
func (CaughtUp) isEvent() {}
func (Replaced) isEvent() {}
func (Error) isEvent()    {}

// EventStream reads the SSE stream of one session. It is not safe for
// concurrent use except for Close, which may be called from any goroutine
// to end a Next that is waiting.
type EventStream struct {
	body     io.ReadCloser
	reader   *bufio.Reader
	cancel   context.CancelFunc
	maxLine  int
	override time.Duration

	watch  *time.Timer
	idle   atomic.Bool
	closed atomic.Bool
	// idleLimit is the silence after which watch fires; only Next sets it.
	idleLimit time.Duration

	closeOnce sync.Once
}

// Stream attaches the event stream of a session of the caller, which must
// exist (call SessionEnsure first). The stream has no overall timeout: it
// lives until ctx ends, Close is called or the broker ends it.
//
// The idle watchdog runs from the moment the request is sent, not from the
// first byte of the reply: a broker or a proxy that accepts the request and
// never answers it is as dead as one that goes silent later, and Stream then
// returns ErrStreamIdle after the limit of a stream without a hello. The
// same goes for an answer that is not a stream (a refusal, the error page of
// a proxy) whose body stops arriving.
//
// The line limit of the reader comes from the broker's info, so Stream makes
// one Info call first.
func (c *Client) Stream(ctx context.Context, session string) (*EventStream, error) {
	info, err := c.Info(ctx)
	if err != nil {
		return nil, err
	}
	target, err := c.endpoint(wire.PathStream)
	if err != nil {
		return nil, err
	}
	target += "?" + url.Values{wire.StreamSessionParam: {session}}.Encode()

	ctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("client: build the stream request: %w", err)
	}
	req.Header.Set("Accept", wire.ContentTypeEventStream)
	req.Header.Set("Cache-Control", "no-store")
	if c.Token != "" {
		req.Header.Set("Authorization", wire.AuthScheme+" "+c.Token)
	}
	// The watchdog is armed before the request goes out, so that it also
	// covers the wait for the reply.
	s := &EventStream{cancel: cancel, override: c.StreamIdle}
	s.setIdle(0)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		s.watch.Stop()
		cancel()
		if s.idle.Load() {
			return nil, fmt.Errorf("client: GET %s got no answer: %w", wire.PathStream, ErrStreamIdle)
		}
		return nil, c.transportError("GET "+wire.PathStream, err)
	}
	if resp.StatusCode != http.StatusOK {
		// The watchdog keeps running while the body of the refusal is read:
		// the request has no deadline of its own, and a proxy that sends the
		// header of an error and then nothing would hold Stream for ever.
		err := c.replyError(resp)
		s.watch.Stop()
		cancel()
		_ = resp.Body.Close()
		if s.idle.Load() {
			return nil, fmt.Errorf("client: GET %s answered HTTP %d and the rest of the answer did not arrive: %w",
				wire.PathStream, resp.StatusCode, ErrStreamIdle)
		}
		return nil, err
	}

	s.body = resp.Body
	s.reader = bufio.NewReaderSize(resp.Body, readerBufferBytes)
	s.maxLine = eventLimit(info.Limits.MaxMessageBytes)
	s.touch() // the reply arrived
	return s, nil
}

// eventLimit returns the size limit of one line, and of the data of one
// event, for the payload limit a broker's info announces. The announcement is
// not taken on trust: a value no broker can be configured with is replaced
// (the default for none, wire.MaxMessageBytesLimit for one above it), so
// whatever answers on the broker's address cannot make the reader hold an
// event of any size it likes.
func eventLimit(maxMessage int) int {
	switch {
	case maxMessage <= 0:
		maxMessage = wire.DefaultMaxMessageBytes
	case maxMessage > wire.MaxMessageBytesLimit:
		maxMessage = wire.MaxMessageBytesLimit
	}
	return wire.BodyLimit(maxMessage)
}

// idleAfter returns the silence after which a stream is dead, for a hello
// that announced keepaliveSeconds. Without a hello (zero) it is the limit of
// a stream that has not said hello yet.
func idleAfter(keepaliveSeconds int) time.Duration {
	if keepaliveSeconds <= 0 {
		return preHelloIdle
	}
	return time.Duration(keepaliveSeconds) * time.Second * idleIntervals
}

// setIdle arms the watchdog for the keep-alive interval of a hello, or the
// pre-hello limit for zero. The test override wins over both.
func (s *EventStream) setIdle(keepaliveSeconds int) {
	limit := idleAfter(keepaliveSeconds)
	if s.override > 0 {
		limit = s.override
	}
	s.idleLimit = limit
	s.touch()
}

// touch restarts the watchdog: something arrived.
func (s *EventStream) touch() {
	if s.watch == nil {
		s.watch = time.AfterFunc(s.idleLimit, s.expire)
		return
	}
	s.watch.Reset(s.idleLimit)
}

// expire is the watchdog firing: it ends the connection and marks why.
func (s *EventStream) expire() {
	s.idle.Store(true)
	s.cancel()
}

// Close ends the stream and releases its connection. It is safe to call more
// than once and from another goroutine.
func (s *EventStream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.cancel()
		if s.watch != nil {
			s.watch.Stop()
		}
		_ = s.body.Close()
	})
	return nil
}

// Next returns the next event. It blocks until one arrives. It returns
// io.EOF when the broker ended the stream between two events,
// io.ErrUnexpectedEOF when the stream was cut inside an event,
// ErrStreamIdle when the stream went silent, ErrStreamClosed after Close,
// and the context's error when the context given to Stream ended.
// Comments (the keep-alive pings) and events with names this client does
// not know are consumed silently.
//
// One event is bounded like one line: when the data lines of an event that
// has not ended yet pass the limit together, Next returns ErrLineTooLong. A
// stream of data lines without the blank line that ends an event therefore
// cannot grow in memory, although everything that arrives of it restarts the
// watchdog.
func (s *EventStream) Next() (Event, error) {
	var (
		name    string
		data    []string
		size    int // length of the data lines joined so far
		pending bool
	)
	for {
		line, err := s.readLine()
		if err != nil {
			return nil, s.endError(err, pending)
		}
		if line == "" {
			if !pending {
				continue
			}
			ev, ok, err := s.decode(name, strings.Join(data, "\n"))
			if err != nil {
				return nil, err
			}
			name, data, size, pending = "", nil, 0, false
			if ok {
				return ev, nil
			}
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			name, pending = value, true
		case "data":
			size += len(value)
			if len(data) > 0 {
				size++ // the "\n" that joins two data lines
			}
			if size > s.maxLine {
				return nil, ErrLineTooLong
			}
			data, pending = append(data, value), true
		}
	}
}

// endError maps a read failure to the error Next reports.
func (s *EventStream) endError(err error, midEvent bool) error {
	switch {
	case s.closed.Load():
		return ErrStreamClosed
	case s.idle.Load():
		return ErrStreamIdle
	case errors.Is(err, ErrLineTooLong):
		return err
	case errors.Is(err, io.EOF):
		if midEvent {
			return io.ErrUnexpectedEOF
		}
		return io.EOF
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("client: the event stream was cancelled: %w", err)
	default:
		return fmt.Errorf("client: read the event stream: %w", err)
	}
}

// readLine reads one line without its terminator, refusing one longer than
// the limit before it is held in memory.
//
// Every part of a line that arrives restarts the watchdog, not only its end:
// the line of a large record takes longer over a slow connection than the
// stream may be silent, the broker sends no ping while it writes one event,
// and a stream that is cut for that is cut at the same record on every
// attach. The size limit bounds what a line that never ends can cost.
func (s *EventStream) readLine() (string, error) {
	var line []byte
	for {
		part, isPrefix, err := s.reader.ReadLine()
		if err != nil {
			return "", err
		}
		s.touch()
		if len(line)+len(part) > s.maxLine {
			return "", ErrLineTooLong
		}
		line = append(line, part...)
		if !isPrefix {
			return string(line), nil
		}
	}
}

// decode turns one finished event into its typed value. ok is false for an
// event this client ignores.
func (s *EventStream) decode(name, data string) (ev Event, ok bool, err error) {
	switch name {
	case wire.EventHello:
		var h wire.StreamHello
		if err := json.Unmarshal([]byte(data), &h); err != nil {
			return nil, false, fmt.Errorf("%w: hello: %v", ErrMalformedEvent, err)
		}
		s.setIdle(h.KeepaliveSeconds)
		return Hello{h}, true, nil
	case wire.EventMessage:
		var m wire.Message
		if err := json.Unmarshal([]byte(data), &m); err != nil {
			return nil, false, fmt.Errorf("%w: message: %v", ErrMalformedEvent, err)
		}
		return Message{m}, true, nil
	case wire.EventCaughtUp:
		return CaughtUp{}, true, nil
	case wire.EventReplaced:
		return Replaced{}, true, nil
	case wire.EventError:
		var e wire.Error
		if err := json.Unmarshal([]byte(data), &e); err != nil || e.Code == "" {
			return nil, false, fmt.Errorf("%w: error event", ErrMalformedEvent)
		}
		e.Status = wire.StatusOf(e.Code)
		return Error{&e}, true, nil
	default:
		return nil, false, nil
	}
}
