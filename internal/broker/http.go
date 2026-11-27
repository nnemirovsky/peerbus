package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// internalMessage is all a caller learns about a failure of the broker
	// itself.
	internalMessage = "internal error"
	// openBodyLimit is the limit on the body of a request to an operation
	// that takes no token. Such a body is read for anybody who reaches the
	// broker, so it gets the room its request needs (a device-flow handle)
	// and not the room of a message.
	openBodyLimit = 4 << 10
)

// transferTimeout returns how long a client may take over size bytes of a
// request body or of a reply: base, and base again for every MiB. The time
// has to grow with the size, or a broker that is configured for large
// messages would cut off every client on a slow line; it must not be
// unlimited, or a client that stops sending or reading holds a goroutine, a
// connection and the bytes that are in memory for as long as it likes.
func transferTimeout(base time.Duration, size int) time.Duration {
	return base + base*time.Duration(size>>10)/1024
}

// limitBodyTime puts the body of r under a read deadline: the client has the
// time of transferTimeout for size bytes of it, or for all of it when it
// announces less.
//
// The HTTP server lifts the deadline itself when the last byte of the body
// is read. From then on it watches the connection for the client going
// away, and a deadline that fired there would look like that and cancel the
// request, however long its operation takes. For the same reason a request
// without a body gets no deadline: the server is watching its connection
// from the start.
func (s *Service) limitBodyTime(w http.ResponseWriter, r *http.Request, size int) {
	if r.ContentLength == 0 {
		return
	}
	if r.ContentLength > 0 && r.ContentLength < int64(size) {
		size = int(r.ContentLength)
	}
	// A writer without deadlines (a test recorder) has no client that could
	// stall.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(transferTimeout(s.cfg.readTimeout, size)))
}

// api is the HTTP face of a Service: it maps a path to the handler of one
// operation.
type api struct {
	s      *Service
	routes map[string]http.Handler
}

// Handler returns the HTTP API of the service: one route per operation under
// /v2, as internal/wire names them.
//
// A path is matched exactly; anything else answers "not_found". Every reply
// is JSON, except the event stream once it has started, and every failure
// has the body of a wire.ErrorReply. A handler that panics answers
// "internal".
func (s *Service) Handler() http.Handler {
	a := &api{s: s}
	a.routes = map[string]http.Handler{
		wire.PathInfo: http.HandlerFunc(a.info),
		wire.PathDeviceStart: handle(s, false,
			func(ctx context.Context, _ Caller, _ wire.Empty) (wire.DeviceStartReply, error) {
				return s.DeviceStart(ctx)
			}),
		wire.PathDevicePoll: handle(s, false,
			func(ctx context.Context, _ Caller, req wire.DevicePollRequest) (wire.DevicePollReply, error) {
				return s.DevicePoll(ctx, req)
			}),
		wire.PathWhoAmI: handle(s, true,
			func(_ context.Context, caller Caller, _ wire.Empty) (wire.WhoAmIReply, error) {
				return s.WhoAmI(caller)
			}),
		wire.PathLogout: handle(s, true,
			func(_ context.Context, caller Caller, _ wire.Empty) (wire.Empty, error) {
				return wire.Empty{}, s.Logout(caller)
			}),
		wire.PathSessionEnsure: operation(s, s.SessionEnsure),
		wire.PathSessionList:   operation(s, s.SessionList),
		wire.PathSessionDelete: operation(s, s.SessionDelete),
		wire.PathTopicEnsure:   operation(s, s.TopicEnsure),
		wire.PathTopicList:     operation(s, s.TopicList),
		wire.PathTopicInfo:     operation(s, s.TopicInfo),
		wire.PathSubscribe:     operation(s, s.Subscribe),
		wire.PathUnsubscribe:   operation(s, s.Unsubscribe),
		wire.PathSubscriptions: operation(s, s.Subscriptions),
		wire.PathSend:          operation(s, s.Send),
		wire.PathPull:          operation(s, s.Pull),
		wire.PathAck:           operation(s, s.Ack),
		wire.PathMessageGet:    operation(s, s.MessageGet),
		wire.PathStream:        http.HandlerFunc(s.serveStream),
	}
	return a
}

// operation returns the HTTP handler of an operation that needs a token,
// takes the caller and a request and does not look at the context of the
// HTTP request: the shape of most methods of a Service.
func operation[Req, Resp any](s *Service, op func(Caller, Req) (Resp, error)) http.Handler {
	return handle(s, true, func(_ context.Context, caller Caller, req Req) (Resp, error) {
		return op(caller, req)
	})
}

// ServeHTTP dispatches a request to the handler of its path.
//
// Whatever the path, a request body is under a read deadline from here on.
// An operation that reads its body sets its own; every other reply (an
// unknown path, a refused method or token) leaves the body unread, and the
// HTTP server then reads some of it before it writes the reply, which a
// client that sends half a body would stall for ever without a deadline.
func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
			panic(v)
		}
		a.s.log.Error("handler panicked", "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
		a.s.writeJSON(w, http.StatusInternalServerError, wire.ErrorReply{Error: wire.Internal(internalMessage)})
	}()
	a.s.limitBodyTime(w, r, 0)
	h, ok := a.routes[r.URL.Path]
	if !ok {
		a.s.writeError(w, r, wire.NotFound("no such path"))
		return
	}
	h.ServeHTTP(w, r)
}

// info answers GET /v2/info, the one operation that takes no body.
func (a *api) info(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		a.s.writeError(w, r, wire.MethodNotAllowed("this path takes GET"))
		return
	}
	a.s.writeJSON(w, http.StatusOK, a.s.Info())
}

// handle returns the HTTP handler of one POST operation of the API. In this
// order it enforces the method ("method_not_allowed"), the content type
// ("unsupported_media_type"), with authenticated set the bearer token (the
// errors of Authenticate) and the size of the body ("too_large"); it decodes
// the body strictly into a Req ("bad_request"), calls op and writes the Resp
// as JSON, or the error op returned.
//
// The body of an authenticated operation may be as large as a message needs
// (wire.BodyLimit). An operation without authentication gets the zero Caller
// and a body of at most openBodyLimit bytes. Either way the body has to
// arrive in time: see readBody.
func handle[Req, Resp any](s *Service, authenticated bool, op func(context.Context, Caller, Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.writeError(w, r, wire.MethodNotAllowed("this path takes POST"))
			return
		}
		if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != wire.ContentTypeJSON {
			s.writeError(w, r, wire.UnsupportedMediaType("the Content-Type must be "+wire.ContentTypeJSON))
			return
		}
		var caller Caller
		if authenticated {
			var err error
			caller, err = s.Authenticate(r.Context(), bearerToken(r))
			if err != nil {
				s.writeError(w, r, err)
				return
			}
		}
		limit := openBodyLimit
		if authenticated {
			limit = wire.BodyLimit(s.cfg.MaxMessageBytes)
		}
		var req Req
		if err := s.decodeBody(w, r, limit, &req); err != nil {
			s.writeError(w, r, err)
			return
		}
		resp, err := op(r.Context(), caller, req)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		s.writeJSON(w, http.StatusOK, resp)
	})
}

// bearerToken returns the token of an "Authorization: Bearer <token>" header,
// and "" when the request has no such header.
func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, wire.AuthScheme) {
		return ""
	}
	return strings.TrimSpace(token)
}

// readBody reads the body of r, at most limit bytes of it, under the read
// deadline of limitBodyTime: a client that sends part of a body and then
// nothing is cut off when the deadline passes ("bad_request") and loses its
// connection.
func (s *Service) readBody(w http.ResponseWriter, r *http.Request, limit int) ([]byte, error) {
	s.limitBodyTime(w, r, limit)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, wire.TooLarge(fmt.Sprintf("the request body is larger than %d bytes", limit))
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, wire.BadRequest("the request body did not arrive in time")
		}
		return nil, wire.BadRequest("the request body could not be read")
	}
	return body, nil
}

// decodeBody reads the body of r, at most limit bytes of it (see readBody),
// as exactly one JSON object and decodes it into dst. A member dst does not
// have is an error, and so is anything after the object.
func (s *Service) decodeBody(w http.ResponseWriter, r *http.Request, limit int, dst any) error {
	body, err := s.readBody(w, r, limit)
	if err != nil {
		return err
	}
	if trimmed := bytes.TrimLeft(body, " \t\r\n"); len(trimmed) == 0 || trimmed[0] != '{' {
		return wire.BadRequest("the request body must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return wire.BadRequest("the request body is not the expected JSON: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return wire.BadRequest("the request body holds more than one JSON value")
	}
	return nil
}

// writeError writes the reply of a failed operation. A *wire.Error goes out
// as it is. Any other error is a failure of the broker: it is logged and the
// caller learns only that the broker failed, so nothing internal leaks.
func (s *Service) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *wire.Error
	if !errors.As(err, &apiErr) {
		s.log.Error("request failed", "path", r.URL.Path, "err", err)
		apiErr = wire.Internal(internalMessage)
	}
	status := apiErr.Status
	if status == 0 {
		status = wire.StatusOf(apiErr.Code)
	}
	switch status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", wire.AuthScheme)
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(apiErr.RetryAfterSeconds))
	}
	s.writeJSON(w, status, wire.ErrorReply{Error: apiErr})
}

// writeJSON writes v as the JSON body of a reply. The reply is never cached:
// it can hold a login token. The characters <, > and & are written as they
// are; a client reads JSON, not HTML, and a payload full of them would grow
// six times otherwise.
//
// The write has a deadline, the time of transferTimeout for the size of the
// reply, so a client that asks for a large reply and does not read it is cut
// off instead of holding the reply in memory. The HTTP server lifts the
// deadline when the request is done.
func (s *Service) writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// The reply types are plain structs, so this cannot happen; answer
		// with a fixed body rather than with half a reply.
		status = http.StatusInternalServerError
		buf.Reset()
		buf.WriteString(`{"error":{"code":"` + wire.CodeInternal + `","message":"` + internalMessage + `"}}` + "\n")
	}
	w.Header().Set("Content-Type", wire.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	// A writer without deadlines (a test recorder) has no client that could
	// stall.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTimeout(s.cfg.writeTimeout, buf.Len())))
	w.WriteHeader(status)
	if _, err := w.Write(buf.Bytes()); err != nil {
		s.log.Debug("reply not written", "bytes", buf.Len(), "err", err)
	}
}
