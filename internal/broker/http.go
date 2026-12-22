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

	"github.com/nnemirovsky/peerbus/internal/mcp"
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
func (a *api) limitBodyTime(w http.ResponseWriter, r *http.Request, size int) {
	if r.ContentLength == 0 {
		return
	}
	if r.ContentLength > 0 && r.ContentLength < int64(size) {
		size = int(r.ContentLength)
	}
	// A writer without deadlines (a test recorder) has no client that could
	// stall.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(transferTimeout(a.s.cfg.readTimeout, size)))
}

// api is the HTTP face of a Service, and the one place of the broker that
// knows about HTTP: it maps a path to the handler of one operation, puts the
// body of a request and the reply under their deadlines, decodes the one and
// encodes the other.
type api struct {
	s      *Service
	routes map[string]http.Handler
	// mcp is the protocol core of the remote MCP endpoint, nil when it is
	// switched off.
	mcp *mcp.Core
}

// Handler returns the HTTP API of the service: one route per operation under
// /v2, as internal/wire names them.
//
// A path is matched exactly; anything else answers "not_found". Every reply
// is JSON, except the event stream once it has started, and every failure
// has the body of a wire.ErrorReply. A handler that panics answers
// "internal".
func (s *Service) Handler() http.Handler { return newAPI(s) }

// newAPI returns the HTTP API of s with its routes.
func newAPI(s *Service) *api {
	a := &api{s: s}
	a.routes = map[string]http.Handler{
		wire.PathInfo: http.HandlerFunc(a.info),
		wire.PathDeviceStart: handle(a, false,
			func(ctx context.Context, _ Caller, _ wire.Empty) (wire.DeviceStartReply, error) {
				return s.DeviceStart(ctx)
			}),
		wire.PathDevicePoll: handle(a, false,
			func(ctx context.Context, _ Caller, req wire.DevicePollRequest) (wire.DevicePollReply, error) {
				return s.DevicePoll(ctx, req)
			}),
		wire.PathBrowserStart: handle(a, false,
			func(_ context.Context, _ Caller, req wire.BrowserStartRequest) (wire.BrowserStartReply, error) {
				return s.BrowserStart(req)
			}),
		wire.PathBrowserFinish: handle(a, false,
			func(_ context.Context, _ Caller, req wire.BrowserFinishRequest) (wire.DevicePollReply, error) {
				return s.BrowserFinish(req)
			}),
		wire.PathWhoAmI: handle(a, true,
			func(_ context.Context, caller Caller, _ wire.Empty) (wire.WhoAmIReply, error) {
				return s.WhoAmI(caller)
			}),
		wire.PathLogout: handle(a, true,
			func(_ context.Context, caller Caller, _ wire.Empty) (wire.Empty, error) {
				return wire.Empty{}, s.Logout(caller)
			}),
		wire.PathSessionEnsure: operation(a, s.SessionEnsure),
		wire.PathSessionList:   operation(a, s.SessionList),
		wire.PathSessionDelete: operation(a, s.SessionDelete),
		wire.PathTopicEnsure:   operation(a, s.TopicEnsure),
		wire.PathTopicList:     operation(a, s.TopicList),
		wire.PathTopicInfo:     operation(a, s.TopicInfo),
		wire.PathSubscribe:     operation(a, s.Subscribe),
		wire.PathUnsubscribe:   operation(a, s.Unsubscribe),
		wire.PathSubscriptions: operation(a, s.Subscriptions),
		wire.PathSend:          prepared(a, s.prepareSig, s.Send),
		wire.PathPull:          operation(a, s.Pull),
		wire.PathAck:           operation(a, s.Ack),
		wire.PathMessageGet:    operation(a, s.MessageGet),
		wire.PathStream:        http.HandlerFunc(a.serveStream),
		wire.PathWebhookSet:    operation(a, s.WebhookSet),
		wire.PathWebhookShow:   operation(a, s.WebhookShow),
		wire.PathWebhookClear:  operation(a, s.WebhookClear),
		wire.PathWebhookTest:   http.HandlerFunc(a.serveWebhookTest),
	}
	if !s.cfg.DisableMCP {
		a.mcp = newMCPCore()
		a.routes[wire.PathMCP] = http.HandlerFunc(a.serveMCP)
		a.addOAuthRoutes()
	}
	a.addOIDCRoutes()
	return a
}

// operation returns the HTTP handler of an operation that needs a token,
// takes the caller and a request and does not look at the context of the
// HTTP request: the shape of most methods of a Service.
func operation[Req, Resp any](a *api, op func(Caller, Req) (Resp, error)) http.Handler {
	return handle(a, true, func(_ context.Context, caller Caller, req Req) (Resp, error) {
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
		a.writeJSON(w, http.StatusInternalServerError, wire.ErrorReply{Error: wire.Internal(internalMessage)})
	}()
	a.limitBodyTime(w, r, 0)
	h, ok := a.routes[r.URL.Path]
	if !ok {
		a.writeError(w, r, wire.NotFound("no such path"))
		return
	}
	h.ServeHTTP(w, r)
}

// allowMethod reports whether r has the method its path takes. When it has
// another one, allowMethod answers "method_not_allowed" itself, with the
// method to use in the Allow header.
func (a *api) allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	a.writeError(w, r, wire.MethodNotAllowed("this path takes "+method))
	return false
}

// noStore marks a reply as one nobody may keep or reinterpret: it can hold a
// login token or a message, and it is exactly the type it says it is.
func noStore(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
}

// info answers GET /v2/info, the one operation that takes no body.
func (a *api) info(w http.ResponseWriter, r *http.Request) {
	if !a.allowMethod(w, r, http.MethodGet) {
		return
	}
	a.writeJSON(w, http.StatusOK, a.s.Info())
}

// handle returns the HTTP handler of one POST operation of the API. In this
// order it enforces the method ("method_not_allowed"), the content type
// ("unsupported_media_type"), with authenticated set the bearer token (the
// errors of Authenticate) and the size of the body ("too_large"); it decodes
// the body strictly into a Req ("bad_request"), calls op and writes the Resp
// as JSON, or the error op returned.
//
// The body of an authenticated operation may be as large as a message or the
// acks of a page need (apiBodyLimit). An operation without authentication gets the zero Caller
// and a body of at most openBodyLimit bytes. Either way the body has to
// arrive in time: see readBody.
//
// The token is checked twice. The first check, before the body is read, only
// spares the broker the body of a caller it will not serve. The one that
// counts comes when the body is there and holds until op has returned
// (Service.hold): the client decides how long its body takes, and a token
// that was good when the header arrived says nothing about who holds its
// login when the request is finally complete.
func handle[Req, Resp any](a *api, authenticated bool, op func(context.Context, Caller, Req) (Resp, error)) http.Handler {
	return serve(a, authenticated,
		func(context.Context, Caller, Req) (struct{}, error) { return struct{}{}, nil },
		func(ctx context.Context, caller Caller, req Req, _ struct{}) (Resp, error) {
			return op(ctx, caller, req)
		})
}

// prepared returns the HTTP handler of an authenticated operation that has
// work to do before it takes the hold of its caller: prepare gets the
// context of the HTTP request, the caller and the request, runs outside the
// hold, and what it returns goes to op. Anything slow that needs no state of
// the broker (a call to GitHub) belongs in prepare, because the hold stops a
// hand-over of a login (Service.admit) and, through its pending writer, every
// hold that comes after it. An error of prepare is the error of the call.
func prepared[Req, Prep, Resp any](
	a *api,
	prepare func(context.Context, Caller, Req) (Prep, error),
	op func(Caller, Req, Prep) (Resp, error),
) http.Handler {
	return serve(a, true, prepare, func(_ context.Context, caller Caller, req Req, prep Prep) (Resp, error) {
		return op(caller, req, prep)
	})
}

// serve is handle with the step before the hold: see handle and prepared.
func serve[Req, Prep, Resp any](
	a *api,
	authenticated bool,
	prepare func(context.Context, Caller, Req) (Prep, error),
	op func(context.Context, Caller, Req, Prep) (Resp, error),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, req, ok := readRequest[Req](a, w, r, authenticated)
		if !ok {
			return
		}
		prep, err := prepare(r.Context(), caller, req)
		if err != nil {
			a.writeError(w, r, err)
			return
		}
		resp, err := run(a.s, authenticated, caller, func() (Resp, error) {
			return op(r.Context(), caller, req, prep)
		})
		if err != nil {
			a.writeError(w, r, err)
			return
		}
		a.writeJSON(w, http.StatusOK, resp)
	})
}

// serveWebhookTest answers webhook/test, the one operation that has work to do
// after its hold is released: the webhook is loaded and opened under the hold
// of the caller, and the test delivery is posted once the hold has ended. A
// network call to a destination the caller chose must not run under the
// hold, which stops a hand-over of a login (Service.admit) and, through its
// pending writer, every hold that comes after it.
func (a *api) serveWebhookTest(w http.ResponseWriter, r *http.Request) {
	caller, req, ok := readRequest[wire.SessionRequest](a, w, r, true)
	if !ok {
		return
	}
	target, err := run(a.s, true, caller, func() (webhookTarget, error) { return a.s.webhookTestPrepare(caller, req) })
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	reply, err := a.s.webhookTestPost(r.Context(), target)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, reply)
}

// apiBodyLimit returns the limit on the body of an operation that takes a
// token, for a broker whose payload limit is maxMessage bytes: the body of a
// send of the largest payload (wire.BodyLimit), plus the acks of the largest
// page (wire.MaxAcksJSON), which do not grow with the payload limit. An ack of
// a page the broker returned is never refused for its size.
func apiBodyLimit(maxMessage int) int { return wire.BodyLimit(maxMessage) + wire.MaxAcksJSON }

// readRequest does what every POST operation does before its work: it
// enforces the method and the content type, with authenticated checks the
// bearer token, and decodes the body into a Req. When it fails it has written
// the reply, and ok is false.
func readRequest[Req any](a *api, w http.ResponseWriter, r *http.Request, authenticated bool) (caller Caller, req Req, ok bool) {
	if !a.allowMethod(w, r, http.MethodPost) {
		return caller, req, false
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != wire.ContentTypeJSON {
		a.writeError(w, r, wire.UnsupportedMediaType("the Content-Type must be "+wire.ContentTypeJSON))
		return caller, req, false
	}
	if authenticated {
		var err error
		caller, err = a.s.Authenticate(r.Context(), bearerToken(r))
		if err != nil {
			a.writeError(w, r, err)
			return caller, req, false
		}
	}
	limit := openBodyLimit
	if authenticated {
		limit = apiBodyLimit(a.s.cfg.MaxMessageBytes)
	}
	if err := a.decodeBody(w, r, limit, &req); err != nil {
		a.writeError(w, r, err)
		return caller, req, false
	}
	return caller, req, true
}

// run calls op, for an authenticated operation under a hold of the caller: it
// is checked again and stays the holder of its login until op has returned.
// The hold ends before the reply is written, which a client can slow down.
func run[Resp any](s *Service, authenticated bool, caller Caller, op func() (Resp, error)) (Resp, error) {
	if authenticated {
		release, err := s.hold(caller)
		if err != nil {
			var none Resp
			return none, err
		}
		defer release()
	}
	return op()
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
func (a *api) readBody(w http.ResponseWriter, r *http.Request, limit int) ([]byte, error) {
	a.limitBodyTime(w, r, limit)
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
func (a *api) decodeBody(w http.ResponseWriter, r *http.Request, limit int, dst any) error {
	body, err := a.readBody(w, r, limit)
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
func (a *api) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var apiErr *wire.Error
	if !errors.As(err, &apiErr) {
		a.s.log.Error("request failed", "path", r.URL.Path, "err", err)
		apiErr = wire.Internal(internalMessage)
	}
	status := apiErr.Status
	if status == 0 {
		status = wire.StatusOf(apiErr.Code)
	}
	switch status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", a.challenge(r))
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(apiErr.RetryAfterSeconds))
	}
	a.writeJSON(w, status, wire.ErrorReply{Error: apiErr})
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
func (a *api) writeJSON(w http.ResponseWriter, status int, v any) {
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
	a.writeBody(w, status, buf.Bytes())
}

// writeBody writes body, which is JSON, as the reply with the given status:
// the headers of a JSON reply, then writeReply.
func (a *api) writeBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", wire.ContentTypeJSON)
	noStore(w.Header())
	a.writeReply(w, status, body)
}

// writeReply writes body as the reply with the given status, under the
// headers the caller set: its length and a write deadline that scales with
// its size. Every reply with a body, but an event stream, is written here.
func (a *api) writeReply(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	// A writer without deadlines (a test recorder) has no client that could
	// stall.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(transferTimeout(a.s.cfg.writeTimeout, len(body))))
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		a.s.log.Debug("reply not written", "bytes", len(body), "err", err)
	}
}
