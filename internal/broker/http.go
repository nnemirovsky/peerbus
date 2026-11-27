package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	jsonMediaType = "application/json"
	bearerScheme  = "Bearer"
)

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
		writeJSON(w, http.StatusInternalServerError, wire.ErrorReply{Error: wire.Internal("internal error")})
	}()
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
	writeJSON(w, http.StatusOK, a.s.Info())
}

// handle returns the HTTP handler of one POST operation of the API. In this
// order it enforces the method ("method_not_allowed"), the content type
// ("unsupported_media_type"), with authenticated set the bearer token (the
// errors of Authenticate) and the size of the body ("too_large"); it decodes
// the body strictly into a Req ("bad_request"), calls op and writes the Resp
// as JSON, or the error op returned.
//
// An operation without authentication gets the zero Caller.
func handle[Req, Resp any](s *Service, authenticated bool, op func(context.Context, Caller, Req) (Resp, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.writeError(w, r, wire.MethodNotAllowed("this path takes POST"))
			return
		}
		if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != jsonMediaType {
			s.writeError(w, r, wire.UnsupportedMediaType("the Content-Type must be "+jsonMediaType))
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
		var req Req
		if err := decodeBody(w, r, wire.BodyLimit(s.cfg.MaxMessageBytes), &req); err != nil {
			s.writeError(w, r, err)
			return
		}
		resp, err := op(r.Context(), caller, req)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

// bearerToken returns the token of an "Authorization: Bearer <token>" header,
// and "" when the request has no such header.
func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, bearerScheme) {
		return ""
	}
	return strings.TrimSpace(token)
}

// decodeBody reads the body of r, at most limit bytes of it, as exactly one
// JSON object and decodes it into dst. A member dst does not have is an
// error, and so is anything after the object.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int, dst any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return wire.TooLarge(fmt.Sprintf("the request body is larger than %d bytes", limit))
		}
		return wire.BadRequest("the request body could not be read")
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
		apiErr = wire.Internal("internal error")
	}
	status := apiErr.Status
	if status == 0 {
		status = wire.StatusOf(apiErr.Code)
	}
	switch status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", bearerScheme)
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(apiErr.RetryAfterSeconds))
	}
	writeJSON(w, status, wire.ErrorReply{Error: apiErr})
}

// writeJSON writes v as the JSON body of a reply. The reply is never cached:
// it can hold a login token. The characters <, > and & are written as they
// are; a client reads JSON, not HTML, and a payload full of them would grow
// six times otherwise.
func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		// The reply types are plain structs, so this cannot happen; answer
		// with a fixed body rather than with half a reply.
		status = http.StatusInternalServerError
		buf.Reset()
		buf.WriteString(`{"error":{"code":"` + wire.CodeInternal + `","message":"internal error"}}` + "\n")
	}
	w.Header().Set("Content-Type", jsonMediaType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
