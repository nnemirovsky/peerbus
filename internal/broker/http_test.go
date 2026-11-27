package broker

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// jsonHeader is the header of a well-formed POST without a token.
func jsonHeader() map[string]string {
	return map[string]string{"Content-Type": "application/json"}
}

// authHeader is the header of a well-formed POST with a token.
func authHeader(token string) map[string]string {
	return map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token}
}

func TestHTTP_Info(t *testing.T) {
	tb := newTestBroker(t)
	r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil)
	got := decodeReply[wire.InfoReply](t, r)
	if got != tb.svc.Info() {
		t.Errorf("GET info = %+v, want %+v", got, tb.svc.Info())
	}
	for name, want := range map[string]string{
		"Content-Type":           "application/json",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := r.header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	// The members a client reads, under their wire names.
	for _, member := range []string{
		`"protocol_version":"v2"`, `"broker_version":`, `"auth":{"provider":"static","device_flow":false}`,
		`"limits":{"max_message_bytes":262144,"rate_limit":30,"rate_window_seconds":600}`,
		`"retention_seconds":2592000`, `"session_ttl_seconds":2592000`, `"keepalive_seconds":20`,
	} {
		if !strings.Contains(string(r.body), member) {
			t.Errorf("info body %s does not hold %s", r.body, member)
		}
	}
	// It needs no token, and a bad one does no harm.
	r = tb.send(t, http.MethodGet, wire.PathInfo, map[string]string{"Authorization": "Bearer nonsense"}, nil)
	if r.status != http.StatusOK {
		t.Errorf("GET info with a bad token = %d, want 200", r.status)
	}
}

func TestHTTP_WrongMethod(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tests := []struct {
		method string
		path   string
		allow  string
	}{
		{http.MethodPost, wire.PathInfo, "GET"},
		{http.MethodHead, wire.PathInfo, "GET"},
		{http.MethodGet, wire.PathWhoAmI, "POST"},
		{http.MethodPut, wire.PathWhoAmI, "POST"},
		{http.MethodDelete, wire.PathLogout, "POST"},
		{http.MethodGet, wire.PathDeviceStart, "POST"},
		{http.MethodGet, wire.PathDevicePoll, "POST"},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			r := tb.send(t, tc.method, tc.path, authHeader(token), []byte(`{}`))
			if got := r.header.Get("Allow"); got != tc.allow {
				t.Errorf("Allow = %q, want %q", got, tc.allow)
			}
			if tc.method == http.MethodHead {
				// A reply to HEAD has no body to check.
				if r.status != http.StatusMethodNotAllowed {
					t.Errorf("status = %d, want 405", r.status)
				}
				return
			}
			wantError(t, r, wire.CodeMethodNotAllowed)
		})
	}
	// The logout that was refused revoked nothing.
	if r := tb.whoami(t, token); r.status != http.StatusOK {
		t.Errorf("whoami = %d: %s", r.status, r.body)
	}
}

func TestHTTP_ContentType(t *testing.T) {
	tb := newTestBroker(t)
	token := tb.token(t, "alice")
	tests := []struct {
		contentType string // "" sends none
		ok          bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"", false},
		{"text/plain", false},
		{"application/x-www-form-urlencoded", false},
		{"application/json-seq", false},
		{"application/json; charset", false},
	}
	for _, tc := range tests {
		t.Run(tc.contentType, func(t *testing.T) {
			header := map[string]string{"Authorization": "Bearer " + token}
			if tc.contentType != "" {
				header["Content-Type"] = tc.contentType
			}
			r := tb.send(t, http.MethodPost, wire.PathWhoAmI, header, []byte(`{}`))
			if tc.ok {
				decodeReply[wire.WhoAmIReply](t, r)
				return
			}
			wantError(t, r, wire.CodeUnsupportedMediaType)
		})
	}
}

func TestHTTP_BodyLimit(t *testing.T) {
	const maxMessage = 1024
	tb := newTestBroker(t, withGitHub(allowAlice), withConfig(func(c *Config) { c.MaxMessageBytes = maxMessage }))
	limit := wire.BodyLimit(maxMessage)

	// body returns a poll request of exactly n bytes.
	body := func(n int) []byte {
		const head, tail = `{"handle":"`, `"}`
		return []byte(head + strings.Repeat("h", n-len(head)-len(tail)) + tail)
	}

	// A body of exactly the limit is read and reaches the operation.
	wantError(t, tb.send(t, http.MethodPost, wire.PathDevicePoll, jsonHeader(), body(limit)), wire.CodeUnknownHandle)

	r := tb.send(t, http.MethodPost, wire.PathDevicePoll, jsonHeader(), body(limit+1))
	apiErr := errorOf(t, r, wire.CodeTooLarge)
	if !strings.Contains(apiErr.Message, "71680") {
		t.Errorf("message %q does not name the limit of %d bytes", apiErr.Message, limit)
	}

	// The broker keeps serving after it cut a request short.
	if r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil); r.status != http.StatusOK {
		t.Errorf("GET info after an oversized request = %d", r.status)
	}
}

func TestHTTP_UnknownPath(t *testing.T) {
	tb := newTestBroker(t)
	for _, path := range []string{
		"/", "/v2", "/v2/", "/v2/nope", "/v1/info", "/info",
		wire.PathInfo + "/", wire.PathWhoAmI + "/", wire.PathWhoAmI + "/extra", "/v2/auth", "/V2/INFO",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			t.Run(method+" "+path, func(t *testing.T) {
				r := tb.send(t, method, path, authHeader(tb.token(t, "alice")), []byte(`{}`))
				wantError(t, r, wire.CodeNotFound)
			})
		}
	}
}

func TestHTTP_BadBody(t *testing.T) {
	tb := newTestBroker(t, withGitHub(allowAlice))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")

	tests := []struct {
		name string
		path string
		body string
		ok   bool
	}{
		{"an empty object", wire.PathWhoAmI, `{}`, true},
		{"whitespace around the object", wire.PathWhoAmI, " \r\n\t{ } \n", true},
		{"an unknown member", wire.PathWhoAmI, `{"session":"laptop"}`, false},
		{"an unknown member next to a known one", wire.PathDevicePoll, `{"handle":"h","extra":1}`, false},
		{"a member of the wrong type", wire.PathDevicePoll, `{"handle":7}`, false},
		{"no body", wire.PathWhoAmI, ``, false},
		{"only whitespace", wire.PathWhoAmI, "  \n", false},
		{"null", wire.PathWhoAmI, `null`, false},
		{"an array", wire.PathWhoAmI, `[]`, false},
		{"a string", wire.PathWhoAmI, `"{}"`, false},
		{"a number", wire.PathWhoAmI, `1`, false},
		{"an object cut short", wire.PathWhoAmI, `{`, false},
		{"not JSON", wire.PathWhoAmI, `{handle}`, false},
		{"two objects", wire.PathWhoAmI, `{} {}`, false},
		{"text after the object", wire.PathWhoAmI, `{} x`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tb.send(t, http.MethodPost, tc.path, authHeader(token), []byte(tc.body))
			if tc.ok {
				if r.status != http.StatusOK {
					t.Errorf("status = %d, want 200; body: %s", r.status, r.body)
				}
				return
			}
			wantError(t, r, wire.CodeBadRequest)
		})
	}

	t.Run("the token is checked before the body is read", func(t *testing.T) {
		r := tb.send(t, http.MethodPost, wire.PathWhoAmI, authHeader("pbt_wrong"), []byte(`not json`))
		wantError(t, r, wire.CodeUnauthorized)
	})
	t.Run("the content type is checked before the token", func(t *testing.T) {
		r := tb.send(t, http.MethodPost, wire.PathWhoAmI, map[string]string{"Content-Type": "text/plain"}, []byte(`{}`))
		wantError(t, r, wire.CodeUnsupportedMediaType)
	})
}

func TestHTTP_PanicIsRecovered(t *testing.T) {
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		panic("the policy blew up")
	}}
	tb := newTestBroker(t, withProvider(provider))

	apiErr := errorOf(t, tb.whoami(t, tb.token(t, "alice")), wire.CodeInternal)
	if apiErr.Message != "internal error" {
		t.Errorf("message = %q, want nothing but \"internal error\"", apiErr.Message)
	}
	log := tb.log.String()
	if !strings.Contains(log, "handler panicked") || !strings.Contains(log, "the policy blew up") {
		t.Errorf("the panic was not logged: %s", log)
	}
	assertNoSecret(t, "the log", log, tb.token(t, "alice"))

	// One handler that panicked does not take the broker down.
	if r := tb.send(t, http.MethodGet, wire.PathInfo, nil, nil); r.status != http.StatusOK {
		t.Errorf("GET info after a panic = %d", r.status)
	}
}

func TestHTTP_AbortIsNotSwallowed(t *testing.T) {
	provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
		panic(http.ErrAbortHandler)
	}}
	tb := newTestBroker(t, withProvider(provider))

	req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tb.token(t, "alice"))
	rec := httptest.NewRecorder()

	defer func() {
		v := recover()
		if err, ok := v.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Errorf("recovered %v, want http.ErrAbortHandler passed on", v)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("an aborted handler wrote a reply: %s", rec.Body)
		}
	}()
	tb.svc.Handler().ServeHTTP(rec, req)
}

func TestHTTP_InternalErrorSaysNothing(t *testing.T) {
	t.Run("a provider that fails", func(t *testing.T) {
		provider := stubProvider{name: identity.ProviderStatic, allowed: func(identity.Identity) error {
			return errors.New("the directory at ldap.internal.example is down")
		}}
		tb := newTestBroker(t, withProvider(provider))
		r := tb.whoami(t, tb.token(t, "alice"))
		apiErr := errorOf(t, r, wire.CodeInternal)
		if apiErr.Message != "internal error" || strings.Contains(string(r.body), "ldap") {
			t.Errorf("body %s tells the caller what failed", r.body)
		}
		if !strings.Contains(tb.log.String(), "ldap.internal.example") {
			t.Errorf("the cause was not logged: %s", tb.log.String())
		}
	})

	t.Run("a store that fails", func(t *testing.T) {
		tb := newTestBroker(t)
		if err := tb.store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		r := tb.whoami(t, tb.token(t, "alice"))
		apiErr := errorOf(t, r, wire.CodeInternal)
		if apiErr.Message != "internal error" || strings.Contains(string(r.body), "store") {
			t.Errorf("body %s tells the caller what failed", r.body)
		}
		if !strings.Contains(tb.log.String(), "store: closed") {
			t.Errorf("the cause was not logged: %s", tb.log.String())
		}
	})
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{"", ""},
		{"Bearer abc", "abc"},
		{"bearer abc", "abc"},
		{"BEARER abc", "abc"},
		{"Bearer   abc  ", "abc"},
		{"Bearer a b", "a b"},
		{"Bearer", ""},
		{"Bearer ", ""},
		{"Basic abc", ""},
		{"abc", ""},
		{"Bearerabc", ""},
	}
	for _, tc := range tests {
		t.Run(tc.header, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			if got := bearerToken(req); got != tc.want {
				t.Errorf("bearerToken(%q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestWriteError_StatusFromCode(t *testing.T) {
	tb := newTestBroker(t)
	req := httptest.NewRequest(http.MethodPost, wire.PathWhoAmI, nil)

	// An error built without a constructor has no status of its own.
	rec := httptest.NewRecorder()
	tb.svc.writeError(rec, req, &wire.Error{Code: wire.CodeSessionExists, Message: "taken"})
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409 from the code", rec.Code)
	}
	if got := rec.Body.String(); got != `{"error":{"code":"session_exists","message":"taken"}}`+"\n" {
		t.Errorf("body = %s", got)
	}

	// A message is written as it is, without HTML escaping.
	rec = httptest.NewRecorder()
	tb.svc.writeError(rec, req, wire.BadRequest(`<a> & "b"`))
	if got := rec.Body.String(); got != `{"error":{"code":"bad_request","message":"<a> & \"b\""}}`+"\n" {
		t.Errorf("body = %s", got)
	}
}
