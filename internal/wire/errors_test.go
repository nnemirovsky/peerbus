package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// TestErrorConstructors: one constructor per code of the error table, each
// with the status the table gives it.
func TestErrorConstructors(t *testing.T) {
	cases := []struct {
		err    *Error
		code   string
		status int
	}{
		{BadRequest("m"), "bad_request", 400},
		{InvalidName("m"), "invalid_name", 400},
		{InvalidPayload("m"), "invalid_payload", 400},
		{UnsupportedSig("m"), "unsupported_sig", 400},
		{Unsupported("m"), "unsupported", 400},
		{Unauthorized("m"), "unauthorized", 401},
		{Forbidden("m"), "forbidden", 403},
		{SenderMismatch("m"), "sender_mismatch", 403},
		{NotAllowed("m"), "not_allowed", 403},
		{NotFound("m"), "not_found", 404},
		{UnknownSession("m"), "unknown_session", 404},
		{UnknownRecipient("m"), "unknown_recipient", 404},
		{UnknownTopic("m"), "unknown_topic", 404},
		{UnknownMessage("m"), "unknown_message", 404},
		{UnknownHandle("m"), "unknown_handle", 404},
		{MethodNotAllowed("m"), "method_not_allowed", 405},
		{IDConflict("m"), "id_conflict", 409},
		{SessionExists("m"), "session_exists", 409},
		{TooLarge("m"), "too_large", 413},
		{UnsupportedMediaType("m"), "unsupported_media_type", 415},
		{RateLimited("m", 7), "rate_limited", 429},
		{Internal("m"), "internal", 500},
		{InvalidSignature("m"), "invalid_signature", 400},
		{SignatureRequired("m"), "signature_required", 403},
		{KeysUnavailable("m"), "keys_unavailable", 503},
		{WebhooksDisabled("m"), "webhooks_disabled", 403},
		{DestinationNotAllowed("m"), "destination_not_allowed", 403},
		{UnknownWebhook("m"), "unknown_webhook", 404},
		{WebhookActive("m"), "webhook_active", 409},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			if tc.err.Code != tc.code || tc.err.Status != tc.status || tc.err.Message != "m" {
				t.Fatalf("error = %+v, want code %q status %d message m", tc.err, tc.code, tc.status)
			}
			if got := StatusOf(tc.code); got != tc.status {
				t.Fatalf("StatusOf(%q) = %d, want %d", tc.code, got, tc.status)
			}
			if got, want := tc.err.Error(), tc.code+": m"; got != want {
				t.Fatalf("Error() = %q, want %q", got, want)
			}
			wantRetry := 0
			if tc.code == CodeRateLimited {
				wantRetry = 7
			}
			if tc.err.RetryAfterSeconds != wantRetry {
				t.Fatalf("RetryAfterSeconds = %d, want %d", tc.err.RetryAfterSeconds, wantRetry)
			}
		})
		seen[tc.code] = true
	}
	// The table above and the code-to-status table cover the same codes.
	if len(seen) != len(statusByCode) {
		t.Fatalf("%d constructors tested, the status table has %d codes", len(seen), len(statusByCode))
	}
	for code := range statusByCode {
		if !seen[code] {
			t.Errorf("code %q has no constructor in this test", code)
		}
	}
}

func TestStatusOfUnknownCode(t *testing.T) {
	for _, code := range []string{"", "teapot", "BAD_REQUEST"} {
		if got := StatusOf(code); got != http.StatusInternalServerError {
			t.Errorf("StatusOf(%q) = %d, want 500", code, got)
		}
	}
}

// TestErrorJSONShape: the error object carries code and message, the retry
// hint on rate_limited only, and never the HTTP status.
func TestErrorJSONShape(t *testing.T) {
	cases := []struct {
		name string
		v    any
		want string
	}{
		{"plain", NotFound("no such path"), `{"code":"not_found","message":"no such path"}`},
		{"empty message", Internal(""), `{"code":"internal","message":""}`},
		{"rate limited", RateLimited("slow down", 42), `{"code":"rate_limited","message":"slow down","retry_after_seconds":42}`},
		{"rate limited always says how long to wait", RateLimited("slow down", 0), `{"code":"rate_limited","message":"slow down","retry_after_seconds":1}`},
		{"message with markup", BadRequest(`bad <name> & "quote"`), `{"code":"bad_request","message":"bad \u003cname\u003e \u0026 \"quote\""}`},
		{"reply", ErrorReply{Error: Unauthorized("unknown token")}, `{"error":{"code":"unauthorized","message":"unknown token"}}`},
		{"reply, rate limited", ErrorReply{Error: RateLimited("slow down", 3)}, `{"error":{"code":"rate_limited","message":"slow down","retry_after_seconds":3}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.v)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("JSON =\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

// TestErrorReplyDecodes: a client reads the error object from the reply and
// takes the status from the HTTP response, or from StatusOf.
func TestErrorReplyDecodes(t *testing.T) {
	var reply ErrorReply
	body := `{"error":{"code":"rate_limited","message":"slow down","retry_after_seconds":9}}`
	if err := json.Unmarshal([]byte(body), &reply); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if reply.Error == nil {
		t.Fatalf("no error object decoded from %s", body)
	}
	got := *reply.Error
	if got.Status != 0 {
		t.Fatalf("Status = %d, want 0: it is not part of the JSON", got.Status)
	}
	got.Status = StatusOf(got.Code)
	if want := *RateLimited("slow down", 9); got != want {
		t.Fatalf("decoded error = %+v, want %+v", got, want)
	}

	var empty ErrorReply
	if err := json.Unmarshal([]byte(`{}`), &empty); err != nil || empty.Error != nil {
		t.Fatalf("a body without an error object decoded to %+v, %v", empty.Error, err)
	}
}

func TestErrorIsAnError(t *testing.T) {
	err := fmt.Errorf("send: %w", SenderMismatch("from is bob/desktop"))
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("errors.As did not find the *Error in %v", err)
	}
	if apiErr.Code != CodeSenderMismatch || apiErr.Status != http.StatusForbidden {
		t.Fatalf("unwrapped error = %+v", apiErr)
	}
	if got := (&Error{Code: CodeInternal}).Error(); got != "internal" {
		t.Fatalf("Error() without a message = %q, want the code alone", got)
	}
}

func TestIsCode(t *testing.T) {
	wrapped := fmt.Errorf("pull: %w", UnknownSession("you have no session"))
	for _, tc := range []struct {
		name  string
		err   error
		codes []string
		want  bool
	}{
		{"the code", UnknownSession("x"), []string{CodeUnknownSession}, true},
		{"wrapped", wrapped, []string{CodeUnknownSession}, true},
		{"one of several", wrapped, []string{CodeBadRequest, CodeUnknownSession}, true},
		{"another code", wrapped, []string{CodeBadRequest}, false},
		{"no code asked for", wrapped, nil, false},
		{"not an API error", errors.New("unknown_session"), []string{CodeUnknownSession}, false},
		{"nil", nil, []string{CodeUnknownSession}, false},
	} {
		if got := IsCode(tc.err, tc.codes...); got != tc.want {
			t.Errorf("%s: IsCode = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestKeysUnavailableIsRetryable: client.Retryable repeats a call that
// failed with a status of 500 or more, so a lookup that failed for the
// moment must be one, and a refusal that will not change must not be.
func TestKeysUnavailableIsRetryable(t *testing.T) {
	if got := KeysUnavailable("m").Status; got < http.StatusInternalServerError {
		t.Fatalf("keys_unavailable status = %d, want a server error", got)
	}
	for _, err := range []*Error{InvalidSignature("m"), SignatureRequired("m")} {
		if err.Status >= http.StatusInternalServerError {
			t.Fatalf("%s status = %d, want a client error", err.Code, err.Status)
		}
	}
}
