package wire

import (
	"errors"
	"net/http"
)

// The error codes of the API.
const (
	CodeBadRequest            = "bad_request"
	CodeInvalidName           = "invalid_name"
	CodeInvalidPayload        = "invalid_payload"
	CodeUnsupportedSig        = "unsupported_sig"
	CodeUnsupported           = "unsupported"
	CodeUnauthorized          = "unauthorized"
	CodeForbidden             = "forbidden"
	CodeSenderMismatch        = "sender_mismatch"
	CodeNotAllowed            = "not_allowed"
	CodeNotFound              = "not_found"
	CodeUnknownSession        = "unknown_session"
	CodeUnknownRecipient      = "unknown_recipient"
	CodeUnknownTopic          = "unknown_topic"
	CodeUnknownMessage        = "unknown_message"
	CodeUnknownHandle         = "unknown_handle"
	CodeMethodNotAllowed      = "method_not_allowed"
	CodeIDConflict            = "id_conflict"
	CodeSessionExists         = "session_exists"
	CodeTooLarge              = "too_large"
	CodeUnsupportedMediaType  = "unsupported_media_type"
	CodeRateLimited           = "rate_limited"
	CodeInternal              = "internal"
	CodeInvalidSignature      = "invalid_signature"
	CodeSignatureRequired     = "signature_required"
	CodeKeysUnavailable       = "keys_unavailable"
	CodeWebhooksDisabled      = "webhooks_disabled"
	CodeDestinationNotAllowed = "destination_not_allowed"
	CodeUnknownWebhook        = "unknown_webhook"
	CodeWebhookActive         = "webhook_active"
)

// statusByCode is the one place that ties an error code to its HTTP status.
var statusByCode = map[string]int{
	CodeBadRequest:            http.StatusBadRequest,
	CodeInvalidName:           http.StatusBadRequest,
	CodeInvalidPayload:        http.StatusBadRequest,
	CodeUnsupportedSig:        http.StatusBadRequest,
	CodeUnsupported:           http.StatusBadRequest,
	CodeUnauthorized:          http.StatusUnauthorized,
	CodeForbidden:             http.StatusForbidden,
	CodeSenderMismatch:        http.StatusForbidden,
	CodeNotAllowed:            http.StatusForbidden,
	CodeNotFound:              http.StatusNotFound,
	CodeUnknownSession:        http.StatusNotFound,
	CodeUnknownRecipient:      http.StatusNotFound,
	CodeUnknownTopic:          http.StatusNotFound,
	CodeUnknownMessage:        http.StatusNotFound,
	CodeUnknownHandle:         http.StatusNotFound,
	CodeMethodNotAllowed:      http.StatusMethodNotAllowed,
	CodeIDConflict:            http.StatusConflict,
	CodeSessionExists:         http.StatusConflict,
	CodeTooLarge:              http.StatusRequestEntityTooLarge,
	CodeUnsupportedMediaType:  http.StatusUnsupportedMediaType,
	CodeRateLimited:           http.StatusTooManyRequests,
	CodeInternal:              http.StatusInternalServerError,
	CodeInvalidSignature:      http.StatusBadRequest,
	CodeSignatureRequired:     http.StatusForbidden,
	CodeKeysUnavailable:       http.StatusServiceUnavailable,
	CodeWebhooksDisabled:      http.StatusForbidden,
	CodeDestinationNotAllowed: http.StatusForbidden,
	CodeUnknownWebhook:        http.StatusNotFound,
	CodeWebhookActive:         http.StatusConflict,
}

// StatusOf returns the HTTP status of an error code, and 500 for a code this
// build does not know.
func StatusOf(code string) int {
	if status, ok := statusByCode[code]; ok {
		return status
	}
	return http.StatusInternalServerError
}

// Error is a failed API operation. On the wire it is the value of the
// "error" member of an ErrorReply; Status travels as the HTTP status and is
// not part of the JSON. RetryAfterSeconds is set on rate_limited only.
type Error struct {
	Status            int    `json:"-"`
	Code              string `json:"code"`
	Message           string `json:"message"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
}

// Error implements error.
func (e *Error) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// IsCode reports whether err is, or wraps, an API error with one of codes.
func IsCode(err error, codes ...string) bool {
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		return false
	}
	for _, code := range codes {
		if apiErr.Code == code {
			return true
		}
	}
	return false
}

// ErrorReply is the body of every non-2xx reply.
type ErrorReply struct {
	Error *Error `json:"error"`
}

func newError(code, message string) *Error {
	return &Error{Status: StatusOf(code), Code: code, Message: message}
}

// BadRequest reports malformed input that no more specific code covers.
func BadRequest(message string) *Error { return newError(CodeBadRequest, message) }

// InvalidName reports a malformed or non-canonical name.
func InvalidName(message string) *Error { return newError(CodeInvalidName, message) }

// InvalidPayload reports a payload that ParsePayload rejects.
func InvalidPayload(message string) *Error { return newError(CodeInvalidPayload, message) }

// UnsupportedSig reports a signature algorithm this broker does not accept.
func UnsupportedSig(message string) *Error { return newError(CodeUnsupportedSig, message) }

// Unsupported reports an operation this broker's configuration does not
// offer, such as the device flow on a static-provider broker.
func Unsupported(message string) *Error { return newError(CodeUnsupported, message) }

// Unauthorized reports a missing, unknown, expired or revoked token, or a
// token issued under another provider.
func Unauthorized(message string) *Error { return newError(CodeUnauthorized, message) }

// Forbidden reports that the policy denies the identity.
func Forbidden(message string) *Error { return newError(CodeForbidden, message) }

// SenderMismatch reports that the payload's `from` is not the caller.
func SenderMismatch(message string) *Error { return newError(CodeSenderMismatch, message) }

// NotAllowed reports that the login is not on the allowlist.
func NotAllowed(message string) *Error { return newError(CodeNotAllowed, message) }

// NotFound reports an unknown path.
func NotFound(message string) *Error { return newError(CodeNotFound, message) }

// UnknownSession reports that the caller has no session of that name.
func UnknownSession(message string) *Error { return newError(CodeUnknownSession, message) }

// UnknownRecipient reports a direct message to a session that does not exist.
func UnknownRecipient(message string) *Error { return newError(CodeUnknownRecipient, message) }

// UnknownTopic reports that there is no topic of that name.
func UnknownTopic(message string) *Error { return newError(CodeUnknownTopic, message) }

// UnknownMessage reports that there is no message of that id that the caller
// may read.
func UnknownMessage(message string) *Error { return newError(CodeUnknownMessage, message) }

// UnknownHandle reports an unknown, expired or denied device-flow handle.
func UnknownHandle(message string) *Error { return newError(CodeUnknownHandle, message) }

// MethodNotAllowed reports the wrong HTTP method.
func MethodNotAllowed(message string) *Error { return newError(CodeMethodNotAllowed, message) }

// IDConflict reports that the message id exists with different content.
func IDConflict(message string) *Error { return newError(CodeIDConflict, message) }

// SessionExists reports that create_only was set and the session exists.
func SessionExists(message string) *Error { return newError(CodeSessionExists, message) }

// TooLarge reports a payload or a request body over its limit.
func TooLarge(message string) *Error { return newError(CodeTooLarge, message) }

// UnsupportedMediaType reports a POST without Content-Type application/json.
func UnsupportedMediaType(message string) *Error {
	return newError(CodeUnsupportedMediaType, message)
}

// RateLimited reports that a send or device-start limit was hit.
// retryAfterSeconds is raised to 1 when it is lower, so the reply always tells
// the caller to wait.
func RateLimited(message string, retryAfterSeconds int) *Error {
	e := newError(CodeRateLimited, message)
	e.RetryAfterSeconds = max(retryAfterSeconds, 1)
	return e
}

// Internal reports that the broker failed.
func Internal(message string) *Error { return newError(CodeInternal, message) }

// InvalidSignature reports a signature that is malformed or does not verify.
func InvalidSignature(message string) *Error { return newError(CodeInvalidSignature, message) }

// SignatureRequired reports a post without a broker-verified SSH signature on
// a broker that requires one.
func SignatureRequired(message string) *Error { return newError(CodeSignatureRequired, message) }

// KeysUnavailable reports that the sender's keys could not be looked up. It
// is a server error, so a client retries it.
func KeysUnavailable(message string) *Error { return newError(CodeKeysUnavailable, message) }

// WebhooksDisabled reports that this broker does not run webhooks: it has no
// allowlist or no key, or its key cannot open the stored webhook.
func WebhooksDisabled(message string) *Error { return newError(CodeWebhooksDisabled, message) }

// DestinationNotAllowed reports a webhook URL the broker's allowlist refuses.
func DestinationNotAllowed(message string) *Error {
	return newError(CodeDestinationNotAllowed, message)
}

// UnknownWebhook reports that the session has no webhook.
func UnknownWebhook(message string) *Error { return newError(CodeUnknownWebhook, message) }

// WebhookActiveMessage is the sentence a follower gives when its session
// pushes to a webhook: the broker hands the records of the session to the
// webhook, and clearing it brings delivery back to a follower.
func WebhookActiveMessage(session string) string {
	return "session " + session + " pushes to a webhook, so the broker does not deliver its messages here; " +
		"`peerbus webhook clear` brings delivery back"
}

// WebhookActive reports that the session pushes to a webhook, so no event
// stream may attach to it, and that a stream was ended because a webhook was
// set. Pull works as always.
func WebhookActive(message string) *Error { return newError(CodeWebhookActive, message) }
