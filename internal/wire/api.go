package wire

import (
	"encoding/json"
	"time"
)

// The paths of the HTTP API. Every operation is a POST with a JSON body and a
// JSON reply, except PathInfo and PathStream, which are GETs.
const (
	PathInfo          = "/v2/info"
	PathDeviceStart   = "/v2/auth/device/start"
	PathDevicePoll    = "/v2/auth/device/poll"
	PathWhoAmI        = "/v2/auth/whoami"
	PathLogout        = "/v2/auth/logout"
	PathSessionEnsure = "/v2/session/ensure"
	PathSessionList   = "/v2/session/list"
	PathSessionDelete = "/v2/session/delete"
	PathTopicEnsure   = "/v2/topic/ensure"
	PathTopicList     = "/v2/topic/list"
	PathTopicInfo     = "/v2/topic/info"
	PathSubscribe     = "/v2/subscribe"
	PathUnsubscribe   = "/v2/unsubscribe"
	PathSubscriptions = "/v2/subscriptions"
	PathSend          = "/v2/send"
	PathPull          = "/v2/pull"
	PathAck           = "/v2/ack"
	PathMessageGet    = "/v2/message/get"
	PathStream        = "/v2/stream"
)

// StreamSessionParam is the query parameter of PathStream that names the
// caller's session.
const StreamSessionParam = "session"

// The event names of the SSE stream, in the order a stream sends them:
// hello, one message per unread record, caught-up, then live messages. A
// stream ends with replaced when another stream took the session over, or
// with error (data: an Error) when the broker will not serve it any longer.
const (
	EventHello    = "hello"
	EventMessage  = "message"
	EventCaughtUp = "caught-up"
	EventReplaced = "replaced"
	EventError    = "error"
)

// The values of DevicePollReply.Status.
const (
	DeviceStatusPending = "pending"
	DeviceStatusOK      = "ok"
)

// Empty is the body of a request or a reply that carries nothing: the
// requests of auth/device/start, auth/whoami and auth/logout, and the
// replies of auth/logout, session/delete and unsubscribe.
type Empty struct{}

// InfoReply is the reply of GET /v2/info, the one call that needs no token.
type InfoReply struct {
	ProtocolVersion   string     `json:"protocol_version"`
	BrokerVersion     string     `json:"broker_version"`
	Auth              InfoAuth   `json:"auth"`
	Limits            InfoLimits `json:"limits"`
	RetentionSeconds  int64      `json:"retention_seconds"`
	SessionTTLSeconds int64      `json:"session_ttl_seconds"`
	KeepaliveSeconds  int        `json:"keepalive_seconds"`
}

// InfoAuth says how a client logs in to this broker.
type InfoAuth struct {
	Provider   string `json:"provider"`
	DeviceFlow bool   `json:"device_flow"`
}

// InfoLimits are the broker's limits on a send. RateLimit is the number of
// messages per session per log in a window of RateWindowSeconds; 0 means no
// limit.
type InfoLimits struct {
	MaxMessageBytes   int   `json:"max_message_bytes"`
	RateLimit         int   `json:"rate_limit"`
	RateWindowSeconds int64 `json:"rate_window_seconds"`
}

// DeviceStartReply is the reply of auth/device/start. The user opens
// VerificationURI and enters UserCode; the client polls with Handle every
// Interval seconds for at most ExpiresIn seconds.
type DeviceStartReply struct {
	Handle          string `json:"handle"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	Interval        int    `json:"interval"`
	ExpiresIn       int    `json:"expires_in"`
}

// DevicePollRequest is the request of auth/device/poll.
type DevicePollRequest struct {
	Handle string `json:"handle"`
}

// DevicePollReply is the reply of auth/device/poll. While Status is
// DeviceStatusPending the other members are absent. With DeviceStatusOK it
// carries the login token; a nil ExpiresAt means the token never expires.
type DevicePollReply struct {
	Status    string     `json:"status"`
	Token     string     `json:"token,omitempty"`
	Login     string     `json:"login,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// WhoAmIReply is the reply of auth/whoami.
type WhoAmIReply struct {
	Login    string    `json:"login"`
	Provider string    `json:"provider"`
	Via      string    `json:"via"`
	Token    TokenInfo `json:"token"`
}

// TokenInfo describes the presented token. A nil ExpiresAt (JSON null) means
// it never expires.
type TokenInfo struct {
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// SessionEnsureRequest is the request of session/ensure. Session is the
// caller's own session name; the owner comes from the token. With CreateOnly
// an existing session is the error session_exists.
type SessionEnsureRequest struct {
	Session    string `json:"session"`
	CreateOnly bool   `json:"create_only,omitempty"`
}

// SessionEnsureReply is the reply of session/ensure.
type SessionEnsureReply struct {
	Session SessionInfo `json:"session"`
	Created bool        `json:"created"`
}

// SessionInfo describes one of the caller's sessions. Name is the session
// name without the login. Attached says whether a stream is following it.
type SessionInfo struct {
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Attached   bool      `json:"attached"`
}

// SessionListRequest is the request of session/list. A positive
// ActiveWithinSeconds keeps the sessions seen inside that many seconds.
type SessionListRequest struct {
	ActiveWithinSeconds int64 `json:"active_within_seconds,omitempty"`
}

// SessionListReply is the reply of session/list: every identity's sessions.
type SessionListReply struct {
	Sessions []PeerInfo `json:"sessions"`
}

// PeerInfo is one session of any identity. Name is the full peer name
// "<login>/<session>".
type PeerInfo struct {
	Name       string    `json:"name"`
	Attached   bool      `json:"attached"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// SessionDeleteRequest is the request of session/delete.
type SessionDeleteRequest struct {
	Session string `json:"session"`
}

// TopicRequest is the request of topic/ensure and topic/info.
type TopicRequest struct {
	Topic string `json:"topic"`
}

// TopicEnsureReply is the reply of topic/ensure.
type TopicEnsureReply struct {
	Topic   TopicInfo `json:"topic"`
	Created bool      `json:"created"`
}

// TopicInfoReply is the reply of topic/info.
type TopicInfoReply struct {
	Topic TopicInfo `json:"topic"`
}

// TopicInfo describes a topic. Head is the seq of its newest message, 0 for
// a topic nobody has posted to. CreatedBy is who created it.
type TopicInfo struct {
	Name           string    `json:"name"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedBy      string    `json:"created_by"`
	Head           int64     `json:"head"`
	LastActivityAt time.Time `json:"last_activity_at"`
}

// TopicListRequest is the request of topic/list.
type TopicListRequest struct {
	Prefix string `json:"prefix,omitempty"`
}

// TopicListReply is the reply of topic/list.
type TopicListReply struct {
	Topics []TopicInfo `json:"topics"`
}

// SubscribeRequest is the request of subscribe. From is "start", "end",
// "seq:<n>" or "session:<name>"; empty leaves an existing cursor alone and
// starts a new subscription at the start.
type SubscribeRequest struct {
	Session string `json:"session"`
	Topic   string `json:"topic"`
	From    string `json:"from,omitempty"`
}

// SubscribeReply is the reply of subscribe.
type SubscribeReply struct {
	Subscription Subscription `json:"subscription"`
}

// Subscription is one log a session reads, with its cursor. Unread counts
// the messages above the cursor that the session did not send itself.
type Subscription struct {
	Log    LogRef `json:"log"`
	Cursor int64  `json:"cursor"`
	Head   int64  `json:"head"`
	Unread int64  `json:"unread"`
}

// UnsubscribeRequest is the request of unsubscribe.
type UnsubscribeRequest struct {
	Session string `json:"session"`
	Topic   string `json:"topic"`
}

// SessionRequest is the request of subscriptions: it names the caller's
// session and nothing else.
type SessionRequest struct {
	Session string `json:"session"`
}

// SubscriptionsReply is the reply of subscriptions. It includes the inbox
// and the broadcast log.
type SubscriptionsReply struct {
	Subscriptions []Subscription `json:"subscriptions"`
}

// SendRequest is the request of send. Exactly one of Payload and Message is
// set. Payload is a client-built payload text, optionally signed with Sig.
// Message asks the broker to build the payload for the caller; such a
// message is unsigned.
type SendRequest struct {
	Session string       `json:"session"`
	Payload string       `json:"payload,omitempty"`
	Sig     *Sig         `json:"sig,omitempty"`
	Message *SendMessage `json:"message,omitempty"`
}

// SendMessage is the broker-built form of a send. The broker fills in the
// sender, the time, a fresh ID when none is given and the default source
// when Source is empty.
type SendMessage struct {
	Kind   Kind            `json:"kind"`
	To     string          `json:"to"`
	Body   json.RawMessage `json:"body"`
	ID     string          `json:"id,omitempty"`
	Source string          `json:"source,omitempty"`
}

// SendReply is the reply of send: where the message landed.
type SendReply struct {
	ID  string `json:"id"`
	Log LogRef `json:"log"`
	Seq int64  `json:"seq"`
}

// PullRequest is the request of pull. Limit 0 means the default. After
// holds optional floors: for those logs only records above
// max(cursor, floor) are returned, which lets a client page without acking.
type PullRequest struct {
	Session string      `json:"session"`
	Limit   int         `json:"limit,omitempty"`
	After   []PullFloor `json:"after,omitempty"`
}

// PullFloor is one floor of a PullRequest.
type PullFloor struct {
	Log LogRef `json:"log"`
	Seq int64  `json:"seq"`
}

// PullReply is the reply of pull. More says that unread records remain
// beyond the ones returned.
type PullReply struct {
	Messages []Message `json:"messages"`
	More     bool      `json:"more"`
}

// AckRequest is the request of ack.
type AckRequest struct {
	Session string     `json:"session"`
	Acks    []AckEntry `json:"acks"`
}

// AckEntry moves the session's cursor on Log to max(cursor, Seq). Acks are
// cumulative per log.
type AckEntry struct {
	Log LogRef `json:"log"`
	Seq int64  `json:"seq"`
}

// AckReply is the reply of ack: the number of entries applied.
type AckReply struct {
	Acked int `json:"acked"`
}

// MessageGetRequest is the request of message/get. The reply is the Message
// record itself.
type MessageGetRequest struct {
	ID string `json:"id"`
}

// StreamHello is the data of the hello event, the first event of a stream.
// Session is the full peer name.
type StreamHello struct {
	Session          string `json:"session"`
	ProtocolVersion  string `json:"protocol_version"`
	KeepaliveSeconds int    `json:"keepalive_seconds"`
}
