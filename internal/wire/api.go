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
	PathBrowserStart  = "/v2/auth/browser/start"
	PathBrowserFinish = "/v2/auth/browser/finish"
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
	PathWebhookSet    = "/v2/webhook/set"
	PathWebhookShow   = "/v2/webhook/show"
	PathWebhookClear  = "/v2/webhook/clear"
	PathWebhookTest   = "/v2/webhook/test"
)

// PathMCP is the path of the remote MCP endpoint of a broker. It is not part
// of the /v2 API: it speaks JSON-RPC, as the Model Context Protocol asks.
const PathMCP = "/mcp"

// The paths of the OAuth facade of the remote MCP endpoint, which a broker
// serves only when its public URL is set. They are the paths of the broker,
// that is, relative to the public URL. PathPRM is the protected resource
// metadata of PathMCP (RFC 9728) and PathASMetadataPrefix the front of the
// authorization server metadata (RFC 8414), to which the path of the issuer
// is appended; both are well-known paths.
const (
	PathPRMPrefix            = "/.well-known/oauth-protected-resource"
	PathPRM                  = PathPRMPrefix + PathMCP
	PathASMetadataPrefix     = "/.well-known/oauth-authorization-server"
	PathOAuthRegister        = "/oauth/register"
	PathOAuthAuthorize       = "/oauth/authorize"
	PathOAuthAuthorizeGitHub = "/oauth/authorize/github"
	PathOAuthAuthorizeToken  = "/oauth/authorize/token"
	// PathOAuthAuthorizeOIDC is the form that starts the sign-in at the
	// issuer of an OIDC broker, and PathOAuthAuthorizeOIDCGo the page it
	// answers with, which sends the browser to the issuer.
	PathOAuthAuthorizeOIDC   = "/oauth/authorize/oidc"
	PathOAuthAuthorizeOIDCGo = "/oauth/authorize/oidc/go"
	PathOAuthAuthorizeCancel = "/oauth/authorize/cancel"
	PathOAuthAuthorizeWait   = "/oauth/authorize/wait"
	PathOAuthAuthorizeReturn = "/oauth/authorize/return"
	PathOAuthToken           = "/oauth/token"
	PathOAuthRevoke          = "/oauth/revoke"
)

// The paths of the browser login of an OIDC broker, relative to its public
// URL. PathOIDCLogin sends the browser to the issuer, and PathOIDCCallback is
// where the issuer sends it back: the operator registers
// <public URL>/oidc/callback at the issuer. Both sit outside the /v2 rules.
const (
	PathOIDCLogin    = "/oidc/login"
	PathOIDCCallback = "/oidc/callback"
)

// The HTTP names the remote MCP endpoint and the webhook deliveries share.
// HeaderSession carries the session name of a remote MCP request and, on a
// webhook delivery, the peer name of the session it is for. HeaderDelivery
// carries the delivery_id of a webhook delivery. MCPSessionParam
// is the query parameter that names the session when no header does.
// HeaderMCPProtocolVersion is the header a Model Context Protocol client
// sends on every request after initialize. HeaderMCPMethod and
// HeaderMCPName mirror the method and the tool name of a request of the
// 2026-07-28 revision.
const (
	HeaderSession            = "X-Peerbus-Session"
	HeaderDelivery           = "X-Peerbus-Delivery"
	MCPSessionParam          = "session"
	HeaderMCPProtocolVersion = "MCP-Protocol-Version"
	HeaderMCPMethod          = "Mcp-Method"
	HeaderMCPName            = "Mcp-Name"
)

// The values of the HTTP headers the API uses: the media type of every
// request and reply body, the media type of the event stream, and the scheme
// of the Authorization header that carries a login token.
const (
	ContentTypeJSON        = "application/json"
	ContentTypeEventStream = "text/event-stream"
	AuthScheme             = "Bearer"
)

// DefaultMaxMessageBytes is the default limit on the size of a payload.
const DefaultMaxMessageBytes = 262144

// MaxMessageBytesLimit is the largest payload limit a broker can be
// configured with. It keeps BodyLimit, six times the payload limit, far from
// the range of an int, and it is the most a client believes of the limit a
// broker announces.
const MaxMessageBytesLimit = 64 << 20

// BodyLimit returns the limit on an HTTP request body for a broker whose
// payload limit is maxMessage bytes. A payload travels as a JSON string and
// escaping can grow it up to six times (one byte becomes \u00XX), and the
// rest of the request needs some room too.
func BodyLimit(maxMessage int) int { return 6*maxMessage + 65536 }

// MaxPullLimit is the most records one pull returns. A request that asks for
// more gets this many, and More in the reply says that some are left.
const MaxPullLimit = 500

// MaxAckEntryJSON is the most one AckEntry takes in JSON, with the comma that
// follows it in a list: the longest log kind, the longest log name (a topic:
// a direct log is named by a peer name, which is shorter), the longest seq.
// No character a name may hold is escaped by encoding/json.
const MaxAckEntryJSON = len(`{"log":{"kind":"broadcast","name":""},"seq":-9223372036854775808},`) + MaxTopicLen

// MaxAcksJSON is the most the acks of one page take in JSON: one entry per
// record of the largest page. An ack request (or the ack token of a remote
// drain) that acks a page the broker returned is at most this much plus its
// frame, whatever the payload limit.
const MaxAcksJSON = MaxPullLimit * MaxAckEntryJSON

// MinWebhookSecretBytes and MaxWebhookSecretBytes bound the secret of a
// webhook/set request, in bytes. The HMAC key of a standard-format secret
// (whsec_ and base64; the base64 part, decoded) must be at least
// MinWebhookSecretBytes too.
const (
	MinWebhookSecretBytes = 16
	MaxWebhookSecretBytes = 512
)

// ActivePeersWindow is how recently a session must have been seen to be
// listed as a peer by default (`peerbus peers`, the bus_peers tool of every
// adapter and of the remote MCP): a client asks for it with
// SessionListRequest.ActiveWithinSeconds. A session that nobody has used for
// longer is still on the broker until its TTL runs out, and whoever read it in
// a list would write to it and never get an answer.
const ActivePeersWindow = 24 * time.Hour

// DefaultSource is the payload `source` of a message whose sender names
// none: the label the client library stamps, and the one the broker fills in
// when it builds a payload. A receiver must not read anything into it, any
// sender can write any label.
const DefaultSource = "peer-bus"

// The forms of SubscribeRequest.From, next to the empty one: the two words,
// and the prefixes of "seq:<n>" and "session:<name>".
const (
	FromStart         = "start"
	FromEnd           = "end"
	FromSeqPrefix     = "seq:"
	FromSessionPrefix = "session:"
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
	ProtocolVersion   string      `json:"protocol_version"`
	BrokerVersion     string      `json:"broker_version"`
	Auth              InfoAuth    `json:"auth"`
	Limits            InfoLimits  `json:"limits"`
	Signing           InfoSigning `json:"signing"`
	RetentionSeconds  int64       `json:"retention_seconds"`
	SessionTTLSeconds int64       `json:"session_ttl_seconds"`
	KeepaliveSeconds  int         `json:"keepalive_seconds"`
}

// InfoAuth says how a client logs in to this broker.
type InfoAuth struct {
	Provider   string `json:"provider"`
	DeviceFlow bool   `json:"device_flow"`
	// BrowserLogin says the broker offers the browser login (the
	// authorization code flow of an OIDC provider). It is false for every
	// other provider.
	BrowserLogin bool `json:"browser_login"`
}

// InfoLimits are the broker's limits on a send. RateLimit is the number of
// messages per session per log in a window of RateWindowSeconds; 0 means no
// limit.
type InfoLimits struct {
	MaxMessageBytes   int   `json:"max_message_bytes"`
	RateLimit         int   `json:"rate_limit"`
	RateWindowSeconds int64 `json:"rate_window_seconds"`
}

// InfoSigning says which signature algorithms this broker takes and whether it
// refuses a post without a broker-verified SSH signature. It names no key
// server: a client takes nothing from it but RequireSigned.
type InfoSigning struct {
	Algorithms    []string `json:"algorithms"`
	RequireSigned bool     `json:"require_signed"`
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

// BrowserStartRequest is the request of auth/browser/start. RedirectURI is
// the loopback address the client listens on, State its own state and
// CodeChallenge the S256 challenge of the verifier it keeps.
type BrowserStartRequest struct {
	RedirectURI         string `json:"redirect_uri"`
	State               string `json:"state"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
}

// BrowserStartReply is the reply of auth/browser/start. The user opens URL in
// a browser, and the client finishes the login (auth/browser/finish) with the
// one-time code the loopback redirect brings, within ExpiresIn seconds.
type BrowserStartReply struct {
	Handle    string `json:"handle"`
	URL       string `json:"url"`
	ExpiresIn int    `json:"expires_in"`
}

// BrowserFinishRequest is the request of auth/browser/finish. The reply has
// the shape of DevicePollReply.
type BrowserFinishRequest struct {
	Handle       string `json:"handle"`
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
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
// name without the login. Attached says whether a push sink follows it, an
// event stream or an active webhook; Sink names which (SinkStream or
// SinkWebhook), and is empty when the session has none.
type SessionInfo struct {
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Attached   bool      `json:"attached"`
	Sink       string    `json:"sink,omitempty"`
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
	Sink       string    `json:"sink,omitempty"`
	LastSeenAt time.Time `json:"last_seen_at"`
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

// SessionRequest is the request of session/delete and of subscriptions: it
// names the caller's session and nothing else.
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

// The push sinks of a session, as SessionInfo.Sink and PeerInfo.Sink name
// them. A session has at most one.
const (
	SinkStream  = "stream"
	SinkWebhook = "webhook"
)

// WebhookSetRequest is the request of webhook/set. Session is the caller's
// own session. Secret signs every delivery; it is never returned. Format is
// "github" (the default) or "standard"; Header, Prefix and Encoding shape the
// signature of the github format and are refused for the standard one. A
// standard-format secret is "whsec_" and base64.
type WebhookSetRequest struct {
	Session  string `json:"session"`
	URL      string `json:"url"`
	Secret   string `json:"secret"`
	Format   string `json:"format,omitempty"`
	Header   string `json:"header,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

// The states of a webhook, as WebhookInfo.State reports them.
const (
	// WebhookStateActive: deliveries are going out.
	WebhookStateActive = "active"
	// WebhookStateFailing: the latest deliveries failed; the broker keeps
	// trying.
	WebhookStateFailing = "failing"
	// WebhookStateDisabled: the broker stopped delivering; set the webhook
	// again.
	WebhookStateDisabled = "disabled"
	// WebhookStateInactive: the webhook is not disabled but this broker
	// cannot run it now; InactiveReason says why.
	WebhookStateInactive = "inactive"
)

// The reasons a webhook that is not disabled is inactive.
const (
	// InactiveWebhooksOff: the broker has no allowlist or no key.
	InactiveWebhooksOff = "webhooks_off"
	// InactiveKey: the broker's key cannot open the stored webhook.
	InactiveKey = "key"
	// InactiveDestination: the current allowlist refuses the URL.
	InactiveDestination = "destination"
	// InactiveOAuthOff: the webhook was set through a token of the OAuth
	// facade, which is off on this broker now.
	InactiveOAuthOff = "oauth_off"
	// InactiveOtherIssuer: the webhook's owner was admitted by another OIDC
	// issuer than the one this broker runs now. Nothing is disabled: running
	// the first issuer again brings the webhook back.
	InactiveOtherIssuer = "other_issuer"
)

// WebhookInfo describes the webhook of a session. URL is shortened: its query
// is replaced by "?…" and its path is cut after two segments, because the
// token of a receiver often sits in it. The secret is never shown.
type WebhookInfo struct {
	URL            string     `json:"url"`
	Format         string     `json:"format"`
	Header         string     `json:"header,omitempty"`
	Prefix         string     `json:"prefix,omitempty"`
	Encoding       string     `json:"encoding,omitempty"`
	State          string     `json:"state"`
	InactiveReason string     `json:"inactive_reason,omitempty"`
	Failures       int        `json:"failures"`
	LastOKAt       *time.Time `json:"last_ok_at"`
	LastError      string     `json:"last_error,omitempty"`
	DisabledAt     *time.Time `json:"disabled_at"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
}

// WebhookReply is the reply of webhook/set and webhook/show.
type WebhookReply struct {
	Webhook WebhookInfo `json:"webhook"`
}

// WebhookTestReply is the reply of webhook/test: the HTTP status the receiver
// answered, or 0 with the classified Error when no answer came. Error is empty
// for a 2xx.
type WebhookTestReply struct {
	Status int    `json:"status"`
	Error  string `json:"error,omitempty"`
}
