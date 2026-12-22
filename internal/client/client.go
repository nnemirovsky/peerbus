// Package client is the typed client of the broker API: one method per
// operation of internal/wire, and the reader of the event stream.
//
// Every request-response call runs under a timeout that comes from its
// context, never from http.Client.Timeout, so one http.Client can carry both
// the short calls and a stream that stays open for hours.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// DefaultCallTimeout is how long a request-response call may take when
	// Client.CallTimeout is not set.
	DefaultCallTimeout = 30 * time.Second
	// maxReplyBytes is the size a reply may have without the client asking
	// how large a reply of this broker can be. It is far above every reply
	// of a broker with the default limits: a page of records is at most
	// 1 MiB of payload bytes, and escaping can grow that several times. A
	// reply above it is still read when the broker is configured for
	// messages that large: see replyLimit.
	maxReplyBytes = 64 << 20
	// maxErrorBytes bounds how much of a failed reply is read.
	maxErrorBytes = 64 << 10
)

// Client talks to one broker. The zero value of CallTimeout and HTTP are
// fine: a call takes at most DefaultCallTimeout and the client uses a plain
// http.Client with the default transport.
//
// A Client that builds its own http.Transport keeps its IdleConnTimeout at
// or below Go's default of 90 s: the broker closes a connection that was idle
// for 2 minutes, and the client must be the one that closes first.
type Client struct {
	// BaseURL is the broker's address, "http://host:port" or
	// "https://host". A path prefix is kept.
	BaseURL string
	// Token is the bearer token of the login. It is sent with every call
	// except the five that take none (Info, DeviceStart, DevicePoll,
	// BrowserStart, BrowserFinish): those
	// go out without it even when it is set, so asking an address who it
	// is never hands that address a token.
	Token string
	// HTTP is the HTTP client. Nil means a client with the default
	// transport. It must have no Timeout, or it would cut a stream off.
	HTTP *http.Client
	// CallTimeout bounds one request-response call. Zero means
	// DefaultCallTimeout. It does not apply to a stream.
	CallTimeout time.Duration
	// StreamIdle overrides the idle watchdog of a stream, which otherwise
	// is three keep-alive intervals and 60 s before the hello event. It
	// exists for tests.
	StreamIdle time.Duration
	// replyBytes overrides maxReplyBytes. It exists for tests, which cannot
	// send a reply of 64 MiB to get past it.
	replyBytes int
}

// New returns a Client for the broker at baseURL with the given token.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: baseURL, Token: token}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) callTimeout() time.Duration {
	if c.CallTimeout > 0 {
		return c.CallTimeout
	}
	return DefaultCallTimeout
}

// endpoint returns the full URL of an API path, or an error for a BaseURL
// that is not an http or https address.
func (c *Client) endpoint(path string) (string, error) {
	target, err := Endpoint(c.BaseURL, path)
	if err != nil {
		return "", fmt.Errorf("client: %w", err)
	}
	return target, nil
}

// Endpoint returns the URL of path under the broker address base: base must
// be an http or https URL with a host, its query and fragment are dropped
// and path goes after its own path, less any trailing slash. Every client
// surface that names a broker URL builds it here, so an address that works
// for one works the same for all.
func Endpoint(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", errors.New("the broker address is not a URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("the broker address %q must start with http:// or https://", base)
	}
	if u.Host == "" {
		return "", fmt.Errorf("the broker address %q has no host", base)
	}
	u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = "", "", "", false
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

// redact removes the token from a message, so that an error string never
// carries it, whatever a server or a transport echoes back.
func (c *Client) redact(s string) string {
	if c.Token == "" {
		return s
	}
	return strings.ReplaceAll(s, c.Token, "[token]")
}

// transportError wraps a failure to reach the broker. Its text is scrubbed
// of the token; the cause stays reachable through errors.Is and errors.As
// for the context errors.
type transportError struct {
	msg   string
	cause error
}

func (e *transportError) Error() string { return e.msg }

func (e *transportError) Unwrap() error { return e.cause }

func (c *Client) transportError(op string, err error) error {
	var cause error
	if errors.Is(err, context.Canceled) {
		cause = context.Canceled
	} else if errors.Is(err, context.DeadlineExceeded) {
		cause = context.DeadlineExceeded
	}
	return &transportError{msg: c.redact(fmt.Sprintf("client: %s: %v", op, err)), cause: cause}
}

// call posts req as JSON to path, with the token, and returns the reply
// decoded as a Resp.
func call[Resp any](ctx context.Context, c *Client, path string, req any) (Resp, error) {
	var reply Resp
	err := c.post(ctx, path, req, &reply, true)
	return reply, err
}

// callOpen is call for an operation that takes no token: none is sent.
func callOpen[Resp any](ctx context.Context, c *Client, path string, req any) (Resp, error) {
	var reply Resp
	err := c.post(ctx, path, req, &reply, false)
	return reply, err
}

// post posts req as JSON to path and decodes the reply into out, which may be
// nil for a reply that carries nothing. The token is sent only when auth is
// set.
func (c *Client) post(ctx context.Context, path string, req, out any, auth bool) error {
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("client: encode the request: %w", err)
	}
	return c.do(ctx, http.MethodPost, path, body, out, auth)
}

// do runs one request under the call timeout and decodes the reply. The
// token is sent only when auth is set.
func (c *Client) do(ctx context.Context, method, path string, body []byte, out any, auth bool) error {
	target, err := c.endpoint(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, c.callTimeout())
	defer cancel()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return fmt.Errorf("client: build the request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", wire.ContentTypeJSON)
	}
	req.Header.Set("Accept", wire.ContentTypeJSON)
	if auth && c.Token != "" {
		req.Header.Set("Authorization", wire.AuthScheme+" "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return c.transportError(method+" "+path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return c.replyError(resp)
	}
	data, err := c.readReply(ctx, path, resp)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &wire.Error{
			Status:  resp.StatusCode,
			Code:    wire.CodeInternal,
			Message: c.redact(fmt.Sprintf("the reply of %s is not the expected JSON: %v", path, err)),
		}
	}
	return nil
}

// readReply reads the body of a successful reply, as much of it as a reply of
// this broker can be.
//
// Nearly every reply is far below maxReplyBytes and is read without another
// thought. One that is larger can be right: a record comes alone when it is
// larger than a page, and a broker can be configured for payloads of up to
// 64 MiB, which grow when they travel as a JSON string. So before the client
// gives such a reply up it asks the broker for its payload limit (info) and
// reads on, up to what one record of that broker can take: the bound the
// reader of the event stream uses (eventLimit). A fixed bound would refuse a
// message the broker accepted, on every pull, for ever, with everything
// behind it in the log.
func (c *Client) readReply(ctx context.Context, path string, resp *http.Response) ([]byte, error) {
	limit := maxReplyBytes
	if c.replyBytes > 0 {
		limit = c.replyBytes
	}
	read := func(room int) ([]byte, error) {
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(room)+1))
		if err != nil {
			return nil, c.transportError("read the reply of "+path, err)
		}
		return data, nil
	}
	data, err := read(limit)
	if err != nil || len(data) <= limit {
		return data, err
	}
	tooLarge := func(detail string) error {
		return &wire.Error{
			Status:  resp.StatusCode,
			Code:    wire.CodeInternal,
			Message: fmt.Sprintf("the reply of %s is too large: more than %d bytes%s", path, limit, detail),
		}
	}
	if path == wire.PathInfo {
		// The one reply that cannot hold a record, and the one that is asked
		// for here.
		return nil, tooLarge("")
	}
	info, err := c.Info(ctx)
	if err != nil {
		return nil, tooLarge(c.redact(fmt.Sprintf(", and the broker did not say how large its messages can be: %v", err)))
	}
	larger := eventLimit(info.Limits.MaxMessageBytes)
	if larger <= limit {
		return nil, tooLarge(", which is more than a message of this broker can take")
	}
	limit = larger
	rest, err := read(limit - len(data))
	if err != nil {
		return nil, err
	}
	if data = append(data, rest...); len(data) > limit {
		return nil, tooLarge(", which is more than a message of this broker can take")
	}
	return data, nil
}

// replyError turns a non-2xx reply into a *wire.Error: the broker's own
// error when the body is one, and an internal error that carries the status
// for anything else (an HTML page from a proxy, an empty body).
func (c *Client) replyError(resp *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
	var reply wire.ErrorReply
	if isJSON(resp.Header.Get("Content-Type")) && json.Unmarshal(data, &reply) == nil && reply.Error != nil && reply.Error.Code != "" {
		e := *reply.Error
		e.Status = resp.StatusCode
		e.Message = c.redact(e.Message)
		return &e
	}
	kind := "no content type"
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		kind = ct
	}
	return &wire.Error{
		Status:  resp.StatusCode,
		Code:    wire.CodeInternal,
		Message: fmt.Sprintf("unexpected reply from the broker: HTTP %d (%s)", resp.StatusCode, kind),
	}
}

func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && (mt == wire.ContentTypeJSON || strings.HasSuffix(mt, "+json"))
}

// Info reads GET /v2/info. It needs no token and sends none.
func (c *Client) Info(ctx context.Context) (wire.InfoReply, error) {
	var reply wire.InfoReply
	err := c.do(ctx, http.MethodGet, wire.PathInfo, nil, &reply, false)
	return reply, err
}

// DeviceStart begins a device-flow login on a broker that runs the GitHub
// provider. It needs no token and sends none.
func (c *Client) DeviceStart(ctx context.Context) (wire.DeviceStartReply, error) {
	return callOpen[wire.DeviceStartReply](ctx, c, wire.PathDeviceStart, wire.Empty{})
}

// DevicePoll asks whether the login with this handle was approved. It needs
// no token and sends none.
func (c *Client) DevicePoll(ctx context.Context, req wire.DevicePollRequest) (wire.DevicePollReply, error) {
	return callOpen[wire.DevicePollReply](ctx, c, wire.PathDevicePoll, req)
}

// BrowserStart begins a browser login on a broker that runs the OIDC
// provider. It needs no token and sends none.
func (c *Client) BrowserStart(ctx context.Context, req wire.BrowserStartRequest) (wire.BrowserStartReply, error) {
	return callOpen[wire.BrowserStartReply](ctx, c, wire.PathBrowserStart, req)
}

// BrowserFinish completes a browser login with the one-time code of its
// loopback redirect and the verifier of its challenge. It needs no token and
// sends none.
func (c *Client) BrowserFinish(ctx context.Context, req wire.BrowserFinishRequest) (wire.DevicePollReply, error) {
	return callOpen[wire.DevicePollReply](ctx, c, wire.PathBrowserFinish, req)
}

// WhoAmI returns the identity and token the broker sees.
func (c *Client) WhoAmI(ctx context.Context) (wire.WhoAmIReply, error) {
	return call[wire.WhoAmIReply](ctx, c, wire.PathWhoAmI, wire.Empty{})
}

// BrokerLogin asks the broker who the caller is and returns that login in
// lower case: the login a client works as, whatever its own files say. stored
// is the login the client has on record for the token, or empty; differs
// reports that it names another login than the broker does.
func (c *Client) BrokerLogin(ctx context.Context, stored string) (login string, differs bool, err error) {
	who, err := c.WhoAmI(ctx)
	if err != nil {
		return "", false, err
	}
	login = wire.NormalizeLogin(who.Login)
	stored = wire.NormalizeLogin(stored)
	return login, stored != "" && stored != login, nil
}

// Logout revokes the presented token.
func (c *Client) Logout(ctx context.Context) error {
	return c.post(ctx, wire.PathLogout, wire.Empty{}, nil, true)
}

// SessionEnsure creates the caller's session when it is absent and touches
// it.
func (c *Client) SessionEnsure(ctx context.Context, req wire.SessionEnsureRequest) (wire.SessionEnsureReply, error) {
	return call[wire.SessionEnsureReply](ctx, c, wire.PathSessionEnsure, req)
}

// SessionList returns every identity's sessions.
func (c *Client) SessionList(ctx context.Context, req wire.SessionListRequest) (wire.SessionListReply, error) {
	return call[wire.SessionListReply](ctx, c, wire.PathSessionList, req)
}

// SessionDelete deletes one of the caller's sessions.
func (c *Client) SessionDelete(ctx context.Context, req wire.SessionRequest) error {
	return c.post(ctx, wire.PathSessionDelete, req, nil, true)
}

// TopicEnsure creates a topic when it is absent.
func (c *Client) TopicEnsure(ctx context.Context, req wire.TopicRequest) (wire.TopicEnsureReply, error) {
	return call[wire.TopicEnsureReply](ctx, c, wire.PathTopicEnsure, req)
}

// TopicList lists the topics, optionally under a prefix.
func (c *Client) TopicList(ctx context.Context, req wire.TopicListRequest) (wire.TopicListReply, error) {
	return call[wire.TopicListReply](ctx, c, wire.PathTopicList, req)
}

// TopicInfo describes one topic.
func (c *Client) TopicInfo(ctx context.Context, req wire.TopicRequest) (wire.TopicInfoReply, error) {
	return call[wire.TopicInfoReply](ctx, c, wire.PathTopicInfo, req)
}

// Subscribe subscribes a session to a topic, creating the topic when it is
// absent.
func (c *Client) Subscribe(ctx context.Context, req wire.SubscribeRequest) (wire.SubscribeReply, error) {
	return call[wire.SubscribeReply](ctx, c, wire.PathSubscribe, req)
}

// Unsubscribe removes a session's subscription to a topic.
func (c *Client) Unsubscribe(ctx context.Context, req wire.UnsubscribeRequest) error {
	return c.post(ctx, wire.PathUnsubscribe, req, nil, true)
}

// Subscriptions lists the logs a session reads, with cursors and unread
// counts.
func (c *Client) Subscriptions(ctx context.Context, req wire.SessionRequest) (wire.SubscriptionsReply, error) {
	return call[wire.SubscriptionsReply](ctx, c, wire.PathSubscriptions, req)
}

// WebhookSet registers the webhook of a session of the caller, replacing any
// it has.
func (c *Client) WebhookSet(ctx context.Context, req wire.WebhookSetRequest) (wire.WebhookReply, error) {
	return call[wire.WebhookReply](ctx, c, wire.PathWebhookSet, req)
}

// WebhookShow returns the webhook of a session of the caller, without its
// secret.
func (c *Client) WebhookShow(ctx context.Context, req wire.SessionRequest) (wire.WebhookReply, error) {
	return call[wire.WebhookReply](ctx, c, wire.PathWebhookShow, req)
}

// WebhookClear removes the webhook of a session of the caller.
func (c *Client) WebhookClear(ctx context.Context, req wire.SessionRequest) error {
	return c.post(ctx, wire.PathWebhookClear, req, nil, true)
}

// WebhookTest asks the broker to POST one test delivery to the webhook of a
// session of the caller.
func (c *Client) WebhookTest(ctx context.Context, req wire.SessionRequest) (wire.WebhookTestReply, error) {
	return call[wire.WebhookTestReply](ctx, c, wire.PathWebhookTest, req)
}

// Send posts a message.
func (c *Client) Send(ctx context.Context, req wire.SendRequest) (wire.SendReply, error) {
	return call[wire.SendReply](ctx, c, wire.PathSend, req)
}

// Pull returns one page of the session's unread records. It never advances
// a cursor.
//
// A page can hold fewer records than the requested limit while More is
// true: the broker also ends a page on a byte budget. A caller therefore
// loops until More is false, acking or raising the After floors between
// calls, and never stops because a page came back short.
func (c *Client) Pull(ctx context.Context, req wire.PullRequest) (wire.PullReply, error) {
	return call[wire.PullReply](ctx, c, wire.PathPull, req)
}

// Ack moves the session's cursors. Acks are cumulative per log.
func (c *Client) Ack(ctx context.Context, req wire.AckRequest) (wire.AckReply, error) {
	return call[wire.AckReply](ctx, c, wire.PathAck, req)
}

// MessageGet returns one message by id.
func (c *Client) MessageGet(ctx context.Context, req wire.MessageGetRequest) (wire.Message, error) {
	return call[wire.Message](ctx, c, wire.PathMessageGet, req)
}
