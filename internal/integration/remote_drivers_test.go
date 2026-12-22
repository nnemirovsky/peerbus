package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/oauth"
	"github.com/nnemirovsky/peerbus/internal/oauthtest"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The two surfaces the broker itself serves: a session's webhook and the
// remote MCP. Neither has keys of its own, so each shows the broker's check of
// a signature (Received.Check) in place of a tier. The webhook only receives;
// the remote MCP also sends, unsigned.

// ---- webhook receiver --------------------------------------------------------

// The secrets the receivers register, built so that no 32-character literal
// stands in the source.
var (
	hookSecretGitHub   = strings.Repeat("g", 20) + "-hook-secret"
	hookSecretStandard = "whsec_" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 24))
)

// hookAttempt is one request a hookReceiver got.
type hookAttempt struct {
	header http.Header
	body   []byte
	// sigErr is why the signature did not verify; nil when it did.
	sigErr error
	// status is what the receiver answered.
	status int
	// deliveryID and kind are read from the body of a delivery that verified.
	deliveryID string
	kind       string
	messageID  string
}

// hookReceiver is a webhook endpoint of a test. It verifies the signature of
// every request with its own code (not the broker's), the way a receiver
// does, and answers 401 to one that does not verify.
type hookReceiver struct {
	srv    *httptest.Server
	format string
	secret string

	mu       sync.Mutex
	status   int
	attempts []hookAttempt
	accepted []Received
}

// newHookReceiver starts a receiver for the format ("github" or "standard");
// it stops with the test.
func newHookReceiver(t testing.TB, format string) *hookReceiver {
	t.Helper()
	h := &hookReceiver{format: format, status: http.StatusOK, secret: hookSecretGitHub}
	if format == webhook.FormatStandard {
		h.secret = hookSecretStandard
	}
	h.srv = httptest.NewServer(http.HandlerFunc(h.handle))
	t.Cleanup(h.srv.Close)
	return h
}

// URL is the address the webhook is registered with.
func (h *hookReceiver) URL() string { return h.srv.URL + "/hook" }

// setStatus makes the receiver answer status to every verified delivery.
func (h *hookReceiver) setStatus(status int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = status
}

// verify checks the signature of a request the way the documentation tells a
// receiver to.
func (h *hookReceiver) verify(header http.Header, body []byte) error {
	if h.format == webhook.FormatStandard {
		return verifyStandard(h.secret, header, body)
	}
	return verifyGitHub(h.secret, header, body)
}

// verifyGitHub checks the default github format: the header
// X-Peerbus-Signature holds "sha256=" and the hex HMAC-SHA256 of the body.
func verifyGitHub(secret string, header http.Header, body []byte) error {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	got := header.Get("X-Peerbus-Signature")
	if !hmac.Equal([]byte(got), []byte(want)) {
		return errors.New("signature does not match the body")
	}
	return nil
}

// verifyStandard checks the Standard Webhooks format: the HMAC-SHA256 of
// "<id>.<timestamp>.<body>" under the base64 part of a whsec_ secret, in a
// "v1,<base64>" entry of webhook-signature.
func verifyStandard(secret string, header http.Header, body []byte) error {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		return fmt.Errorf("test secret: %w", err)
	}
	id, ts := header.Get("webhook-id"), header.Get("webhook-timestamp")
	if id == "" || strings.Contains(id, ".") {
		return errors.New("webhook-id missing or holds a dot")
	}
	if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		return errors.New("webhook-timestamp is no number")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + ts + "."))
	mac.Write(body)
	want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	for entry := range strings.FieldsSeq(header.Get("webhook-signature")) {
		if hmac.Equal([]byte(entry), []byte(want)) {
			return nil
		}
	}
	return errors.New("no signature of webhook-signature matches")
}

// delivery is the body of a message delivery.
type delivery struct {
	Type        string            `json:"type"`
	DeliveryID  string            `json:"delivery_id"`
	Session     string            `json:"session"`
	Message     wire.Message      `json:"message"`
	BrokerCheck map[string]string `json:"broker_check"`
	Text        string            `json:"text"`
}

func (h *hookReceiver) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	a := hookAttempt{header: r.Header.Clone(), body: body, sigErr: h.verify(r.Header, body)}
	var d delivery
	if a.sigErr == nil {
		if err := json.Unmarshal(body, &d); err != nil {
			a.sigErr = fmt.Errorf("body is no delivery: %w", err)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case a.sigErr != nil:
		a.status = http.StatusUnauthorized
	default:
		a.status = h.status
		a.deliveryID, a.kind, a.messageID = d.DeliveryID, d.Type, d.Message.ID
	}
	h.attempts = append(h.attempts, a)
	w.WriteHeader(a.status)
	if a.sigErr == nil && d.Type == "message" && a.status/100 == 2 {
		h.accepted = append(h.accepted, brokerReceived(d.Message, d.BrokerCheck, d.Text))
	}
}

// take returns the messages a delivery brought that the receiver accepted
// (answered with a 2xx), once.
func (h *hookReceiver) take() []Received {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.accepted
	h.accepted = nil
	return out
}

// log returns every request received so far.
func (h *hookReceiver) log() []hookAttempt {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]hookAttempt(nil), h.attempts...)
}

// messageDeliveries returns the verified message deliveries so far, accepted
// or not, in order.
func (h *hookReceiver) messageDeliveries() []hookAttempt {
	var out []hookAttempt
	for _, a := range h.log() {
		if a.sigErr == nil && a.kind == "message" {
			out = append(out, a)
		}
	}
	return out
}

// brokerReceived converts a message with the broker's check, as a webhook
// delivery or a remote MCP drain carries it.
func brokerReceived(m wire.Message, check map[string]string, text string) Received {
	r := Received{
		ID: m.ID, Kind: string(m.Log.Kind), Framed: text,
		Check: check[framing.BrokerCheckSig], KeyFP: check[framing.BrokerCheckKeyFP],
	}
	if p, err := wire.ParsePayload([]byte(m.Payload)); err == nil {
		r.From = p.From
	}
	if m.Log.Kind == wire.KindTopic {
		r.Topic = m.Log.Name
	}
	return r
}

// ---- webhook driver ---------------------------------------------------------------

// webhookDriver is a session whose webhook points at a hookReceiver. It
// receives and does nothing else.
type webhookDriver struct {
	t   testing.TB
	b   *brokertest.Broker
	c   *client.Client
	cfg driverConfig
	rcv *hookReceiver
}

// hookFactory is the webhook surface with the signature format.
func hookFactory(name, format string) factory {
	return factory{name: name, start: func(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
		return startWebhook(t, b, cfg, format)
	}}
}

var webhookFactory = hookFactory("webhook", webhook.FormatGitHub)

func startWebhook(t testing.TB, b *brokertest.Broker, cfg driverConfig, format string) *webhookDriver {
	t.Helper()
	c := client.New(cfg.baseURL(b), b.Token(cfg.login))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: cfg.session}); err != nil {
		t.Fatalf("ensure the session %s: %v", cfg.self(), err)
	}
	d := &webhookDriver{t: t, b: b, c: c, cfg: cfg, rcv: newHookReceiver(t, format)}
	d.register()
	return d
}

// register sets the webhook of the session to the receiver.
func (d *webhookDriver) register() {
	d.t.Helper()
	req := wire.WebhookSetRequest{Session: d.cfg.session, URL: d.rcv.URL(), Secret: d.rcv.secret, Format: d.rcv.format}
	if _, err := d.c.WebhookSet(context.Background(), req); err != nil {
		d.t.Fatalf("set the webhook of %s: %v", d.cfg.self(), err)
	}
}

func (d *webhookDriver) Name() string { return "webhook" }
func (d *webhookDriver) Self() string { return d.cfg.self() }

var errReceiveOnly = errors.New("the webhook surface only receives")

func (d *webhookDriver) Post(string, any) error   { return errReceiveOnly }
func (d *webhookDriver) Direct(string, any) error { return errReceiveOnly }
func (d *webhookDriver) Broadcast(any) error      { return errReceiveOnly }

func (d *webhookDriver) Subscribe(topic, from string) error {
	_, err := d.c.Subscribe(context.Background(), wire.SubscribeRequest{Session: d.cfg.session, Topic: topic, From: from})
	return err
}

// Receive waits until the broker has nothing unread for the session: the
// receiver records a delivery before it answers, and the broker acks only on
// that answer. It returns what the receiver accepted.
func (d *webhookDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	d.b.WaitDrained(d.cfg.login, d.cfg.session)
	return d.rcv.take()
}

// ---- remote mcp driver -----------------------------------------------------------------

// The revision a classic client asks for, and the one of the stateless shape.
const (
	mcpClassicVersion   = "2025-11-25"
	mcpStatelessVersion = "2026-07-28"
)

// mcpDriver is a session on the remote MCP of the broker, over HTTP with the
// bearer token, or with the access token of an OAuth sign-in (oc is set). It
// sends unsigned messages and receives through the stateless bus_drain,
// passing the ack of the last page with the next drain.
type mcpDriver struct {
	t         testing.TB
	b         *brokertest.Broker
	cfg       driverConfig
	name      string
	token     string
	stateless bool
	// oc holds the facade tokens of an OAuth driver; the driver refreshes them
	// on a 401 invalid_token before it retries, as a host does.
	oc *oauthtest.Client

	nextID int
	ack    string
}

// mcpFactory is the remote MCP in the classic shape (initialize) or the
// stateless one (per-request _meta), with the login token or, when facade is
// set, with the tokens of an OAuth sign-in (the broker must run with
// WithOAuth: see facadeFor).
func mcpFactory(name string, stateless, facade bool) factory {
	return factory{name: name, start: func(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
		return startMCP(t, b, cfg, name, stateless, facade)
	}}
}

var (
	mcpClassicFactory        = mcpFactory("mcp", false, false)
	mcpStatelessFactory      = mcpFactory("mcp-stateless", true, false)
	mcpOAuthClassicFactory   = mcpFactory("mcp-oauth", false, true)
	mcpOAuthStatelessFactory = mcpFactory("mcp-oauth-stateless", true, true)
	remoteFactories          = []factory{mcpClassicFactory, mcpStatelessFactory, mcpOAuthClassicFactory, mcpOAuthStatelessFactory}
)

// usesFacade reports whether f signs in through the OAuth facade, which the
// broker of its row must run (facadeFor).
func usesFacade(f factory) bool {
	return f.name == mcpOAuthClassicFactory.name || f.name == mcpOAuthStatelessFactory.name
}

// isRemote reports whether f is a surface of the remote MCP, whatever its
// shape and its way to sign in.
func isRemote(f factory) bool {
	return slices.ContainsFunc(remoteFactories, func(r factory) bool { return r.name == f.name })
}

// remoteSendsUnsigned reports whether f sends only unsigned messages: every
// remote MCP builds the payload on the broker, which holds no key of the
// caller.
func remoteSendsUnsigned(f factory) bool { return isRemote(f) }

// brokerChecked reports whether f shows the broker's check of a signature in
// place of a tier: the surfaces the broker itself serves.
func brokerChecked(f factory) bool { return isRemote(f) || f.name == webhookFactory.name }

// signInOAuth signs the driver's login in on the facade by pasting its login
// token, with PKCE, and keeps the tokens in d.oc.
func (d *mcpDriver) signInOAuth() {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	oc := oauthtest.New(nil)
	oc.MCPHeader.Set(wire.HeaderSession, d.cfg.session)
	if _, err := oc.Discover(ctx, d.b.URL()+wire.PathMCP); err != nil {
		d.t.Fatalf("discover the facade of %s: %v", d.cfg.self(), err)
	}
	if _, err := oc.Register(ctx, oauthtest.RegisterOptions{Name: "Parity Host"}); err != nil {
		d.t.Fatalf("register the oauth client of %s: %v", d.cfg.self(), err)
	}
	a, err := oc.Authorize(ctx, oauthtest.Paste(d.b.Token(d.cfg.login)))
	if err != nil || a.Code == "" {
		d.t.Fatalf("authorize %s: %v %+v", d.cfg.self(), err, a)
	}
	if _, err := oc.Exchange(ctx, a, oauthtest.ExchangeOptions{}); err != nil {
		d.t.Fatalf("exchange the code of %s: %v", d.cfg.self(), err)
	}
	d.oc = oc
}

// refreshOAuth refreshes the facade tokens and reports whether it worked.
func (d *mcpDriver) refreshOAuth() bool {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	_, err := d.oc.Refresh(ctx, d.oc.Tokens().RefreshToken, oauthtest.RefreshOptions{})
	return err == nil
}

func startMCP(t testing.TB, b *brokertest.Broker, cfg driverConfig, name string, stateless, facade bool) *mcpDriver {
	t.Helper()
	d := &mcpDriver{t: t, b: b, cfg: cfg, name: name, token: b.Token(cfg.login), stateless: stateless}
	if facade {
		d.signInOAuth()
	}
	if !stateless {
		if _, err := d.post("initialize", map[string]any{
			"protocolVersion": mcpClassicVersion,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "parity", "version": "1"},
		}, ""); err != nil {
			t.Fatalf("initialize the remote mcp: %v", err)
		}
		d.notifyInitialized()
	}
	// the first call that needs the session makes it
	if _, _, err := d.call("bus_peers", map[string]any{}); err != nil {
		t.Fatalf("connect %s to the remote mcp: %v", cfg.self(), err)
	}
	return d
}

func (d *mcpDriver) Name() string { return d.name }

func (d *mcpDriver) Self() string { return d.cfg.self() }

// request sends one JSON-RPC message and returns the status and body.
func (d *mcpDriver) request(msg map[string]any, method, name string) (int, []byte, error) {
	raw, err := json.Marshal(msg)
	if err != nil {
		return 0, nil, err
	}
	status, header, body, err := d.send(raw, method, name)
	if err == nil && d.oc != nil && status == http.StatusUnauthorized &&
		strings.Contains(header.Get("WWW-Authenticate"), `error="`+oauth.CodeInvalidToken+`"`) && d.refreshOAuth() {
		status, _, body, err = d.send(raw, method, name)
	}
	return status, body, err
}

// bearer is the token the next request carries.
func (d *mcpDriver) bearer() string {
	if d.oc != nil {
		return d.oc.Tokens().AccessToken
	}
	return d.token
}

// send posts one encoded JSON-RPC message once.
func (d *mcpDriver) send(raw []byte, method, name string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.b.URL()+wire.PathMCP, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+d.bearer())
	req.Header.Set(wire.HeaderSession, d.cfg.session)
	if d.stateless {
		req.Header.Set(wire.HeaderMCPProtocolVersion, mcpStatelessVersion)
		req.Header.Set(wire.HeaderMCPMethod, method)
		if name != "" {
			req.Header.Set(wire.HeaderMCPName, name)
		}
	} else if method != "initialize" {
		req.Header.Set(wire.HeaderMCPProtocolVersion, mcpClassicVersion)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body, err
}

// post sends a request and returns the result of its JSON-RPC response. A
// status other than 200 and a JSON-RPC error are errors that carry what the
// broker said.
func (d *mcpDriver) post(method string, params map[string]any, name string) (json.RawMessage, error) {
	d.nextID++
	if d.stateless {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    mcpStatelessVersion,
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "parity", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
	}
	status, body, err := d.request(map[string]any{"jsonrpc": "2.0", "id": d.nextID, "method": method, "params": params}, method, name)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("remote mcp %s: status %d: %s", method, status, strings.TrimSpace(string(body)))
	}
	var rpc struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil {
		return nil, fmt.Errorf("remote mcp %s: %w: %s", method, err, body)
	}
	if rpc.Error != nil {
		return nil, fmt.Errorf("remote mcp %s: error %d: %s", method, rpc.Error.Code, rpc.Error.Message)
	}
	return rpc.Result, nil
}

// notifyInitialized sends notifications/initialized, which gets 202.
func (d *mcpDriver) notifyInitialized() {
	d.t.Helper()
	status, body, err := d.request(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, "notifications/initialized", "")
	if err != nil || status != http.StatusAccepted {
		d.t.Fatalf("notifications/initialized: status %d, %v: %s", status, err, body)
	}
}

// call calls a tool and returns its structured result and text. A tool
// error (isError) is an error whose text is what the tool said.
func (d *mcpDriver) call(name string, args any) (structured json.RawMessage, text string, err error) {
	result, err := d.post("tools/call", map[string]any{"name": name, "arguments": args}, name)
	if err != nil {
		return nil, "", err
	}
	var res struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	if err := json.Unmarshal(result, &res); err != nil {
		return nil, "", fmt.Errorf("tool result of %s: %w", name, err)
	}
	if len(res.Content) > 0 {
		text = res.Content[0].Text
	}
	if res.IsError {
		return nil, text, errors.New(text)
	}
	return res.Structured, text, nil
}

func (d *mcpDriver) tool(name string, args any) error {
	_, _, err := d.call(name, args)
	return err
}

func (d *mcpDriver) Post(topic string, body any) error {
	return d.tool("bus_publish", map[string]any{"topic": topic, "body": body})
}

func (d *mcpDriver) Direct(to string, body any) error {
	return d.tool("bus_send", map[string]any{"to": to, "body": body})
}

func (d *mcpDriver) Broadcast(body any) error {
	return d.tool("bus_broadcast", map[string]any{"body": body})
}

func (d *mcpDriver) Subscribe(topic, from string) error {
	args := map[string]any{"topic": topic}
	if from != "" {
		args["from"] = from
	}
	return d.tool("bus_subscribe", args)
}

// drained is one reply of bus_drain.
type mcpDrained struct {
	Messages []struct {
		Message     wire.Message      `json:"message"`
		BrokerCheck map[string]string `json:"broker_check"`
		Text        string            `json:"text"`
	} `json:"messages"`
	More bool   `json:"more"`
	Ack  string `json:"ack"`
}

// drain calls bus_drain with the ack of the last page and keeps the new one
// for the next call: the page just returned is acked by that next call.
func (d *mcpDriver) drain() (rs []Received, more bool, err error) {
	args := map[string]any{}
	if d.ack != "" {
		args["ack"] = d.ack
	}
	raw, _, err := d.call("bus_drain", args)
	if err != nil {
		return nil, false, err
	}
	var out mcpDrained
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, fmt.Errorf("decode the drain: %w", err)
	}
	d.ack = out.Ack
	for _, m := range out.Messages {
		rs = append(rs, brokerReceived(m.Message, m.BrokerCheck, m.Text))
	}
	return rs, out.More, nil
}

// Receive drains page after page until the broker says there is no more. The
// last page stays unacknowledged until the next Receive.
func (d *mcpDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	var out []Received
	for {
		rs, more, err := d.drain()
		if err != nil {
			d.t.Fatalf("remote mcp bus_drain: %v", err)
		}
		out = append(out, rs...)
		if !more {
			return out
		}
	}
}
