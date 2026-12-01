package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// remotePeersWindow is how recently a session must have been seen to be listed
// by bus_peers: the window the stdio adapters use.
const remotePeersWindow = 24 * time.Hour

// refusal is an error of the remote bus that is written for its caller (a
// model reads it), as a *wire.Error is. Any other error a tool meets is a
// failure of the broker, which the caller learns nothing about (shown).
type refusal struct{ msg string }

func (r *refusal) Error() string { return r.msg }

// refuse returns a refusal with the formatted text.
func refuse(format string, args ...any) error {
	return &refusal{msg: fmt.Sprintf(format, args...)}
}

// errNoRemoteSession is the tool error of a call that came without a session.
// A model reads it, so it says what to do.
var errNoRemoteSession error = &refusal{msg: "this request names no session: send the header " +
	wire.HeaderSession + " with a session name of your choice (or add ?" + wire.MCPSessionParam +
	"=NAME to the address of this server) on every request, then call the tool again"}

// shown is the error a remote caller sees for err: an API error or a refusal
// as it is, and for anything else (a store that failed) the fixed internal
// message, with err logged at Error, as api.writeError does for the API.
func (b *mcpBus) shown(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *wire.Error
	var r *refusal
	if errors.As(err, &apiErr) || errors.As(err, &r) {
		return err
	}
	b.s.log.Error("request failed", "path", wire.PathMCP, "login", b.caller.Login, "err", err)
	return wire.Internal(internalMessage)
}

// mcpBus is the bus behind one request of the remote MCP: the tools of the
// stdio adapters, over the Service, for the caller of the request and the
// session its header named. It holds nothing between two calls.
//
// Every method takes the hold of the caller for its own store work and
// releases it before it returns (with), so no hold spans the reading of the
// request, a whole batch or the writing of the reply, and a hand-over of the
// login can come between two calls of one batch. The session is ensured inside
// that hold. Nothing here calls GitHub; the one network call, the test
// delivery of a webhook, runs after the hold is released.
type mcpBus struct {
	s       *Service
	caller  Caller
	session string
}

var (
	_ mcp.Bus           = (*mcpBus)(nil)
	_ mcp.MessageGetter = (*mcpBus)(nil)
	_ mcp.Webhooks      = (*mcpBus)(nil)
	_ mcp.AckDrainer    = (*mcpBus)(nil)
)

// with runs fn under the hold of the caller, for the session of the request,
// which it creates when it is not there yet. A hold that fails (the token was
// revoked, the login changed hands, the policy no longer allows it) is the
// error of the call. The error goes through shown, so a failure of the broker
// is logged and reaches the caller as "internal" only.
func with[T any](b *mcpBus, fn func(key store.SessionKey) (T, error)) (T, error) {
	v, err := held(b, fn)
	return v, b.shown(err)
}

// held is with without the mapping of the error.
func held[T any](b *mcpBus, fn func(key store.SessionKey) (T, error)) (T, error) {
	var none T
	if b.session == "" {
		return none, errNoRemoteSession
	}
	release, err := b.s.hold(b.caller)
	if err != nil {
		return none, err
	}
	defer release()
	if _, err := b.s.SessionEnsure(b.caller, wire.SessionEnsureRequest{Session: b.session}); err != nil {
		return none, err
	}
	return fn(store.SessionKey{Login: b.caller.Login, Name: b.session})
}

// post sends an unsigned message of the given kind from the session. The
// broker builds the payload; a broker that requires signatures refuses it with
// "signature_required".
func (b *mcpBus) post(kind wire.Kind, to string, body json.RawMessage) error {
	_, err := with(b, func(key store.SessionKey) (struct{}, error) {
		_, err := b.s.Send(b.caller, wire.SendRequest{
			Session: key.Name,
			Message: &wire.SendMessage{Kind: kind, To: to, Body: body},
		}, sigBinding{})
		return struct{}{}, err
	})
	return err
}

// Send sends a direct message. The login part of the recipient is lowercased,
// as the wire format wants a canonical name.
func (b *mcpBus) Send(_ context.Context, to string, body json.RawMessage) error {
	peer, err := wire.CanonicalPeer(to)
	if err != nil {
		return invalidName(err)
	}
	return b.post(wire.KindDirect, peer, body)
}

// Broadcast posts to the general broadcast log.
func (b *mcpBus) Broadcast(_ context.Context, body json.RawMessage) error {
	return b.post(wire.KindBroadcast, wire.BroadcastTo, body)
}

// Publish posts to a topic.
func (b *mcpBus) Publish(_ context.Context, topic string, body json.RawMessage) error {
	return b.post(wire.KindTopic, topic, body)
}

// Subscribe subscribes the session to a topic.
func (b *mcpBus) Subscribe(_ context.Context, topic, from string) error {
	_, err := with(b, func(key store.SessionKey) (struct{}, error) {
		_, err := b.s.Subscribe(b.caller, wire.SubscribeRequest{Session: key.Name, Topic: topic, From: from})
		return struct{}{}, err
	})
	return err
}

// Unsubscribe removes the subscription to a topic.
func (b *mcpBus) Unsubscribe(_ context.Context, topic string) error {
	_, err := with(b, func(key store.SessionKey) (struct{}, error) {
		_, err := b.s.Unsubscribe(b.caller, wire.UnsubscribeRequest{Session: key.Name, Topic: topic})
		return struct{}{}, err
	})
	return err
}

// Topics lists the topics under a prefix.
func (b *mcpBus) Topics(_ context.Context, prefix string) ([]wire.TopicInfo, error) {
	return with(b, func(store.SessionKey) ([]wire.TopicInfo, error) {
		reply, err := b.s.TopicList(b.caller, wire.TopicListRequest{Prefix: prefix})
		return reply.Topics, err
	})
}

// Peers returns the session's own peer name and the other sessions seen
// recently.
func (b *mcpBus) Peers(context.Context) (string, []wire.PeerInfo, error) {
	type result struct {
		self  string
		peers []wire.PeerInfo
	}
	res, err := with(b, func(key store.SessionKey) (result, error) {
		reply, err := b.s.SessionList(b.caller, wire.SessionListRequest{
			ActiveWithinSeconds: int64(remotePeersWindow / time.Second),
		})
		if err != nil {
			return result{}, err
		}
		out := result{self: key.Peer(), peers: make([]wire.PeerInfo, 0, len(reply.Sessions))}
		for _, p := range reply.Sessions {
			if p.Name != out.self {
				out.peers = append(out.peers, p)
			}
		}
		return out, nil
	})
	return res.self, res.peers, err
}

// GetMessage returns a message the caller may read, with the broker's check
// and the framed text. The broker is the receiver here: the message goes
// through rule 1 of trust.Classify, minus the check of a receiving session,
// which a lookup by id does not have, and one that fails is refused rather than
// shown.
func (b *mcpBus) GetMessage(_ context.Context, id string) (map[string]any, error) {
	return with(b, func(store.SessionKey) (map[string]any, error) {
		msg, err := b.s.MessageGet(b.caller, wire.MessageGetRequest{ID: id})
		if err != nil {
			return nil, err
		}
		surfaced := trust.Surfaced{Message: msg, Result: trust.Classify(msg, "")}
		if surfaced.Tier == trust.TierInvalid {
			return nil, refuse("message %s failed the broker's checks and is not shown: %s", wire.Echo(id), surfaced.Note)
		}
		item := brokerItemOf(surfaced)
		return map[string]any{"message": msg, "broker_check": item.BrokerCheck, "text": item.Text}, nil
	})
}

// WebhookSet registers the webhook of the session.
func (b *mcpBus) WebhookSet(_ context.Context, req wire.WebhookSetRequest) (wire.WebhookInfo, error) {
	return with(b, func(key store.SessionKey) (wire.WebhookInfo, error) {
		req.Session = key.Name
		reply, err := b.s.WebhookSet(b.caller, req)
		return reply.Webhook, err
	})
}

// WebhookShow returns the webhook of the session.
func (b *mcpBus) WebhookShow(context.Context) (wire.WebhookInfo, error) {
	return with(b, func(key store.SessionKey) (wire.WebhookInfo, error) {
		reply, err := b.s.WebhookShow(b.caller, wire.SessionRequest{Session: key.Name})
		return reply.Webhook, err
	})
}

// WebhookClear removes the webhook of the session.
func (b *mcpBus) WebhookClear(context.Context) error {
	_, err := with(b, func(key store.SessionKey) (struct{}, error) {
		_, err := b.s.WebhookClear(b.caller, wire.SessionRequest{Session: key.Name})
		return struct{}{}, err
	})
	return err
}

// WebhookTest loads the webhook of the session under the hold and posts the
// test delivery after the hold is released: a receiver that does not answer
// must not stop a hand-over of a login.
func (b *mcpBus) WebhookTest(ctx context.Context) (wire.WebhookTestReply, error) {
	target, err := with(b, func(key store.SessionKey) (webhookTarget, error) {
		return b.s.webhookTestPrepare(b.caller, wire.SessionRequest{Session: key.Name})
	})
	if err != nil {
		return wire.WebhookTestReply{}, err
	}
	reply, err := b.s.webhookTestPost(ctx, target)
	return reply, b.shown(err)
}

// ackEntryMaxBytes is the most one entry of an ack token takes in its JSON:
// the longest log kind, the longest log name (a topic: a direct log is named
// by a peer name, which is shorter), the longest seq and the comma. No
// character a name may hold is escaped by encoding/json.
const ackEntryMaxBytes = len(`{"log":{"kind":"broadcast","name":""},"seq":-9223372036854775808},`) + wire.MaxTopicLen

// ackTokenMaxJSON is the most the JSON of an ack token takes: the frame, the
// longest peer name, and one entry per log of the largest page.
const ackTokenMaxJSON = len(`{"s":"","a":[]}`) + wire.MaxLoginLen + 1 + wire.MaxSessionLen +
	wire.MaxPullLimit*ackEntryMaxBytes

// maxAckTokenBytes is the most a drain takes of an ack token: the base64url
// (without padding) of the largest token a page can produce, so a token this
// server returned is never refused for its size.
const maxAckTokenBytes = (ackTokenMaxJSON*4 + 2) / 3

// ackToken is what the ack token of a stateless drain says: the session it is
// for, by its peer name (login/session), and, per log, the highest seq of the
// page it stands for. It is base64url of compact JSON. It needs no MAC: it can
// do nothing the caller could not do with POST /v2/ack, which applies every
// fence (the head of the log, the replay of a rewound cursor, the logs the
// session reads).
type ackToken struct {
	Session string          `json:"s"`
	Acks    []wire.AckEntry `json:"a"`
}

// encodeAckToken returns the token of the session (its peer name) for the
// records of a page, "" for none: one entry per log, in the order the logs
// first appear, with the highest seq.
func encodeAckToken(session string, page []wire.Message) string {
	if len(page) == 0 {
		return ""
	}
	tok := ackToken{Session: session}
	at := make(map[wire.LogRef]int)
	for _, m := range page {
		i, ok := at[m.Log]
		if !ok {
			at[m.Log] = len(tok.Acks)
			tok.Acks = append(tok.Acks, wire.AckEntry{Log: m.Log, Seq: m.Seq})
			continue
		}
		tok.Acks[i].Seq = max(tok.Acks[i].Seq, m.Seq)
	}
	raw, _ := json.Marshal(tok)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// decodeAckToken returns the acks of a token of the given session (its peer
// name, so a token of a session of the same name of another login is
// refused). A token
// that is malformed or was made for another session is an error of the call,
// which a model reads: it is a client bug, never a reason to ack something.
func decodeAckToken(token, session string) ([]wire.AckEntry, error) {
	if token == "" {
		return nil, nil
	}
	errBad := refuse("the ack is not one this server returned: pass the ack of the previous bus_drain unchanged, or leave it out")
	if len(token) > maxAckTokenBytes {
		return nil, errBad
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, errBad
	}
	var tok ackToken
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tok); err != nil || len(tok.Acks) > wire.MaxPullLimit {
		return nil, errBad
	}
	if tok.Session != session {
		return nil, refuse("the ack was returned for another session: pass the ack of the previous bus_drain of this session")
	}
	return tok.Acks, nil
}

// drainItem is one message of a stateless drain: the record, the broker's
// check and the framed text, as a webhook delivery carries them.
type drainItem struct {
	Message     wire.Message      `json:"message"`
	BrokerCheck map[string]string `json:"broker_check"`
	Text        string            `json:"text"`
}

// DrainAck acknowledges what the token stands for and returns the next page,
// both under one hold. The broker is the receiver here, so a record that fails
// rule 1 is left out of the page; it stays in the token and is acked with the
// page, as the client library acks an invalid record and moves on.
func (b *mcpBus) DrainAck(_ context.Context, ack string, limit int) (mcp.AckDrained, error) {
	return with(b, func(key store.SessionKey) (mcp.AckDrained, error) {
		acks, err := decodeAckToken(ack, key.Peer())
		if err != nil {
			return mcp.AckDrained{}, err
		}
		if len(acks) > 0 {
			if _, err := b.s.Ack(b.caller, wire.AckRequest{Session: key.Name, Acks: acks}); err != nil {
				return mcp.AckDrained{}, err
			}
		}
		page, err := b.s.Pull(b.caller, wire.PullRequest{Session: key.Name, Limit: limit})
		if err != nil {
			return mcp.AckDrained{}, err
		}
		items := make([]any, 0, len(page.Messages))
		for _, msg := range page.Messages {
			surfaced := trust.Surfaced{Message: msg, Result: trust.Classify(msg, key.Peer())}
			if surfaced.Tier == trust.TierInvalid {
				b.s.log.Warn("invalid record not returned by the remote mcp", "session", key.Peer(),
					"id", msg.ID, "reason", surfaced.Note)
				continue
			}
			item := brokerItemOf(surfaced)
			items = append(items, drainItem{Message: msg, BrokerCheck: item.BrokerCheck, Text: item.Text})
		}
		return mcp.AckDrained{Messages: items, More: page.More, Ack: encodeAckToken(key.Peer(), page.Messages)}, nil
	})
}
