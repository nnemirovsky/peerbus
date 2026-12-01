package broker

import (
	"context"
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

// errNoRemoteSession is the tool error of a call that came without a session.
// A model reads it, so it says what to do.
var errNoRemoteSession = errors.New("this request names no session: send the header " +
	wire.HeaderSession + " with a session name of your choice (or add ?" + wire.MCPSessionParam +
	"=NAME to the address of this server) on every request, then call the tool again")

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
)

// with runs fn under the hold of the caller, for the session of the request,
// which it creates when it is not there yet. A hold that fails (the token was
// revoked, the login changed hands, the policy no longer allows it) is the
// error of the call.
func with[T any](b *mcpBus, fn func(key store.SessionKey) (T, error)) (T, error) {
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
			return nil, fmt.Errorf("message %s failed the broker's checks and is not shown: %s", wire.Echo(id), surfaced.Note)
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
	return b.s.webhookTestPost(ctx, target)
}
