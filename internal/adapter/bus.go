package adapter

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// activePeersWindow is how recently a session must have been seen to be
// listed by bus_peers: the window of `peerbus peers`. A session that nobody
// has used for longer is still on the broker until its TTL runs out, and an
// agent that reads the list would write to it and never get an answer.
const activePeersWindow = 24 * time.Hour

// apiBus is the part of mcp.Bus that both adapter modes share: everything but
// Drain, over the broker client and a Sender. It never touches the seen-id
// cache.
//
// It is built before the adapter has reached the broker, so every call first
// waits for the link (see connect.go) and then works as the session and the
// peer name the link holds.
type apiBus struct {
	client *client.Client
	link   *link
	wait   time.Duration
	signer trust.Signer
	log    *slog.Logger
}

// newAPIBus builds the shared bus for a validated configuration.
func newAPIBus(cfg Config, l *link) *apiBus {
	return &apiBus{client: cfg.Client, link: l, wait: cfg.connectWait, signer: cfg.Signer, log: cfg.logger()}
}

// session waits for the link and returns the session name.
func (b *apiBus) session(ctx context.Context) (string, error) {
	if err := b.link.await(ctx, b.wait); err != nil {
		return "", err
	}
	return b.link.session, nil
}

// withSession runs op as the adapter's session. When the broker answers that
// the session does not exist (somebody removed it, or it ran out), the
// session is made again and op runs once more: the adapter is configured to
// be that session, and a start would ensure it too. What the session was
// subscribed to is gone with it, and the log says so.
func (b *apiBus) withSession(ctx context.Context, op func(session string) error) error {
	session, err := b.session(ctx)
	if err != nil {
		return err
	}
	err = op(session)
	if !wire.IsCode(err, wire.CodeUnknownSession) {
		return err
	}
	reply, eerr := b.client.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: session})
	if eerr != nil || !reply.Created {
		// the session is there: the answer was about another one (a
		// subscribe from session:NAME), or it cannot be made again
		return err
	}
	b.log.Warn("the session was gone on the broker and was created again; its subscriptions and unread messages are gone",
		"session", b.link.self)
	return op(session)
}

// send posts one message through a Sender for the session.
func (b *apiBus) send(ctx context.Context, kind wire.Kind, to string, body json.RawMessage) error {
	return b.withSession(ctx, func(session string) error {
		s := &client.Sender{Client: b.client, Session: session, Peer: b.link.self, Signer: b.signer}
		_, err := s.Send(ctx, kind, to, body)
		return err
	})
}

// Send sends a direct message. The login part of the recipient is lowercased,
// as the wire format wants a canonical name.
func (b *apiBus) Send(ctx context.Context, to string, body json.RawMessage) error {
	peer, err := wire.CanonicalPeer(to)
	if err != nil {
		return err
	}
	return b.send(ctx, wire.KindDirect, peer, body)
}

// Broadcast posts to the general broadcast log.
func (b *apiBus) Broadcast(ctx context.Context, body json.RawMessage) error {
	return b.send(ctx, wire.KindBroadcast, wire.BroadcastTo, body)
}

// Publish posts to a topic.
func (b *apiBus) Publish(ctx context.Context, topic string, body json.RawMessage) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	return b.send(ctx, wire.KindTopic, topic, body)
}

// Subscribe subscribes the session to a topic.
func (b *apiBus) Subscribe(ctx context.Context, topic, from string) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	return b.withSession(ctx, func(session string) error {
		_, err := b.client.Subscribe(ctx, wire.SubscribeRequest{Session: session, Topic: topic, From: from})
		return err
	})
}

// Unsubscribe removes the subscription to a topic.
func (b *apiBus) Unsubscribe(ctx context.Context, topic string) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	return b.withSession(ctx, func(session string) error {
		return b.client.Unsubscribe(ctx, wire.UnsubscribeRequest{Session: session, Topic: topic})
	})
}

// Topics lists the topics under a prefix.
func (b *apiBus) Topics(ctx context.Context, prefix string) ([]wire.TopicInfo, error) {
	if _, err := b.session(ctx); err != nil {
		return nil, err
	}
	reply, err := b.client.TopicList(ctx, wire.TopicListRequest{Prefix: prefix})
	if err != nil {
		return nil, err
	}
	return reply.Topics, nil
}

// Peers returns this session's peer name and the other sessions that are in
// use: attached, or seen inside activePeersWindow.
func (b *apiBus) Peers(ctx context.Context) (string, []wire.PeerInfo, error) {
	if _, err := b.session(ctx); err != nil {
		return "", nil, err
	}
	reply, err := b.client.SessionList(ctx, wire.SessionListRequest{
		ActiveWithinSeconds: int64(activePeersWindow / time.Second),
	})
	if err != nil {
		return "", nil, err
	}
	self := b.link.self
	peers := make([]wire.PeerInfo, 0, len(reply.Sessions))
	for _, p := range reply.Sessions {
		if p.Name != self {
			peers = append(peers, p)
		}
	}
	return self, peers, nil
}

// inbound converts a surfaced record into the message a host sees.
func inbound(s trust.Surfaced) mcp.InboundMessage {
	p := s.Payload
	m := mcp.InboundMessage{
		ID:       s.Message.ID,
		From:     p.From,
		Source:   p.Source,
		Kind:     string(p.Kind),
		TS:       p.TS,
		Tier:     string(s.Tier),
		TierNote: s.Note,
		Body:     p.Body,
		Text:     framing.Text(s),
	}
	if p.Kind == wire.KindTopic {
		m.Topic = p.To
	}
	return m
}
