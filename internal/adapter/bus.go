package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/mcp"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// apiBus is the part of mcp.Bus that both adapter modes share: everything but
// Drain, over the broker client and a Sender. It never touches the seen-id
// cache.
type apiBus struct {
	client  *client.Client
	session string
	self    string
	sender  *client.Sender

	// beforeCursorMove, when set, runs before a Subscribe with an explicit
	// from and before an Unsubscribe reach the broker. A pending ack that
	// is sent after a rewind would move the cursor forward again, so a mode
	// with a deferred ack flushes it here. When it fails the call fails
	// with its error and the broker is not called.
	beforeCursorMove func(ctx context.Context) error
}

// newAPIBus builds the shared bus for a validated configuration.
func newAPIBus(cfg Config, self string) *apiBus {
	return &apiBus{
		client:  cfg.Client,
		session: cfg.Session,
		self:    self,
		sender: &client.Sender{
			Client:  cfg.Client,
			Session: cfg.Session,
			Peer:    self,
			Signer:  cfg.Signer,
		},
	}
}

// Send sends a direct message. The login part of the recipient is lowercased,
// as the wire format wants a canonical name.
func (b *apiBus) Send(ctx context.Context, to string, body json.RawMessage) error {
	login, session, ok := strings.Cut(to, "/")
	if !ok {
		return fmt.Errorf("the recipient must be <login>/<session>, got %q", to)
	}
	peer := wire.NormalizeLogin(login) + "/" + session
	if err := wire.ValidatePeer(peer); err != nil {
		return err
	}
	_, err := b.sender.Send(ctx, wire.KindDirect, peer, body)
	return err
}

// Broadcast posts to the general broadcast log.
func (b *apiBus) Broadcast(ctx context.Context, body json.RawMessage) error {
	_, err := b.sender.Send(ctx, wire.KindBroadcast, wire.BroadcastTo, body)
	return err
}

// Publish posts to a topic.
func (b *apiBus) Publish(ctx context.Context, topic string, body json.RawMessage) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	_, err := b.sender.Send(ctx, wire.KindTopic, topic, body)
	return err
}

// moveCursor runs the beforeCursorMove hook, if there is one.
func (b *apiBus) moveCursor(ctx context.Context) error {
	if b.beforeCursorMove == nil {
		return nil
	}
	if err := b.beforeCursorMove(ctx); err != nil {
		return fmt.Errorf("could not acknowledge the messages already returned, so the cursor was not moved: %w", err)
	}
	return nil
}

// Subscribe subscribes the session to a topic. An explicit from moves the
// cursor, so it goes through the beforeCursorMove hook first.
func (b *apiBus) Subscribe(ctx context.Context, topic, from string) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	if from != "" {
		if err := b.moveCursor(ctx); err != nil {
			return err
		}
	}
	_, err := b.client.Subscribe(ctx, wire.SubscribeRequest{Session: b.session, Topic: topic, From: from})
	return err
}

// Unsubscribe removes the subscription to a topic.
func (b *apiBus) Unsubscribe(ctx context.Context, topic string) error {
	if err := wire.ValidateTopic(topic); err != nil {
		return err
	}
	if err := b.moveCursor(ctx); err != nil {
		return err
	}
	return b.client.Unsubscribe(ctx, wire.UnsubscribeRequest{Session: b.session, Topic: topic})
}

// Topics lists the topics under a prefix.
func (b *apiBus) Topics(ctx context.Context, prefix string) ([]wire.TopicInfo, error) {
	reply, err := b.client.TopicList(ctx, wire.TopicListRequest{Prefix: prefix})
	if err != nil {
		return nil, err
	}
	return reply.Topics, nil
}

// Peers returns this session's peer name and every other session.
func (b *apiBus) Peers(ctx context.Context) (string, []wire.PeerInfo, error) {
	reply, err := b.client.SessionList(ctx, wire.SessionListRequest{})
	if err != nil {
		return "", nil, err
	}
	peers := make([]wire.PeerInfo, 0, len(reply.Sessions))
	for _, p := range reply.Sessions {
		if p.Name != b.self {
			peers = append(peers, p)
		}
	}
	return b.self, peers, nil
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
