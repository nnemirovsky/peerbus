package broker

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// The forms of the "from" member of a subscribe request.
const (
	fromStart         = "start"
	fromEnd           = "end"
	fromSeqPrefix     = "seq:"
	fromSessionPrefix = "session:"
)

// topicRef returns the log reference of the topic called name, or the error
// "invalid_name" for a malformed name.
func topicRef(name string) (wire.LogRef, error) {
	if err := wire.ValidateTopic(name); err != nil {
		return wire.LogRef{}, invalidName(err)
	}
	return wire.LogRef{Kind: wire.KindTopic, Name: name}, nil
}

// topicInfo describes a topic log on the wire.
func topicInfo(l store.Log) wire.TopicInfo {
	return wire.TopicInfo{
		Name:           l.Name,
		CreatedAt:      l.Created,
		CreatedBy:      l.CreatedBy,
		Head:           l.Head,
		LastActivityAt: l.LastActivity,
	}
}

// subscription describes a subscription on the wire.
func subscription(sub store.Subscription) wire.Subscription {
	return wire.Subscription{Log: sub.Log, Cursor: sub.Cursor, Head: sub.Head, Unread: sub.Unread}
}

// topicCreated records that a topic came into being. by is who created it:
// a peer name, or a login for a topic created without a session.
func (s *Service) topicCreated(topic, by string) {
	s.auditEvent(auditTopicCreate, topicCreateEvent{Topic: topic, By: by})
	s.log.Info("topic created", "topic", topic, "by", by)
}

// TopicEnsure returns the topic called req.Topic, creating it when it is
// absent. The topic records the caller's login as its creator: the request
// names no session.
func (s *Service) TopicEnsure(caller Caller, req wire.TopicRequest) (wire.TopicEnsureReply, error) {
	ref, err := topicRef(req.Topic)
	if err != nil {
		return wire.TopicEnsureReply{}, err
	}
	topic, created, err := s.store.EnsureTopic(ref.Name, caller.Login)
	if err != nil {
		return wire.TopicEnsureReply{}, fmt.Errorf("topic ensure: %w", err)
	}
	if created {
		s.topicCreated(topic.Name, caller.Login)
	}
	return wire.TopicEnsureReply{Topic: topicInfo(topic), Created: created}, nil
}

// TopicList returns the topics whose name starts with req.Prefix, ordered by
// name; an empty prefix lists every topic. The prefix is compared as text,
// so one that no topic name can start with lists nothing.
func (s *Service) TopicList(_ Caller, req wire.TopicListRequest) (wire.TopicListReply, error) {
	topics, err := s.store.ListTopics(req.Prefix)
	if err != nil {
		return wire.TopicListReply{}, fmt.Errorf("topic list: %w", err)
	}
	reply := wire.TopicListReply{Topics: make([]wire.TopicInfo, 0, len(topics))}
	for _, topic := range topics {
		reply.Topics = append(reply.Topics, topicInfo(topic))
	}
	return reply, nil
}

// TopicInfo describes the topic called req.Topic, or fails with
// "unknown_topic". It creates nothing.
func (s *Service) TopicInfo(_ Caller, req wire.TopicRequest) (wire.TopicInfoReply, error) {
	ref, err := topicRef(req.Topic)
	if err != nil {
		return wire.TopicInfoReply{}, err
	}
	topic, err := s.store.GetLog(ref)
	if errors.Is(err, store.ErrUnknownLog) {
		return wire.TopicInfoReply{}, wire.UnknownTopic(fmt.Sprintf("there is no topic %q", ref.Name))
	}
	if err != nil {
		return wire.TopicInfoReply{}, fmt.Errorf("topic info: %w", err)
	}
	return wire.TopicInfoReply{Topic: topicInfo(topic)}, nil
}

// parseFrom reads the "from" member of a subscribe request: "" (keep an
// existing cursor, start a new subscription at the start), "start", "end",
// "seq:<n>" with n a decimal number without a sign, or "session:<name>".
// A malformed session name is "invalid_name", anything else "bad_request".
func parseFrom(from string) (store.From, error) {
	switch {
	case from == "":
		return store.From{Mode: store.FromKeep}, nil
	case from == fromStart:
		return store.From{Mode: store.FromStart}, nil
	case from == fromEnd:
		return store.From{Mode: store.FromEnd}, nil
	case strings.HasPrefix(from, fromSeqPrefix):
		seq, err := strconv.ParseUint(strings.TrimPrefix(from, fromSeqPrefix), 10, 63)
		if err != nil {
			return store.From{}, wire.BadRequest(`from: "seq:<n>" takes a decimal number that is not negative`)
		}
		return store.From{Mode: store.FromSeq, Seq: int64(seq)}, nil
	case strings.HasPrefix(from, fromSessionPrefix):
		name := strings.TrimPrefix(from, fromSessionPrefix)
		if err := wire.ValidateSessionName(name); err != nil {
			return store.From{}, invalidName(err)
		}
		return store.From{Mode: store.FromSession, Session: name}, nil
	}
	return store.From{}, wire.BadRequest(`from must be "start", "end", "seq:<n>" or "session:<name>"`)
}

// Subscribe makes the caller's session read the topic called req.Topic,
// creating the topic when it is absent, and returns the subscription.
//
// req.From places the cursor (see parseFrom). Without it a new subscription
// reads the topic from the start and an existing one keeps its cursor; with
// it the cursor moves, backwards included. "session:<name>" copies the
// cursor of another session of the caller's own login, and is
// "unknown_session" when the caller has no session of that name.
//
// An event stream that follows the session reads the topic from the cursor
// at once: what waits above it arrives without a new post.
func (s *Service) Subscribe(caller Caller, req wire.SubscribeRequest) (wire.SubscribeReply, error) {
	ref, err := topicRef(req.Topic)
	if err != nil {
		return wire.SubscribeReply{}, err
	}
	from, err := parseFrom(req.From)
	if err != nil {
		return wire.SubscribeReply{}, err
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.SubscribeReply{}, err
	}
	// The stream of the session must not read the store between the write of
	// the cursor and the reset that tells it about the write.
	release := s.hub.holdPlacement(key)
	defer release()
	sub, created, err := s.store.Subscribe(key.Login, key.Name, ref, from, true)
	if errors.Is(err, store.ErrUnknownSession) {
		// The caller's own session was found a moment ago, so the missing one
		// is the session the cursor comes from, unless the caller's was
		// deleted in between.
		missing := key.Name
		if from.Mode == store.FromSession {
			missing = from.Session
		}
		return wire.SubscribeReply{}, unknownSession(missing)
	}
	if err != nil {
		return wire.SubscribeReply{}, fmt.Errorf("subscribe: %w", err)
	}
	if created {
		s.topicCreated(ref.Name, key.Peer())
	}
	if from.Mode == store.FromKeep {
		// The cursor of an existing subscription stayed where it was, and a
		// new one starts where its stream has sent nothing: there is no mark
		// to reset, only a backlog to look for.
		s.hub.wake(key)
	} else {
		s.hub.subscriptionChanged(key, sub.LogID, sub.Cursor)
	}
	return wire.SubscribeReply{Subscription: subscription(sub)}, nil
}

// Unsubscribe makes the caller's session stop reading the topic called
// req.Topic and forgets its cursor there. A topic that does not exist and a
// topic the session does not read are not errors: the session does not read
// the topic afterwards either way.
//
// Only a topic can be named here, so the inbox and the broadcast log, which
// every session reads for as long as it exists, cannot be unsubscribed.
func (s *Service) Unsubscribe(caller Caller, req wire.UnsubscribeRequest) (wire.Empty, error) {
	ref, err := topicRef(req.Topic)
	if err != nil {
		return wire.Empty{}, err
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.Empty{}, err
	}
	topic, err := s.store.GetLog(ref)
	if errors.Is(err, store.ErrUnknownLog) {
		return wire.Empty{}, nil
	}
	if err != nil {
		return wire.Empty{}, fmt.Errorf("unsubscribe: %w", err)
	}
	release := s.hub.holdPlacement(key)
	defer release()
	if err := s.store.Unsubscribe(key.Login, key.Name, ref); err != nil {
		return wire.Empty{}, fmt.Errorf("unsubscribe: %w", err)
	}
	s.hub.subscriptionChanged(key, topic.ID, 0)
	return wire.Empty{}, nil
}

// Subscriptions returns every log the caller's session reads, each with its
// cursor, its head and the number of unread messages: the topics it
// subscribes to, its inbox and the broadcast log.
func (s *Service) Subscriptions(caller Caller, req wire.SessionRequest) (wire.SubscriptionsReply, error) {
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.SubscriptionsReply{}, err
	}
	subs, err := s.store.Subscriptions(key.Login, key.Name)
	if err != nil {
		return wire.SubscriptionsReply{}, fmt.Errorf("subscriptions: %w", err)
	}
	reply := wire.SubscriptionsReply{Subscriptions: make([]wire.Subscription, 0, len(subs))}
	for _, sub := range subs {
		reply.Subscriptions = append(reply.Subscriptions, subscription(sub))
	}
	return reply, nil
}
