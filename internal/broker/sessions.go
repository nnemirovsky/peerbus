package broker

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// maxWindowSeconds is the longest window of seconds a time.Duration holds.
const maxWindowSeconds = int64(math.MaxInt64 / time.Second)

// invalidName turns a rejection by one of the name validators of
// internal/wire into the error "invalid_name". The message names the value
// and the rule it breaks.
func invalidName(err error) *wire.Error {
	return wire.InvalidName(withoutSentinel(err, wire.ErrInvalidName))
}

// withoutSentinel returns the text of err without the text of the sentinel
// it wraps, which says nothing to a caller of the API.
func withoutSentinel(err, sentinel error) string {
	return strings.Replace(err.Error(), sentinel.Error()+": ", "", 1)
}

// unknownSession is the error of a session name the caller has no session
// under. A session of another login is reported the same way: a caller
// cannot tell whether somebody else uses the name.
func unknownSession(name string) *wire.Error {
	return wire.UnknownSession(fmt.Sprintf("you have no session %q", name))
}

// session returns the key of the caller's session called name and records
// that the session is in use. Every operation that works on a session starts
// here, so a session stays alive for as long as it is used.
//
// A malformed name is "invalid_name". A name the caller has no session under
// is "unknown_session": the owner always comes from the token, so no caller
// reaches a session of another login.
func (s *Service) session(caller Caller, name string) (store.SessionKey, error) {
	if err := wire.ValidateSessionName(name); err != nil {
		return store.SessionKey{}, invalidName(err)
	}
	key := store.SessionKey{Login: caller.Login, Name: name}
	err := s.store.TouchSession(key)
	if errors.Is(err, store.ErrUnknownSession) {
		return store.SessionKey{}, unknownSession(name)
	}
	if err != nil {
		return store.SessionKey{}, fmt.Errorf("session: %w", err)
	}
	return key, nil
}

// SessionEnsure returns the caller's session called req.Session, creating it
// when it is absent. A new session reads its own inbox from the start and
// the broadcast log from its head, so it sees no earlier broadcast. An
// existing session is touched.
//
// With req.CreateOnly an existing session is the error "session_exists" and
// is left alone.
func (s *Service) SessionEnsure(caller Caller, req wire.SessionEnsureRequest) (wire.SessionEnsureReply, error) {
	if err := wire.ValidateSessionName(req.Session); err != nil {
		return wire.SessionEnsureReply{}, invalidName(err)
	}
	sess, created, err := s.store.EnsureSession(
		store.SessionKey{Login: caller.Login, Name: req.Session}, req.CreateOnly)
	if errors.Is(err, store.ErrSessionExists) {
		return wire.SessionEnsureReply{}, wire.SessionExists(
			fmt.Sprintf("you already have a session %q", req.Session))
	}
	if err != nil {
		return wire.SessionEnsureReply{}, fmt.Errorf("session ensure: %w", err)
	}
	key := sess.Key()
	sink := s.hub.sink(key)
	if created {
		s.auditEvent(sessionCreateEvent{Session: key.Peer()})
		s.log.Info("session created", "session", key.Peer())
	}
	return wire.SessionEnsureReply{
		Session: wire.SessionInfo{
			Name:       sess.Name,
			CreatedAt:  sess.Created,
			LastSeenAt: sess.LastSeen,
			Attached:   sink != "",
			Sink:       sink,
		},
		Created: created,
	}, nil
}

// SessionList returns the sessions of every identity, each under its peer
// name, ordered by login and session name. A positive
// req.ActiveWithinSeconds keeps the sessions that were seen inside that many
// seconds; a negative one is "bad_request".
func (s *Service) SessionList(_ Caller, req wire.SessionListRequest) (wire.SessionListReply, error) {
	var since time.Time
	switch {
	case req.ActiveWithinSeconds < 0:
		return wire.SessionListReply{}, wire.BadRequest("active_within_seconds must not be negative")
	case req.ActiveWithinSeconds > 0 && req.ActiveWithinSeconds <= maxWindowSeconds:
		since = s.now().Add(-time.Duration(req.ActiveWithinSeconds) * time.Second)
	}
	sessions, err := s.store.ListSessions(since)
	if err != nil {
		return wire.SessionListReply{}, fmt.Errorf("session list: %w", err)
	}
	reply := wire.SessionListReply{Sessions: make([]wire.PeerInfo, 0, len(sessions))}
	for _, sess := range sessions {
		key := sess.Key()
		sink := s.hub.sink(key)
		reply.Sessions = append(reply.Sessions, wire.PeerInfo{
			Name:       key.Peer(),
			Attached:   sink != "",
			Sink:       sink,
			LastSeenAt: sess.LastSeen,
		})
	}
	return reply, nil
}

// SessionDelete deletes the caller's session called req.Session together
// with its subscriptions, its cursors, its inbox and the direct messages
// that wait in that inbox. An event stream that follows the session gets the
// error "unknown_session" and is closed.
func (s *Service) SessionDelete(caller Caller, req wire.SessionRequest) (wire.Empty, error) {
	if err := wire.ValidateSessionName(req.Session); err != nil {
		return wire.Empty{}, invalidName(err)
	}
	key := store.SessionKey{Login: caller.Login, Name: req.Session}
	err := s.store.DeleteSession(key)
	if errors.Is(err, store.ErrUnknownSession) {
		return wire.Empty{}, unknownSession(req.Session)
	}
	if err != nil {
		return wire.Empty{}, fmt.Errorf("session delete: %w", err)
	}
	s.auditEvent(sessionDeleteEvent{Session: key.Peer(), Reason: reasonRequested})
	s.log.Info("session deleted", "session", key.Peer(), "reason", reasonRequested)
	s.hub.closeSession(key, unknownSession(key.Name))
	return wire.Empty{}, nil
}
