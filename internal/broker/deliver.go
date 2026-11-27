package broker

import (
	"errors"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// defaultPullLimit is how many records a pull returns when the request
	// names no limit.
	defaultPullLimit = 100
	// maxPullLimit is the most records one pull returns. A request that asks
	// for more gets this many, and "more" in the reply says that some are
	// left. The byte budget of a page (Config.pageBytes) can end a pull
	// before either limit.
	maxPullLimit = 500
)

// checkLogRef checks a log reference a client sent in a request: the kind is
// one of the three there are ("bad_request" otherwise) and the name is one a
// log of that kind can have ("invalid_name" otherwise). It does not say
// whether the log exists.
func checkLogRef(ref wire.LogRef) error {
	switch ref.Kind {
	case wire.KindTopic:
		if err := wire.ValidateTopic(ref.Name); err != nil {
			return invalidName(err)
		}
	case wire.KindDirect:
		if err := wire.ValidatePeer(ref.Name); err != nil {
			return invalidName(err)
		}
	case wire.KindBroadcast:
		if ref.Name != wire.BroadcastTo {
			return wire.BadRequest(fmt.Sprintf("log: the broadcast log is named %q", wire.BroadcastTo))
		}
	default:
		return wire.BadRequest(fmt.Sprintf("log: the kind must be %q, %q or %q",
			wire.KindTopic, wire.KindDirect, wire.KindBroadcast))
	}
	return nil
}

// delivered records that a message was handed to the session with the peer
// name to, by way of via.
func (s *Service) delivered(id, to, via string) {
	s.auditEvent(auditDeliver, deliverEvent{ID: id, To: to, Via: via})
}

// Pull returns records the caller's session called req.Session has not
// acked: up to req.Limit of them (100 when it is 0, at most 500), across
// every log the session reads, ordered by log and then by seq. The session's
// own messages are left out. More in the reply says that unread records
// remain behind the returned ones.
//
// A reply also has a byte budget, so that a backlog of large records is
// never in memory as a whole: the page ends before the record that would
// take its payloads and signatures past the budget (1 MiB), with More set.
// A pull can therefore return fewer records than its limit while more are
// left; only More says whether a client has everything. The first unread
// record is returned whatever its size, so a client that follows More with
// acks or floors always moves on.
//
// A pull never moves a cursor: what it returned comes back until it is
// acked. req.After lets a client page without acking. It holds floors, and
// in the log of a floor only the records above max(cursor, floor) are
// returned. Several floors for one log count as the highest of them, and a
// floor for a log the session does not read is ignored.
func (s *Service) Pull(caller Caller, req wire.PullRequest) (wire.PullReply, error) {
	limit := req.Limit
	switch {
	case limit < 0:
		return wire.PullReply{}, wire.BadRequest("limit must not be negative")
	case limit == 0:
		limit = defaultPullLimit
	case limit > maxPullLimit:
		limit = maxPullLimit
	}
	for _, floor := range req.After {
		if err := checkLogRef(floor.Log); err != nil {
			return wire.PullReply{}, err
		}
		if floor.Seq < 0 {
			return wire.PullReply{}, wire.BadRequest("after: seq must not be negative")
		}
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.PullReply{}, err
	}
	after, err := s.floors(req.After)
	if err != nil {
		return wire.PullReply{}, err
	}
	rows, more, err := s.store.Unread(key.Login, key.Name, limit, s.cfg.pageBytes, after)
	if err != nil {
		return wire.PullReply{}, fmt.Errorf("pull: %w", err)
	}
	peer := key.Peer()
	reply := wire.PullReply{Messages: make([]wire.Message, 0, len(rows)), More: more}
	for _, row := range rows {
		reply.Messages = append(reply.Messages, record(row))
		s.delivered(row.ID, peer, viaPull)
	}
	return reply, nil
}

// floors turns the floors of a pull request into the form the store reads:
// the highest floor of each log, under the id of that log. A floor for a log
// that does not exist is dropped.
func (s *Service) floors(after []wire.PullFloor) (map[int64]int64, error) {
	if len(after) == 0 {
		return nil, nil
	}
	highest := make(map[wire.LogRef]int64, len(after))
	for _, floor := range after {
		highest[floor.Log] = max(highest[floor.Log], floor.Seq)
	}
	floors := make(map[int64]int64, len(highest))
	for ref, seq := range highest {
		l, err := s.store.GetLog(ref)
		if errors.Is(err, store.ErrUnknownLog) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("pull: %w", err)
		}
		floors[l.ID] = seq
	}
	return floors, nil
}

// Ack records what the caller's session called req.Session has consumed:
// every entry moves the session's cursor on its log to max(cursor, seq).
// Acks are cumulative per log, so an entry covers every record of the log up
// to its seq, and a cursor never moves backwards.
//
// The reply counts the entries that named a log the session reads. An entry
// for any other log changes nothing and is not counted: an ack never creates
// a subscription. A seq beyond the head of its log is "bad_request"; the
// entries before it in the request stay applied.
func (s *Service) Ack(caller Caller, req wire.AckRequest) (wire.AckReply, error) {
	for _, entry := range req.Acks {
		if err := checkLogRef(entry.Log); err != nil {
			return wire.AckReply{}, err
		}
		if entry.Seq < 0 {
			return wire.AckReply{}, wire.BadRequest("acks: seq must not be negative")
		}
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.AckReply{}, err
	}
	peer := key.Peer()
	var reply wire.AckReply
	for _, entry := range req.Acks {
		applied, err := s.store.Ack(key.Login, key.Name, entry.Log, entry.Seq)
		if errors.Is(err, store.ErrBadSeq) {
			return wire.AckReply{}, wire.BadRequest(fmt.Sprintf(
				"acks: seq %d is beyond the head of the %s log %q", entry.Seq, entry.Log.Kind, entry.Log.Name))
		}
		if err != nil {
			return wire.AckReply{}, fmt.Errorf("ack: %w", err)
		}
		if !applied {
			continue
		}
		reply.Acked++
		s.auditEvent(auditAck, ackEvent{
			Session: peer,
			LogKind: string(entry.Log.Kind),
			LogName: entry.Log.Name,
			Seq:     entry.Seq,
		})
	}
	return reply, nil
}
