package broker

import (
	"errors"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// defaultPullLimit is how many records a pull returns when the request names
// no limit. The most it returns is wire.MaxPullLimit; the byte budget of a
// page (Config.pageBytes) can end a pull before either.
const defaultPullLimit = 100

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
	s.auditEvent(deliverEvent{ID: id, To: to, Via: via})
}

// handing tells the store that rows are about to be handed to the session
// of key, for the rows of the logs in replaying: the logs that are being
// replayed to the session (store.Replays). rows is one row, or a page in the
// order Unread returned it. Both ways out of the broker call it before a
// record leaves: a pull for its page, an event stream for every event.
//
// A log is replayed to a session after its cursor was placed below the head
// (a new subscription, a subscribe with a position). Until the replay has
// been handed out, an ack counts only as far as it has come: the ack of a
// delivery from before the placement, which a client may still be sending or
// keeping for later, must not move the cursor past what the placement asked
// for again. For a session that is replayed nothing, which is nearly every
// session nearly all the time, this is one look at an empty map per log of
// the page.
func (s *Service) handing(key store.SessionKey, replaying map[int64]bool, rows ...store.MessageRow) error {
	// A page holds the rows of one log next to each other, in order.
	for len(rows) > 0 {
		logID, n := rows[0].LogID, 1
		for n < len(rows) && rows[n].LogID == logID {
			n++
		}
		if replaying[logID] {
			if err := s.store.Handed(key, logID, rows[0].Seq, rows[n-1].Seq); err != nil {
				return err
			}
		}
		rows = rows[n:]
	}
	return nil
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
	case limit > wire.MaxPullLimit:
		limit = wire.MaxPullLimit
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
	rows, more, err := s.store.Unread(key, limit, s.cfg.pageBytes, after)
	if err != nil {
		return wire.PullReply{}, fmt.Errorf("pull: %w", err)
	}
	var replaying map[int64]bool
	if len(rows) > 0 {
		if replaying, err = s.store.Replays(key); err != nil {
			return wire.PullReply{}, fmt.Errorf("pull: %w", err)
		}
	}
	if err := s.handing(key, replaying, rows...); err != nil {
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
// The reply counts the entries that were applied. An entry for a log the
// session does not read changes nothing and is not counted: an ack never
// creates a subscription. Neither does a stale entry: one for a record of a
// log that is being replayed to the session (see handing) which the replay
// has not handed to it yet. The record comes again, and its ack counts then.
// A seq beyond the head of its log is "bad_request"; the entries before it in
// the request stay applied.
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
		applied, err := s.store.Ack(key, entry.Log, entry.Seq)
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
		s.auditEvent(ackEvent{
			Session: peer,
			LogKind: string(entry.Log.Kind),
			LogName: entry.Log.Name,
			Seq:     entry.Seq,
		})
	}
	return reply, nil
}
