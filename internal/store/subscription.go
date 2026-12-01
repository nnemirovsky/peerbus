package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ErrBuiltinSubscription is returned by Unsubscribe for the inbox and the
// broadcast log: every session reads those for as long as it exists.
var ErrBuiltinSubscription = errors.New("store: the inbox and broadcast subscriptions cannot be removed")

// ErrForeignInbox is returned by Subscribe for the inbox of another session:
// an inbox is read by its own session only.
var ErrForeignInbox = errors.New("store: an inbox is read by its own session only")

// ErrBadSeq is returned by Ack for a seq that is negative or beyond the head
// of the log.
var ErrBadSeq = errors.New("store: seq is negative or beyond the head of the log")

// FromMode says where Subscribe puts the cursor.
type FromMode int

// The modes of From.
const (
	// FromKeep leaves the cursor of an existing subscription alone and
	// starts a new subscription at 0. It is the zero value: a subscribe
	// without a position.
	FromKeep FromMode = iota
	// FromStart puts the cursor at 0, so everything retained is read again.
	FromStart
	// FromEnd puts the cursor at the head, so only later messages are read.
	FromEnd
	// FromSeq puts the cursor at From.Seq, so the first message read is
	// Seq+1. A value beyond the head is clamped to the head.
	FromSeq
	// FromSession copies the cursor that the session From.Session of the same
	// login has for the log, or 0 when that session does not read the log.
	FromSession
)

// From is the position argument of Subscribe.
type From struct {
	Mode FromMode
	// Seq is used by FromSeq.
	Seq int64
	// Session is used by FromSession: a session name of the same login.
	Session string
}

// Subscription is one log a session reads, with its read cursor.
type Subscription struct {
	// LogID is the row id of the log, the key of the after floors of Unread.
	LogID int64
	Log   wire.LogRef
	// Cursor is the seq of the last message the session has acked in the
	// log.
	Cursor int64
	// Head is the seq of the newest message ever appended to the log.
	Head int64
	// Unread counts the retained messages above the cursor that the session
	// did not send itself.
	Unread int64
}

// scanSubscription reads a row of the query of Subscriptions.
func scanSubscription(row scanner) (Subscription, error) {
	var sub Subscription
	var kind string
	if err := row.Scan(&sub.LogID, &kind, &sub.Log.Name, &sub.Cursor, &sub.Head, &sub.Unread); err != nil {
		return Subscription{}, err
	}
	sub.Log.Kind = wire.Kind(kind)
	return sub, nil
}

// insertSubscription adds a subscription of key to the log.
func insertSubscription(tx *sql.Tx, key SessionKey, logID, cursor, now int64) error {
	_, err := tx.Exec(`
		INSERT INTO subscriptions (login, session, log_id, cursor, created) VALUES (?, ?, ?, ?, ?)`,
		key.Login, key.Name, logID, cursor, now)
	return err
}

// lookupCursor reads the cursor key has for the log. ok is false when key
// does not subscribe to it.
func lookupCursor(q queryer, key SessionKey, logID int64) (cursor int64, ok bool, err error) {
	err = q.QueryRow(`SELECT cursor FROM subscriptions WHERE login = ? AND session = ? AND log_id = ?`,
		key.Login, key.Name, logID).Scan(&cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return cursor, err == nil, err
}

// countUnread counts the messages of the log above cursor that peer did not
// send.
func countUnread(q queryer, logID, cursor int64, peer string) (int64, error) {
	var n int64
	err := q.QueryRow(`SELECT COUNT(*) FROM messages WHERE log_id = ? AND seq > ? AND sender <> ?`,
		logID, cursor, peer).Scan(&n)
	return n, err
}

// Subscribe makes the session of key read the log named by ref and returns
// the subscription. A topic that does not exist is created when createTopic
// is set (topicCreated reports it) and is ErrUnknownLog otherwise.
//
// from decides the cursor: see the FromMode values. Only FromKeep leaves an
// existing cursor where it is; every other mode moves it, backwards included.
// FromSession fails with ErrUnknownSession when the login of key has no
// session of that name.
//
// The session's own inbox and the broadcast log are subscribed from the start,
// so for those Subscribe only moves the cursor. Another session's inbox is
// ErrForeignInbox. A missing session is ErrUnknownSession. Every subscribe
// counts as activity on the log.
func (s *Store) Subscribe(key SessionKey, ref wire.LogRef, from From, createTopic bool) (sub Subscription, topicCreated bool, err error) {
	if err := s.ready(); err != nil {
		return Subscription{}, false, err
	}
	now := toNanos(s.now())
	err = withTx(s.db, func(tx *sql.Tx) error {
		if _, err := lookupSession(tx, key); err != nil {
			return err
		}
		if ref.Kind == wire.KindDirect && ref.Name != key.Peer() {
			return ErrForeignInbox
		}
		l, created, err := resolveLog(tx, ref, createTopic, key.Peer(), now)
		if err != nil {
			return err
		}
		cursor, err := placeCursor(tx, key, l, from, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE logs SET last_activity = ? WHERE id = ?`, now, l.ID); err != nil {
			return err
		}
		unread, err := countUnread(tx, l.ID, cursor, key.Peer())
		if err != nil {
			return err
		}
		sub = Subscription{LogID: l.ID, Log: l.Ref(), Cursor: cursor, Head: l.Head, Unread: unread}
		topicCreated = created
		return nil
	})
	if err != nil {
		return Subscription{}, false, fmt.Errorf("subscribe %q to %s %q: %w", key.Peer(), ref.Kind, ref.Name, err)
	}
	return sub, topicCreated, nil
}

// placeCursor writes the subscription of key to the log with the cursor that
// from asks for, and returns that cursor. A cursor it places below the head
// starts a replay: see startReplay.
func placeCursor(tx *sql.Tx, key SessionKey, l Log, from From, now int64) (int64, error) {
	current, subscribed, err := lookupCursor(tx, key, l.ID)
	if err != nil {
		return 0, err
	}
	if subscribed && from.Mode == FromKeep {
		return current, nil
	}
	cursor, err := from.cursor(tx, key.Login, l)
	if err != nil {
		return 0, err
	}
	if subscribed {
		_, err = tx.Exec(`UPDATE subscriptions SET cursor = ? WHERE login = ? AND session = ? AND log_id = ?`,
			cursor, key.Login, key.Name, l.ID)
	} else {
		err = insertSubscription(tx, key, l.ID, cursor, now)
	}
	if err != nil {
		return 0, err
	}
	if err := notePlacement(tx, key, l, cursor, subscribed); err != nil {
		return 0, err
	}
	return cursor, startReplay(tx, key, l, cursor)
}

// startReplay records that the cursor of key on the log was just placed at
// cursor, by a new subscription or by a subscribe that named a position.
//
// Below the head that is a replay: the messages from the cursor to the head
// are to be delivered, to a session that may have been handed some of them
// before. An ack is a pair (log, seq) and says nothing about when its message
// was delivered, so the ack of a delivery from before the placement, still on
// its way or kept for later by its client, would move the cursor forward
// again, past messages the placement asked for. The replay row is what tells
// the two apart: it holds how far the log was handed to the session since
// the placement (Handed), and Ack does not apply an ack beyond that. It also
// holds the head at the placement, which is where the replay ends: once the
// log was handed out that far, every ack that can still arrive is for a
// message the session was handed again, and the row goes.
//
// A cursor at the head has nothing to replay, and an earlier ack cannot be
// above it, so a replay that was under way ends.
func startReplay(tx *sql.Tx, key SessionKey, l Log, cursor int64) error {
	if cursor >= l.Head {
		return endReplay(tx, key, l.ID)
	}
	_, err := tx.Exec(`
		INSERT INTO replays (login, session, log_id, upto, handed) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(login, session, log_id) DO UPDATE SET upto = excluded.upto, handed = excluded.handed`,
		key.Login, key.Name, l.ID, l.Head, cursor)
	return err
}

// endReplay removes the replay of key on the log, if there is one.
func endReplay(tx *sql.Tx, key SessionKey, logID int64) error {
	_, err := tx.Exec(`DELETE FROM replays WHERE login = ? AND session = ? AND log_id = ?`,
		key.Login, key.Name, logID)
	return err
}

// lookupReplay reads the replay of key on the log. ok is false when none is
// under way.
func lookupReplay(q queryer, key SessionKey, logID int64) (upto, handed int64, ok bool, err error) {
	err = q.QueryRow(`SELECT upto, handed FROM replays WHERE login = ? AND session = ? AND log_id = ?`,
		key.Login, key.Name, logID).Scan(&upto, &handed)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, nil
	}
	return upto, handed, err == nil, err
}

// Replays returns the ids of the logs the session of key is being replayed
// (see startReplay). Whoever hands a message of one of them to the session
// calls Handed first. The set is empty for nearly every session nearly all
// the time, and reading it writes nothing.
func (s *Store) Replays(key SessionKey) (map[int64]bool, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	ids, err := queryAll(s.db, scanInt64,
		`SELECT log_id FROM replays WHERE login = ? AND session = ?`, key.Login, key.Name)
	if err != nil {
		return nil, fmt.Errorf("replays: %w", err)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	set := make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set, nil
}

// Rewinds returns, per log id, how often the cursor of the session of key was
// placed again below the head. A log without a row is not in the map, which
// reads as 0.
func (s *Store) Rewinds(key SessionKey) (map[int64]int64, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	type row struct{ log, n int64 }
	rows, err := queryAll(s.db, func(r scanner) (row, error) {
		var v row
		return v, r.Scan(&v.log, &v.n)
	}, `SELECT log_id, rewinds FROM placements WHERE login = ? AND session = ? AND rewinds > 0`,
		key.Login, key.Name)
	if err != nil {
		return nil, fmt.Errorf("rewinds: %w", err)
	}
	out := make(map[int64]int64, len(rows))
	for _, r := range rows {
		out[r.log] = r.n
	}
	return out, nil
}

// notePlacement records that the cursor of key on the log was placed at
// cursor, for Rewinds. subscribed says the session already had a cursor on
// the log. The first cursor is no rewind (0); one that existed without a row,
// from a database older than the table, counts as 1 when it is placed below
// the head; a later placement below the head adds one; one at the head
// changes nothing.
func notePlacement(tx *sql.Tx, key SessionKey, l Log, cursor int64, subscribed bool) error {
	below := cursor < l.Head
	first := int64(0)
	if subscribed && below {
		first = 1
	}
	add := int64(0)
	if below {
		add = 1
	}
	_, err := tx.Exec(`
		INSERT INTO placements (login, session, log_id, rewinds) VALUES (?, ?, ?, ?)
		ON CONFLICT(login, session, log_id) DO UPDATE SET rewinds = rewinds + ?`,
		key.Login, key.Name, l.ID, first, add)
	return err
}

// Handed records that the messages first to last of the log are being handed
// to the session of key, while the log is replayed to it (see startReplay):
// from now on an ack up to last counts. The range is a run of the log as
// Unread returns it, everything of the log the session reads between the two
// ends, and it is reported before it goes out, in the order of the log.
// Without a replay of the log Handed does nothing.
//
// The mark only moves over a gap that holds nothing the session would be
// handed. A run that was read before the cursor was placed and reaches Handed
// afterwards lies beyond the start of the replay; it does not move the mark,
// and its ack is not applied until the replay has come that far. Once the
// mark reaches the head the replay started under, the replay is over and its
// row goes.
func (s *Store) Handed(key SessionKey, logID, first, last int64) error {
	if err := s.ready(); err != nil {
		return err
	}
	if first > last {
		return fmt.Errorf("handed: the range %d to %d is empty", first, last)
	}
	err := withTx(s.db, func(tx *sql.Tx) error {
		upto, handed, ok, err := lookupReplay(tx, key, logID)
		if err != nil || !ok || last <= handed {
			return err
		}
		var gap bool
		err = tx.QueryRow(`
			SELECT EXISTS (SELECT 1 FROM messages WHERE log_id = ? AND seq > ? AND seq < ? AND sender <> ?)`,
			logID, handed, first, key.Peer()).Scan(&gap)
		if err != nil || gap {
			return err
		}
		if last >= upto {
			return endReplay(tx, key, logID)
		}
		_, err = tx.Exec(`UPDATE replays SET handed = ? WHERE login = ? AND session = ? AND log_id = ?`,
			last, key.Login, key.Name, logID)
		return err
	})
	if err != nil {
		return fmt.Errorf("handed: %w", err)
	}
	return nil
}

// cursor resolves the position f names in the log to a cursor value. For
// FromKeep it is the cursor of a new subscription.
func (f From) cursor(q queryer, login string, l Log) (int64, error) {
	switch f.Mode {
	case FromKeep, FromStart:
		return 0, nil
	case FromEnd:
		return l.Head, nil
	case FromSeq:
		return min(max(f.Seq, 0), l.Head), nil
	case FromSession:
		other := SessionKey{Login: login, Name: f.Session}
		if _, err := lookupSession(q, other); err != nil {
			return 0, err
		}
		cursor, _, err := lookupCursor(q, other, l.ID)
		return cursor, err
	}
	return 0, fmt.Errorf("store: unknown subscribe position %d", f.Mode)
}

// Unsubscribe removes the subscription the session of key has to the log
// named by ref, with its cursor. The inbox and the broadcast log cannot be
// unsubscribed (ErrBuiltinSubscription). A log or a subscription that does
// not exist is a no-op.
func (s *Store) Unsubscribe(key SessionKey, ref wire.LogRef) error {
	if err := s.ready(); err != nil {
		return err
	}
	if ref.Kind != wire.KindTopic {
		return ErrBuiltinSubscription
	}
	err := withTx(s.db, func(tx *sql.Tx) error {
		// The replay that is under way goes with the cursor.
		for _, table := range []string{"subscriptions", "replays"} {
			_, err := tx.Exec(`
				DELETE FROM `+table+`
				WHERE login = ? AND session = ?
				  AND log_id IN (SELECT id FROM logs WHERE kind = ? AND name = ?)`,
				key.Login, key.Name, string(ref.Kind), ref.Name)
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("unsubscribe: %w", err)
	}
	return nil
}

// Subscriptions returns every log the session of key reads, the inbox and
// the broadcast log included, ordered by log id. A session that does not
// exist reads nothing.
func (s *Store) Subscriptions(key SessionKey) ([]Subscription, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanSubscription, `
		SELECT l.id, l.kind, l.name, sub.cursor, l.head,
		       (SELECT COUNT(*) FROM messages m
		        WHERE m.log_id = l.id AND m.seq > sub.cursor AND m.sender <> ?)
		FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
		WHERE sub.login = ? AND sub.session = ?
		ORDER BY l.id ASC`, key.Peer(), key.Login, key.Name)
	if err != nil {
		return nil, fmt.Errorf("subscriptions: %w", err)
	}
	return out, nil
}

// Subscribers returns the sessions that subscribe to the log with the given
// id, ordered by login and name.
func (s *Store) Subscribers(logID int64) ([]SessionKey, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanSessionKey, `
		SELECT login, session FROM subscriptions WHERE log_id = ?
		ORDER BY login ASC, session ASC`, logID)
	if err != nil {
		return nil, fmt.Errorf("subscribers: %w", err)
	}
	return out, nil
}

// Unread returns one page of the messages the session of key has not
// acked, across every log it reads, ordered by log id and then seq. The
// session's own messages are left out. more reports that further unread
// messages exist behind the returned ones.
//
// A page has two bounds. It holds at most limit messages, and it ends before
// the message that would take it past maxBytes bytes (see MessageRow.Size),
// so a backlog of large messages is never read into memory as a whole. The
// first unread message is returned whatever its size: a page is empty only
// when nothing is unread, and a caller that follows more always moves on.
//
// after holds optional floors keyed by log id: in such a log only messages
// with a seq above max(cursor, floor) are returned, which lets a caller page
// without acking. The number of floors is not limited, and a floor for a log
// the session does not read is ignored. Unread never moves a cursor. A
// session that does not exist has nothing unread.
func (s *Store) Unread(key SessionKey, limit, maxBytes int, after map[int64]int64) (msgs []MessageRow, more bool, err error) {
	if err := s.ready(); err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		return nil, false, fmt.Errorf("unread: limit must be positive, got %d", limit)
	}
	if maxBytes <= 0 {
		return nil, false, fmt.Errorf("unread: the byte budget must be positive, got %d", maxBytes)
	}
	page := unreadPage{limit: limit, maxBytes: maxBytes}
	err = withReadTx(s.db, func(tx *sql.Tx) error {
		return page.read(tx, key, after)
	})
	if err != nil {
		return nil, false, fmt.Errorf("unread: %w", err)
	}
	return page.msgs, page.more, nil
}

// unreadFloor is one log a session may have unread messages in: the session
// has seen the log up to seq.
type unreadFloor struct {
	logID int64
	seq   int64
}

// subscribedLog is one log a session reads, with the session's cursor and
// the head of the log.
type subscribedLog struct {
	logID, cursor, head int64
}

func scanSubscribedLog(row scanner) (subscribedLog, error) {
	var l subscribedLog
	err := row.Scan(&l.logID, &l.cursor, &l.head)
	return l, err
}

// unreadPage is one page of unread messages while it is read.
type unreadPage struct {
	// limit and maxBytes are the two bounds of the page.
	limit    int
	maxBytes int

	msgs []MessageRow
	// used is the size of msgs in bytes.
	used int
	// more says that a message was found that the page had no room for.
	more bool
}

// read fills the page with the unread messages of key, log by log.
//
// The floors are applied here and not in the SQL text: a query with one
// condition per floor stops compiling at about a thousand of them (SQLite
// limits the depth of an expression), which a session that reads many logs
// reaches while it pages without acking. Reading log by log has no such
// limit, and it stops at the first log that fills the page.
func (p *unreadPage) read(tx *sql.Tx, key SessionKey, after map[int64]int64) error {
	floors, err := unreadFloors(tx, key, after)
	if err != nil || len(floors) == 0 {
		return err
	}
	stmt, err := tx.Prepare(`
		SELECT ` + messageColumns + `
		FROM messages m JOIN logs l ON l.id = m.log_id
		WHERE m.log_id = ? AND m.seq > ? AND m.sender <> ?
		ORDER BY m.seq ASC LIMIT ?`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	peer := key.Peer()
	for _, floor := range floors {
		// One row more than the page has room for tells whether anything is
		// left behind, so a page that is full looks at the next log as well.
		if err := p.readLog(stmt, floor.logID, floor.seq, peer, p.limit-len(p.msgs)+1); err != nil {
			return err
		}
		if p.more {
			break
		}
	}
	return nil
}

// readLog runs the prepared message query and adds its rows to the page
// until one does not fit. It reads no row behind that one, so the page holds
// at most its byte budget and one message more in memory. The query is
// closed before readLog returns, so the statement can run again.
func (p *unreadPage) readLog(stmt *sql.Stmt, args ...any) error {
	rows, err := stmt.Query(args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		row, err := scanMessage(rows)
		if err != nil {
			return err
		}
		size := row.Size()
		if len(p.msgs) >= p.limit || (len(p.msgs) > 0 && size > p.maxBytes-p.used) {
			p.more = true
			return nil
		}
		p.msgs = append(p.msgs, row)
		p.used += size
	}
	return rows.Err()
}

// unreadFloors returns the logs key reads that hold a message above
// max(cursor, after[log]), each with that floor, ordered by log id.
func unreadFloors(tx *sql.Tx, key SessionKey, after map[int64]int64) ([]unreadFloor, error) {
	logs, err := queryAll(tx, scanSubscribedLog, `
		SELECT sub.log_id, sub.cursor, l.head
		FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
		WHERE sub.login = ? AND sub.session = ? AND l.head > sub.cursor
		ORDER BY sub.log_id ASC`, key.Login, key.Name)
	if err != nil {
		return nil, err
	}
	var floors []unreadFloor
	for _, l := range logs {
		if seq := max(l.cursor, after[l.logID]); l.head > seq {
			floors = append(floors, unreadFloor{logID: l.logID, seq: seq})
		}
	}
	return floors, nil
}

// Ack records that the session of key has consumed the log named by ref up
// to seq: the cursor becomes max(cursor, seq). Acks are cumulative and a
// cursor never moves backwards. A seq that is negative or beyond the head of
// the log is ErrBadSeq.
//
// applied reports that the ack counted. It did not, and nothing changed,
// when the session does not subscribe to the log, and when the ack is stale:
// the log is being replayed to the session (see startReplay) and seq lies
// beyond what was handed to it since the cursor was placed. Such an ack is
// one for a delivery from before the placement, or for a message that was
// handed out ahead of the replay (a pull with a floor from before); applied,
// it would cover messages the replay has not delivered. What it names comes
// with the replay, and its ack counts then.
func (s *Store) Ack(key SessionKey, ref wire.LogRef, seq int64) (applied bool, err error) {
	if err := s.ready(); err != nil {
		return false, err
	}
	err = withTx(s.db, func(tx *sql.Tx) error {
		var logID, head int64
		err := tx.QueryRow(`
			SELECT l.id, l.head
			FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
			WHERE sub.login = ? AND sub.session = ? AND l.kind = ? AND l.name = ?`,
			key.Login, key.Name, string(ref.Kind), ref.Name).Scan(&logID, &head)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if seq < 0 || seq > head {
			return ErrBadSeq
		}
		_, handed, replaying, err := lookupReplay(tx, key, logID)
		if err != nil {
			return err
		}
		if replaying && seq > handed {
			return nil
		}
		applied = true
		_, err = tx.Exec(`
			UPDATE subscriptions SET cursor = ?
			WHERE login = ? AND session = ? AND log_id = ? AND cursor < ?`,
			seq, key.Login, key.Name, logID, seq)
		return err
	})
	if errors.Is(err, ErrBadSeq) {
		return false, ErrBadSeq
	}
	if err != nil {
		return false, fmt.Errorf("ack: %w", err)
	}
	return applied, nil
}
