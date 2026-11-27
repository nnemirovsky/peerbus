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

// Subscribe makes the session of login read the log named by ref and returns
// the subscription. A topic that does not exist is created when createTopic
// is set (topicCreated reports it) and is ErrUnknownLog otherwise.
//
// from decides the cursor: see the FromMode values. Only FromKeep leaves an
// existing cursor where it is; every other mode moves it, backwards included.
// FromSession fails with ErrUnknownSession when login has no session of that
// name.
//
// The session's own inbox and the broadcast log are subscribed from the start,
// so for those Subscribe only moves the cursor. Another session's inbox is
// ErrForeignInbox. A missing session is ErrUnknownSession. Every subscribe
// counts as activity on the log.
func (s *Store) Subscribe(login, session string, ref wire.LogRef, from From, createTopic bool) (sub Subscription, topicCreated bool, err error) {
	if err := s.ready(); err != nil {
		return Subscription{}, false, err
	}
	key := SessionKey{Login: login, Name: session}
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
// from asks for, and returns that cursor.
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
	if !subscribed {
		return cursor, insertSubscription(tx, key, l.ID, cursor, now)
	}
	_, err = tx.Exec(`UPDATE subscriptions SET cursor = ? WHERE login = ? AND session = ? AND log_id = ?`,
		cursor, key.Login, key.Name, l.ID)
	return cursor, err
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

// Unsubscribe removes the subscription the session of login has to the log
// named by ref, with its cursor. The inbox and the broadcast log cannot be
// unsubscribed (ErrBuiltinSubscription). A log or a subscription that does
// not exist is a no-op.
func (s *Store) Unsubscribe(login, session string, ref wire.LogRef) error {
	if err := s.ready(); err != nil {
		return err
	}
	if ref.Kind != wire.KindTopic {
		return ErrBuiltinSubscription
	}
	_, err := s.db.Exec(`
		DELETE FROM subscriptions
		WHERE login = ? AND session = ?
		  AND log_id IN (SELECT id FROM logs WHERE kind = ? AND name = ?)`,
		login, session, string(ref.Kind), ref.Name)
	if err != nil {
		return fmt.Errorf("unsubscribe: %w", err)
	}
	return nil
}

// Subscriptions returns every log the session of login reads, the inbox and
// the broadcast log included, ordered by log id. A session that does not
// exist reads nothing.
func (s *Store) Subscriptions(login, session string) ([]Subscription, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	key := SessionKey{Login: login, Name: session}
	rows, err := s.db.Query(`
		SELECT l.id, l.kind, l.name, sub.cursor, l.head,
		       (SELECT COUNT(*) FROM messages m
		        WHERE m.log_id = l.id AND m.seq > sub.cursor AND m.sender <> ?)
		FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
		WHERE sub.login = ? AND sub.session = ?
		ORDER BY l.id ASC`, key.Peer(), key.Login, key.Name)
	if err != nil {
		return nil, fmt.Errorf("subscriptions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Subscription
	for rows.Next() {
		var sub Subscription
		var kind string
		if err := rows.Scan(&sub.LogID, &kind, &sub.Log.Name, &sub.Cursor, &sub.Head, &sub.Unread); err != nil {
			return nil, fmt.Errorf("subscriptions: %w", err)
		}
		sub.Log.Kind = wire.Kind(kind)
		out = append(out, sub)
	}
	if err := rows.Err(); err != nil {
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
	rows, err := s.db.Query(`
		SELECT login, session FROM subscriptions WHERE log_id = ?
		ORDER BY login ASC, session ASC`, logID)
	if err != nil {
		return nil, fmt.Errorf("subscribers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []SessionKey
	for rows.Next() {
		var key SessionKey
		if err := rows.Scan(&key.Login, &key.Name); err != nil {
			return nil, fmt.Errorf("subscribers: %w", err)
		}
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("subscribers: %w", err)
	}
	return out, nil
}

// Unread returns one page of the messages the session of login has not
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
func (s *Store) Unread(login, session string, limit, maxBytes int, after map[int64]int64) (msgs []MessageRow, more bool, err error) {
	if err := s.ready(); err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		return nil, false, fmt.Errorf("unread: limit must be positive, got %d", limit)
	}
	if maxBytes <= 0 {
		return nil, false, fmt.Errorf("unread: the byte budget must be positive, got %d", maxBytes)
	}
	key := SessionKey{Login: login, Name: session}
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
	rows, err := tx.Query(`
		SELECT sub.log_id, sub.cursor, l.head
		FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
		WHERE sub.login = ? AND sub.session = ? AND l.head > sub.cursor
		ORDER BY sub.log_id ASC`, key.Login, key.Name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var floors []unreadFloor
	for rows.Next() {
		var floor unreadFloor
		var head int64
		if err := rows.Scan(&floor.logID, &floor.seq, &head); err != nil {
			return nil, err
		}
		floor.seq = max(floor.seq, after[floor.logID])
		if head > floor.seq {
			floors = append(floors, floor)
		}
	}
	return floors, rows.Err()
}

// Ack records that the session of login has consumed the log named by ref up
// to seq: the cursor becomes max(cursor, seq). Acks are cumulative and a
// cursor never moves backwards. A seq that is negative or beyond the head of
// the log is ErrBadSeq.
//
// applied reports that the session reads the log, so the ack counted. Acking
// a log the session does not subscribe to is a no-op with applied unset.
func (s *Store) Ack(login, session string, ref wire.LogRef, seq int64) (applied bool, err error) {
	if err := s.ready(); err != nil {
		return false, err
	}
	err = withTx(s.db, func(tx *sql.Tx) error {
		var logID, head int64
		err := tx.QueryRow(`
			SELECT l.id, l.head
			FROM subscriptions sub JOIN logs l ON l.id = sub.log_id
			WHERE sub.login = ? AND sub.session = ? AND l.kind = ? AND l.name = ?`,
			login, session, string(ref.Kind), ref.Name).Scan(&logID, &head)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if seq < 0 || seq > head {
			return ErrBadSeq
		}
		applied = true
		_, err = tx.Exec(`
			UPDATE subscriptions SET cursor = ?
			WHERE login = ? AND session = ? AND log_id = ? AND cursor < ?`,
			seq, login, session, logID, seq)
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
