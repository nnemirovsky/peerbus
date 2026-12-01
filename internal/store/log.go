package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ErrUnknownLog is returned when a log does not exist and the call may not
// create it.
var ErrUnknownLog = errors.New("store: unknown log")

// broadcastRef names the built-in broadcast log.
var broadcastRef = wire.LogRef{Kind: wire.KindBroadcast, Name: wire.BroadcastTo}

// Log is one message log: a topic, the inbox of a session (kind direct, named
// after the recipient peer) or the built-in broadcast log.
type Log struct {
	// ID is the row id. It is never reused, so it stays a stable key for the
	// lifetime of the log.
	ID   int64
	Kind wire.Kind
	Name string
	// Created is when the log came into being.
	Created time.Time
	// CreatedBy is the peer name (or, for EnsureTopic, whatever the caller
	// passed) that created the log. It is empty for the broadcast log.
	CreatedBy string
	// LastActivity is the time of the latest post or subscribe.
	LastActivity time.Time
	// Head is the seq of the newest message ever appended under the name of
	// the log, 0 when there never was one. A log that was removed and created
	// again goes on from the head it had: see insertLog.
	Head int64
}

// Ref returns the wire reference of the log.
func (l Log) Ref() wire.LogRef { return wire.LogRef{Kind: l.Kind, Name: l.Name} }

const logColumns = `id, kind, name, created, created_by, last_activity, head`

func scanLog(row scanner) (Log, error) {
	var l Log
	var kind string
	var created, lastActivity int64
	if err := row.Scan(&l.ID, &kind, &l.Name, &created, &l.CreatedBy, &lastActivity, &l.Head); err != nil {
		return Log{}, err
	}
	l.Kind = wire.Kind(kind)
	l.Created = fromNanos(created)
	l.LastActivity = fromNanos(lastActivity)
	return l, nil
}

// checkRef refuses a log reference no log can have. It does not apply the
// wire name rules: names are validated where they enter the system.
func checkRef(ref wire.LogRef) error {
	switch ref.Kind {
	case wire.KindTopic, wire.KindDirect:
		if ref.Name == "" {
			return fmt.Errorf("store: a %s log needs a name", ref.Kind)
		}
	case wire.KindBroadcast:
		if ref.Name != wire.BroadcastTo {
			return fmt.Errorf("store: the broadcast log is named %q, not %q", wire.BroadcastTo, ref.Name)
		}
	default:
		return fmt.Errorf("store: unknown log kind %q", ref.Kind)
	}
	return nil
}

// lookupLog reads the log named by ref, or ErrUnknownLog.
func lookupLog(q queryer, ref wire.LogRef) (Log, error) {
	l, err := scanLog(q.QueryRow(
		`SELECT `+logColumns+` FROM logs WHERE kind = ? AND name = ?`, string(ref.Kind), ref.Name))
	if errors.Is(err, sql.ErrNoRows) {
		return Log{}, ErrUnknownLog
	}
	return l, err
}

// insertLog creates the log named by ref.
//
// Its numbering goes on where a log of that name stopped: when one was
// removed before (an inbox with its session, a topic by retention), the new
// log starts from the head the removed one had, and its first message gets
// the seq after it. A pair (log name, seq) therefore names one message for
// as long as the store exists. Acks and pull floors are such pairs, and a
// client can hold one across the removal: the ack of a batch it was handed
// from the old log would otherwise move the cursor on the new log past
// messages that were never read.
func insertLog(tx *sql.Tx, ref wire.LogRef, by string, now int64) (Log, error) {
	var head int64
	err := tx.QueryRow(`DELETE FROM retired_logs WHERE kind = ? AND name = ? RETURNING head`,
		string(ref.Kind), ref.Name).Scan(&head)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Log{}, err
	}
	return scanLog(tx.QueryRow(`
		INSERT INTO logs (kind, name, created, created_by, last_activity, head)
		VALUES (?, ?, ?, ?, ?, ?)
		RETURNING `+logColumns,
		string(ref.Kind), ref.Name, now, by, now, head))
}

// retireLog remembers the head of a log that is being removed, for a log
// that is created under its name later (see insertLog). A log that never
// held a message has nothing to remember. The placement counts of the log go
// with it.
func retireLog(tx *sql.Tx, l Log) error {
	if _, err := tx.Exec(`DELETE FROM placements WHERE log_id = ?`, l.ID); err != nil {
		return err
	}
	if l.Head == 0 {
		return nil
	}
	_, err := tx.Exec(`
		INSERT INTO retired_logs (kind, name, head) VALUES (?, ?, ?)
		ON CONFLICT(kind, name) DO UPDATE SET head = max(head, excluded.head)`,
		string(l.Kind), l.Name, l.Head)
	return err
}

// resolveLog returns the log named by ref inside the caller's transaction.
// A missing topic log is created when createTopic is set, and a missing
// broadcast log always, because that log is built in. A missing inbox is
// ErrUnknownLog: only EnsureSession creates one. topicCreated reports the
// creation of a topic log.
func resolveLog(tx *sql.Tx, ref wire.LogRef, createTopic bool, by string, now int64) (l Log, topicCreated bool, err error) {
	if err := checkRef(ref); err != nil {
		return Log{}, false, err
	}
	l, err = lookupLog(tx, ref)
	if !errors.Is(err, ErrUnknownLog) {
		return l, false, err
	}
	switch {
	case ref.Kind == wire.KindBroadcast:
		l, err = insertLog(tx, ref, "", now)
		return l, false, err
	case ref.Kind == wire.KindTopic && createTopic:
		l, err = insertLog(tx, ref, by, now)
		return l, err == nil, err
	}
	return Log{}, false, ErrUnknownLog
}

// EnsureTopic returns the topic log called name, creating it when it is
// absent with by as its creator. created reports whether this call created
// it.
func (s *Store) EnsureTopic(name, by string) (topic Log, created bool, err error) {
	if err := s.ready(); err != nil {
		return Log{}, false, err
	}
	now := toNanos(s.now())
	err = withTx(s.db, func(tx *sql.Tx) error {
		var err error
		topic, created, err = resolveLog(tx, wire.LogRef{Kind: wire.KindTopic, Name: name}, true, by, now)
		return err
	})
	if err != nil {
		return Log{}, false, fmt.Errorf("ensure topic %q: %w", name, err)
	}
	return topic, created, nil
}

// GetLog returns the log named by ref, or ErrUnknownLog.
func (s *Store) GetLog(ref wire.LogRef) (Log, error) {
	if err := s.ready(); err != nil {
		return Log{}, err
	}
	l, err := lookupLog(s.db, ref)
	if errors.Is(err, ErrUnknownLog) {
		return Log{}, ErrUnknownLog
	}
	if err != nil {
		return Log{}, fmt.Errorf("get log: %w", err)
	}
	return l, nil
}

// ListTopics returns the topic logs whose name starts with prefix, ordered by
// name. An empty prefix lists every topic. The match is exact and
// case-sensitive: prefix is compared as text, not as a pattern.
func (s *Store) ListTopics(prefix string) ([]Log, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanLog, `
		SELECT `+logColumns+` FROM logs
		WHERE kind = ? AND substr(name, 1, length(?)) = ?
		ORDER BY name ASC`, string(wire.KindTopic), prefix, prefix)
	if err != nil {
		return nil, fmt.Errorf("list topics: %w", err)
	}
	return out, nil
}
