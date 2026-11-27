package store

import (
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Retention sweeps. Each one takes its cut-off from the caller and is one
// transaction, so a sweep that fails halfway changes nothing. The broker runs
// them in the order messages, topics, sessions; PruneTokens (identity.go) is
// the fourth.

// PruneMessages deletes the messages the store received before olderThan, in
// every log, and returns how many it deleted.
//
// Pruning never touches a log's head or a cursor: a seq is not reused, and a
// cursor that points below the oldest retained message keeps working, because
// reading is "everything above the cursor that is still there".
func (s *Store) PruneMessages(olderThan time.Time) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`DELETE FROM messages WHERE received < ?`, toNanos(olderThan))
	if err != nil {
		return 0, fmt.Errorf("prune messages: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune messages: %w", err)
	}
	return int(n), nil
}

// PruneTopics deletes the topic logs that nobody uses any longer and returns
// their names in ascending order. A topic is deleted only when all three
// hold: it has no messages left, no session subscribes to it, and its last
// post or subscribe was before inactiveSince.
//
// A topic that an existing session still subscribes to is therefore never
// deleted, however long it stays silent. Inboxes and the broadcast log are
// not topics and are left alone: an inbox goes with its session, and the
// broadcast log is never deleted.
func (s *Store) PruneTopics(inactiveSince time.Time) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var names []string
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		names, err = queryStrings(tx, `
			DELETE FROM logs
			WHERE kind = ? AND last_activity < ?
			  AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.log_id = logs.id)
			  AND NOT EXISTS (SELECT 1 FROM subscriptions sub WHERE sub.log_id = logs.id)
			RETURNING name`, string(wire.KindTopic), toNanos(inactiveSince))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("prune topics: %w", err)
	}
	slices.Sort(names)
	return names, nil
}

// PruneSessions deletes the sessions that were last seen before
// inactiveSince, each with the effect of DeleteSession: its subscriptions and
// cursors, its inbox log and the messages in that inbox go with it. It
// returns the keys of the deleted sessions ordered by login and name.
func (s *Store) PruneSessions(inactiveSince time.Time) ([]SessionKey, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var keys []SessionKey
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		keys, err = sessionsSeenBefore(tx, toNanos(inactiveSince))
		if err != nil {
			return err
		}
		for _, key := range keys {
			if err := deleteSession(tx, key); err != nil {
				return fmt.Errorf("delete %q: %w", key.Peer(), err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("prune sessions: %w", err)
	}
	return keys, nil
}

// sessionsSeenBefore returns the keys of the sessions whose last_seen is
// before cutoff, ordered by login and name. The rows are read to the end
// before it returns, so the caller may go on using the transaction.
func sessionsSeenBefore(tx *sql.Tx, cutoff int64) ([]SessionKey, error) {
	rows, err := tx.Query(`
		SELECT login, name FROM sessions WHERE last_seen < ?
		ORDER BY login ASC, name ASC`, cutoff)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var keys []SessionKey
	for rows.Next() {
		var key SessionKey
		if err := rows.Scan(&key.Login, &key.Name); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}
