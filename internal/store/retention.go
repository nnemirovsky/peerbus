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
	n, err := execCount(s.db, `DELETE FROM messages WHERE received < ?`, toNanos(olderThan))
	if err != nil {
		return 0, fmt.Errorf("prune messages: %w", err)
	}
	return n, nil
}

// PruneTopics deletes the topic logs that nobody uses any longer and returns
// their names in ascending order. A topic is deleted only when all three
// hold: it has no messages left, no session subscribes to it, and its last
// post or subscribe was before inactiveSince.
//
// A topic that an existing session still subscribes to is therefore never
// deleted, however long it stays silent. A deleted topic leaves the seq it
// had reached behind: a topic created under its name later goes on from it. Inboxes and the broadcast log are
// not topics and are left alone: an inbox goes with its session, and the
// broadcast log is never deleted.
func (s *Store) PruneTopics(inactiveSince time.Time) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var names []string
	err := withTx(s.db, func(tx *sql.Tx) error {
		topics, err := queryAll(tx, scanLog, `
			DELETE FROM logs
			WHERE kind = ? AND last_activity < ?
			  AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.log_id = logs.id)
			  AND NOT EXISTS (SELECT 1 FROM subscriptions sub WHERE sub.log_id = logs.id)
			RETURNING `+logColumns, string(wire.KindTopic), toNanos(inactiveSince))
		if err != nil {
			return err
		}
		for _, topic := range topics {
			// A topic of this name that is created later goes on numbering
			// from here.
			if err := retireLog(tx, topic); err != nil {
				return err
			}
			names = append(names, topic.Name)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("prune topics: %w", err)
	}
	slices.Sort(names)
	return names, nil
}

// PruneSessions deletes the sessions that were last seen before
// inactiveSince, each with the effect of DeleteSession: its subscriptions and
// cursors, its webhook, its inbox log and the messages in that inbox go with
// it. It returns the deleted sessions ordered by login and name.
func (s *Store) PruneSessions(inactiveSince time.Time) ([]DeletedSession, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var deleted []DeletedSession
	err := withTx(s.db, func(tx *sql.Tx) error {
		keys, err := queryAll(tx, scanSessionKey, `
			SELECT login, name FROM sessions WHERE last_seen < ?
			ORDER BY login ASC, name ASC`, toNanos(inactiveSince))
		if err != nil {
			return err
		}
		for _, key := range keys {
			webhook, err := deleteSession(tx, key)
			if err != nil {
				return fmt.Errorf("delete %q: %w", key.Peer(), err)
			}
			deleted = append(deleted, DeletedSession{SessionKey: key, Webhook: webhook})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("prune sessions: %w", err)
	}
	return deleted, nil
}
