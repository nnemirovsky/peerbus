package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ErrUnknownSession is returned when a login has no session of that name.
var ErrUnknownSession = errors.New("store: unknown session")

// ErrSessionExists is returned by EnsureSession with createOnly for a session
// that already exists.
var ErrSessionExists = errors.New("store: session exists")

// SessionKey identifies a session: the login that owns it and its name.
type SessionKey struct {
	Login string
	Name  string
}

// Peer returns the peer name of the session, "<login>/<name>". It is the
// sender of the session's messages and the name of its inbox log.
func (k SessionKey) Peer() string { return wire.PeerName(k.Login, k.Name) }

// Session is one durable session. It holds its subscriptions and read cursors
// for as long as it exists.
type Session struct {
	Login string
	Name  string
	// Created is when the session was first ensured.
	Created time.Time
	// LastSeen is the time of the latest EnsureSession or TouchSession.
	LastSeen time.Time
}

// Key returns the key of the session.
func (s Session) Key() SessionKey { return SessionKey{Login: s.Login, Name: s.Name} }

const sessionColumns = `login, name, created, last_seen`

// scanSessionKey reads a row of the two columns that key a session.
func scanSessionKey(row scanner) (SessionKey, error) {
	var key SessionKey
	err := row.Scan(&key.Login, &key.Name)
	return key, err
}

func scanSession(row scanner) (Session, error) {
	var sess Session
	var created, lastSeen int64
	if err := row.Scan(&sess.Login, &sess.Name, &created, &lastSeen); err != nil {
		return Session{}, err
	}
	sess.Created = fromNanos(created)
	sess.LastSeen = fromNanos(lastSeen)
	return sess, nil
}

// lookupSession reads the session of key, or ErrUnknownSession.
func lookupSession(q queryer, key SessionKey) (Session, error) {
	sess, err := scanSession(q.QueryRow(
		`SELECT `+sessionColumns+` FROM sessions WHERE login = ? AND name = ?`, key.Login, key.Name))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrUnknownSession
	}
	return sess, err
}

// touchSession sets the last_seen of key and returns the row, or
// ErrUnknownSession.
func touchSession(q queryer, key SessionKey, now int64) (Session, error) {
	sess, err := scanSession(q.QueryRow(`
		UPDATE sessions SET last_seen = ? WHERE login = ? AND name = ?
		RETURNING `+sessionColumns, now, key.Login, key.Name))
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrUnknownSession
	}
	return sess, err
}

// EnsureSession returns the session of key, creating it when it is absent.
// created reports whether this call created it.
//
// Creating a session is one transaction that also creates what every session
// reads: its inbox log (kind direct, named after the peer) with a
// subscription at the head of that log, and a subscription to the broadcast
// log at that log's current head, so a new session sees no earlier
// broadcast. The broadcast log itself is created here when it is absent. The
// inbox of a session name that was used before goes on numbering where the
// removed inbox stopped (see insertLog); it holds no message yet either way.
//
// An existing session is touched (LastSeen becomes the current time), unless
// createOnly is set: then it is left alone and the call fails with
// ErrSessionExists.
func (s *Store) EnsureSession(key SessionKey, createOnly bool) (sess Session, created bool, err error) {
	if err := s.ready(); err != nil {
		return Session{}, false, err
	}
	if key.Login == "" || key.Name == "" {
		return Session{}, false, fmt.Errorf("ensure session: login and name are required")
	}
	now := toNanos(s.now())
	err = withTx(s.db, func(tx *sql.Tx) error {
		var err error
		sess, err = touchIfPresent(tx, key, createOnly, now)
		if !errors.Is(err, ErrUnknownSession) {
			return err
		}
		created = true
		sess, err = createSession(tx, key, now)
		return err
	})
	if err != nil {
		return Session{}, false, fmt.Errorf("ensure session %q: %w", key.Peer(), err)
	}
	return sess, created, nil
}

// touchIfPresent handles the session that EnsureSession found: it touches it,
// or refuses it with ErrSessionExists when createOnly is set. A missing
// session is ErrUnknownSession.
func touchIfPresent(tx *sql.Tx, key SessionKey, createOnly bool, now int64) (Session, error) {
	if !createOnly {
		return touchSession(tx, key, now)
	}
	if _, err := lookupSession(tx, key); err != nil {
		return Session{}, err
	}
	return Session{}, ErrSessionExists
}

// createSession inserts the session of key with its inbox log, its inbox
// subscription and its broadcast subscription.
func createSession(tx *sql.Tx, key SessionKey, now int64) (Session, error) {
	sess, err := scanSession(tx.QueryRow(`
		INSERT INTO sessions (login, name, created, last_seen) VALUES (?, ?, ?, ?)
		RETURNING `+sessionColumns, key.Login, key.Name, now, now))
	if err != nil {
		return Session{}, err
	}
	peer := key.Peer()
	inbox, err := insertLog(tx, wire.LogRef{Kind: wire.KindDirect, Name: peer}, peer, now)
	if err != nil {
		return Session{}, fmt.Errorf("create the inbox: %w", err)
	}
	if err := insertSubscription(tx, key, inbox.ID, inbox.Head, now); err != nil {
		return Session{}, err
	}
	broadcast, _, err := resolveLog(tx, broadcastRef, false, "", now)
	if err != nil {
		return Session{}, fmt.Errorf("resolve the broadcast log: %w", err)
	}
	if err := insertSubscription(tx, key, broadcast.ID, broadcast.Head, now); err != nil {
		return Session{}, err
	}
	return sess, nil
}

// GetSession returns the session of key, or ErrUnknownSession.
func (s *Store) GetSession(key SessionKey) (Session, error) {
	if err := s.ready(); err != nil {
		return Session{}, err
	}
	sess, err := lookupSession(s.db, key)
	if errors.Is(err, ErrUnknownSession) {
		return Session{}, ErrUnknownSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("get session: %w", err)
	}
	return sess, nil
}

// ListSessions returns the sessions of every login that were seen at or after
// activeSince, ordered by login and name. The zero time lists all of them.
func (s *Store) ListSessions(activeSince time.Time) ([]Session, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanSession, `
		SELECT `+sessionColumns+` FROM sessions WHERE last_seen >= ?
		ORDER BY login ASC, name ASC`, toNanos(activeSince))
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	return out, nil
}

// TouchSession records that the session of key is in use: LastSeen becomes
// the current time. ErrUnknownSession when it does not exist.
func (s *Store) TouchSession(key SessionKey) error {
	if err := s.ready(); err != nil {
		return err
	}
	_, err := touchSession(s.db, key, toNanos(s.now()))
	if errors.Is(err, ErrUnknownSession) {
		return ErrUnknownSession
	}
	if err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// DeleteSession deletes the session of key together with everything that
// belongs to it: its subscriptions and cursors, its inbox log and the
// messages in that inbox. ErrUnknownSession when it does not exist.
func (s *Store) DeleteSession(key SessionKey) error {
	if err := s.ready(); err != nil {
		return err
	}
	err := withTx(s.db, func(tx *sql.Tx) error {
		if _, err := lookupSession(tx, key); err != nil {
			return err
		}
		return deleteSession(tx, key)
	})
	if errors.Is(err, ErrUnknownSession) {
		return ErrUnknownSession
	}
	if err != nil {
		return fmt.Errorf("delete session %q: %w", key.Peer(), err)
	}
	return nil
}

// deleteSessionsOf deletes every session of login, each with the effect of
// DeleteSession, inside the caller's transaction. It returns the keys of the
// deleted sessions ordered by name.
func deleteSessionsOf(tx *sql.Tx, login string) ([]SessionKey, error) {
	names, err := queryStrings(tx, `SELECT name FROM sessions WHERE login = ? ORDER BY name ASC`, login)
	if err != nil {
		return nil, err
	}
	var keys []SessionKey
	for _, name := range names {
		key := SessionKey{Login: login, Name: name}
		if err := deleteSession(tx, key); err != nil {
			return nil, fmt.Errorf("delete %q: %w", key.Peer(), err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// deleteSession removes the session of key, its subscriptions with the
// replays that are under way, its webhook, its placement counts, its inbox log
// and the messages in that inbox.
// The inbox leaves the seq it had reached behind (retireLog). Deleting a
// session that does not exist changes nothing.
func deleteSession(tx *sql.Tx, key SessionKey) error {
	for _, stmt := range []string{
		`DELETE FROM subscriptions WHERE login = ? AND session = ?`,
		`DELETE FROM replays WHERE login = ? AND session = ?`,
		`DELETE FROM placements WHERE login = ? AND session = ?`,
		`DELETE FROM webhooks WHERE login = ? AND session = ?`,
	} {
		if _, err := tx.Exec(stmt, key.Login, key.Name); err != nil {
			return err
		}
	}
	inbox, err := lookupLog(tx, wire.LogRef{Kind: wire.KindDirect, Name: key.Peer()})
	switch {
	case errors.Is(err, ErrUnknownLog):
	case err != nil:
		return err
	default:
		if err := retireLog(tx, inbox); err != nil {
			return err
		}
		for _, stmt := range []string{
			`DELETE FROM messages WHERE log_id = ?`,
			`DELETE FROM subscriptions WHERE log_id = ?`,
			`DELETE FROM replays WHERE log_id = ?`,
			`DELETE FROM logs WHERE id = ?`,
		} {
			if _, err := tx.Exec(stmt, inbox.ID); err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(`DELETE FROM sessions WHERE login = ? AND name = ?`, key.Login, key.Name)
	return err
}
