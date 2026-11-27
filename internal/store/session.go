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

// EnsureSession returns the session name of login, creating it when it is
// absent. created reports whether this call created it.
//
// Creating a session is one transaction that also creates what every session
// reads: its inbox log (kind direct, named after the peer) with a
// subscription at cursor 0, and a subscription to the broadcast log at that
// log's current head, so a new session sees no earlier broadcast. The
// broadcast log itself is created here when it is absent.
//
// An existing session is touched (LastSeen becomes the current time), unless
// createOnly is set: then it is left alone and the call fails with
// ErrSessionExists.
func (s *Store) EnsureSession(login, name string, createOnly bool) (sess Session, created bool, err error) {
	if err := s.ready(); err != nil {
		return Session{}, false, err
	}
	if login == "" || name == "" {
		return Session{}, false, fmt.Errorf("ensure session: login and name are required")
	}
	key := SessionKey{Login: login, Name: name}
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
	if err := insertSubscription(tx, key, inbox.ID, 0, now); err != nil {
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

// GetSession returns the session name of login, or ErrUnknownSession.
func (s *Store) GetSession(login, name string) (Session, error) {
	if err := s.ready(); err != nil {
		return Session{}, err
	}
	sess, err := lookupSession(s.db, SessionKey{Login: login, Name: name})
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
	rows, err := s.db.Query(`
		SELECT `+sessionColumns+` FROM sessions WHERE last_seen >= ?
		ORDER BY login ASC, name ASC`, toNanos(activeSince))
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Session
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("list sessions: %w", err)
		}
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	return out, nil
}

// TouchSession records that the session name of login is in use: LastSeen
// becomes the current time. ErrUnknownSession when it does not exist.
func (s *Store) TouchSession(login, name string) error {
	if err := s.ready(); err != nil {
		return err
	}
	_, err := touchSession(s.db, SessionKey{Login: login, Name: name}, toNanos(s.now()))
	if errors.Is(err, ErrUnknownSession) {
		return ErrUnknownSession
	}
	if err != nil {
		return fmt.Errorf("touch session: %w", err)
	}
	return nil
}

// DeleteSession deletes the session name of login together with everything
// that belongs to it: its subscriptions and cursors, its inbox log and the
// messages in that inbox. ErrUnknownSession when it does not exist.
func (s *Store) DeleteSession(login, name string) error {
	if err := s.ready(); err != nil {
		return err
	}
	key := SessionKey{Login: login, Name: name}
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

// DeleteSessionsFor deletes every session of login, each with the effect of
// DeleteSession, in one transaction. It returns the keys of the deleted
// sessions ordered by name.
func (s *Store) DeleteSessionsFor(login string) ([]SessionKey, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var keys []SessionKey
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		keys, err = deleteSessionsOf(tx, login)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("delete sessions for %q: %w", login, err)
	}
	return keys, nil
}

// deleteSessionsOf deletes every session of login inside the caller's
// transaction and returns their keys ordered by name.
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

// deleteSession removes the session of key, its subscriptions, its inbox log
// and the messages in that inbox. Deleting a session that does not exist
// changes nothing.
func deleteSession(tx *sql.Tx, key SessionKey) error {
	if _, err := tx.Exec(`DELETE FROM subscriptions WHERE login = ? AND session = ?`, key.Login, key.Name); err != nil {
		return err
	}
	inbox, err := lookupLog(tx, wire.LogRef{Kind: wire.KindDirect, Name: key.Peer()})
	switch {
	case errors.Is(err, ErrUnknownLog):
	case err != nil:
		return err
	default:
		for _, stmt := range []string{
			`DELETE FROM messages WHERE log_id = ?`,
			`DELETE FROM subscriptions WHERE log_id = ?`,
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

// queryStrings runs a query that selects one text column and returns its
// values. The rows are read to the end before it returns, so the caller may
// go on using the transaction.
func queryStrings(tx *sql.Tx, query string, args ...any) ([]string, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
