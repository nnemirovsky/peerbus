// Package store is peerbus's durable state: a pure-Go SQLite
// (modernc.org/sqlite, WAL mode) database holding identities and login
// tokens, sessions, message logs with per-session cursors, and the rows of
// the audit log.
//
// The schema is version 2 (schema.sql). Opening a database never destroys
// data by accident: Open creates the schema only in a fresh database and
// refuses a v1 one, Migrate is the single place that converts a v1 database,
// and OpenAudit reads the audit log of a database of any version without
// changing it. See migrations.go.
//
// Times are stored as unix nanoseconds and handed out as UTC time.Time
// values; a zero time means "not set".
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	// Pure-Go SQLite driver (no cgo); registers the "sqlite" database/sql
	// driver as an import side effect.
	_ "modernc.org/sqlite"
)

// nowNanos returns the current time as unix nanoseconds.
func nowNanos() int64 { return time.Now().UnixNano() }

// ErrClosed is returned by any operation invoked after Close.
var ErrClosed = errors.New("store: closed")

// ErrAuditOnly is returned by every method other than the Audit* ones on a
// store that was opened with OpenAudit.
var ErrAuditOnly = errors.New("store: opened for the audit log only")

// Store is the SQLite-backed durable state of a broker. It is safe for
// concurrent use; SQLite serialises writes and an internal mutex guards the
// closed flag.
type Store struct {
	db *sql.DB
	// now is the clock behind every time the store writes, except the ts of
	// an audit row.
	now func() time.Time
	// auditOnly marks a store from OpenAudit: only the Audit* methods work.
	auditOnly bool

	mu     sync.RWMutex
	closed bool
}

// Option configures a Store at Open.
type Option func(*Store)

// WithClock replaces the clock the store stamps its rows with. Tests inject
// one to control expiry and retention.
func WithClock(now func() time.Time) Option {
	return func(s *Store) { s.now = now }
}

// newStore wraps an open database.
func newStore(db *sql.DB, auditOnly bool, opts []Option) *Store {
	s := &Store{db: db, now: time.Now, auditOnly: auditOnly}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Close closes the underlying database. Subsequent operations return
// ErrClosed. Calling Close more than once is a no-op.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.db.Close()
}

func (s *Store) okToUse() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	return nil
}

// ready is the guard of every method outside the audit log: the store must
// be open and must not come from OpenAudit.
func (s *Store) ready() error {
	if err := s.okToUse(); err != nil {
		return err
	}
	if s.auditOnly {
		return ErrAuditOnly
	}
	return nil
}

// toNanos converts a time to the stored form. The zero time is stored as 0.
func toNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

// fromNanos converts a stored time back. 0 is the zero time.
func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// AuditRow is one append-only audit-log row. The blake3 hash-chain semantics
// live in internal/audit; the store only persists and reads back the rows.
//
//	Seq      : monotonic chain position (0 = genesis/first row).
//	PrevHash : hex hash of the previous row (first row chains off blake3("")).
//	Hash     : hex blake3(prev_hash || canonical event bytes).
//	Event    : opaque canonical event blob, stored verbatim.
//	TS       : unix nanos at append.
type AuditRow struct {
	Seq      int64
	PrevHash string
	Hash     string
	Event    []byte
	TS       int64
}

// AuditAppend durably appends one audit row. It does NOT compute or validate
// the hash chain (that is internal/audit's job); it only persists the row as
// given. The UNIQUE constraint on audit.seq is the last line of defence
// against a duplicated chain position — internal/audit serialises appends so
// this should never fire in practice, but a violation surfaces as an error
// rather than a silent corruption.
func (s *Store) AuditAppend(r AuditRow) error {
	if err := s.okToUse(); err != nil {
		return err
	}
	if r.Hash == "" || r.PrevHash == "" {
		return fmt.Errorf("audit append: prev_hash and hash are required")
	}
	_, err := s.db.Exec(`
		INSERT INTO audit (seq, prev_hash, hash, event, ts)
		VALUES (?, ?, ?, ?, ?)`,
		r.Seq, r.PrevHash, r.Hash, r.Event, nowNanos())
	if err != nil {
		return fmt.Errorf("audit append: %w", err)
	}
	return nil
}

// AuditRows returns every audit row ordered by seq ascending (genesis first).
// An empty slice (not an error) means the log is empty.
func (s *Store) AuditRows() ([]AuditRow, error) {
	if err := s.okToUse(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`
		SELECT seq, prev_hash, hash, event, ts
		FROM audit ORDER BY seq ASC`)
	if err != nil {
		return nil, fmt.Errorf("audit rows query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		if err := rows.Scan(&r.Seq, &r.PrevHash, &r.Hash, &r.Event, &r.TS); err != nil {
			return nil, fmt.Errorf("audit rows scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit rows: %w", err)
	}
	return out, nil
}

// AuditCount returns the number of audit rows. Used by internal/audit to find
// the next chain position without loading the whole log.
func (s *Store) AuditCount() (int64, error) {
	if err := s.okToUse(); err != nil {
		return 0, err
	}
	var n int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n); err != nil {
		return 0, fmt.Errorf("audit count: %w", err)
	}
	return n, nil
}

// AuditLast returns the most recent audit row (highest seq) and ok=true, or
// ok=false when the log is empty.
func (s *Store) AuditLast() (AuditRow, bool, error) {
	if err := s.okToUse(); err != nil {
		return AuditRow{}, false, err
	}
	var r AuditRow
	err := s.db.QueryRow(`
		SELECT seq, prev_hash, hash, event, ts
		FROM audit ORDER BY seq DESC LIMIT 1`).
		Scan(&r.Seq, &r.PrevHash, &r.Hash, &r.Event, &r.TS)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditRow{}, false, nil
	}
	if err != nil {
		return AuditRow{}, false, fmt.Errorf("audit last: %w", err)
	}
	return r, true, nil
}

// AuditTamper overwrites the event and hash of the audit row at the given seq.
// It exists ONLY to let tests simulate on-disk corruption of the chain; it is
// never called by production code (the audit log is otherwise append-only).
func (s *Store) AuditTamper(seq int64, event []byte, hash string) error {
	if err := s.okToUse(); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE audit SET event = ?, hash = ? WHERE seq = ?`,
		event, hash, seq)
	if err != nil {
		return fmt.Errorf("audit tamper: %w", err)
	}
	return nil
}
