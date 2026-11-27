package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SchemaVersion is the schema this build reads and writes. It is stored in
// the database as PRAGMA user_version.
const SchemaVersion = 2

// v1Version is the version reported for a v1 database. v1 never set
// user_version, so such a database is recognised by its peers table.
const v1Version = 1

// ErrNeedsMigration is returned by Open for a v1 database. Open never
// converts one: Migrate does, and only `peerbus serve` calls it.
var ErrNeedsMigration = errors.New("store: v1 database, migration needed")

// ErrNewerSchema is returned by Open and Migrate for a database written by a
// newer build (user_version above SchemaVersion).
var ErrNewerSchema = errors.New("store: database schema is newer than this build")

// schemaSQL is the full v2 DDL. See schema.sql.
//
//go:embed schema.sql
var schemaSQL string

// MigrationResult reports what Migrate found and did.
type MigrationResult struct {
	// FromVersion is the schema version Migrate found: 0 for a database that
	// does not exist yet or holds no peerbus schema, 1 for a v1 database
	// (which Migrate converted) and SchemaVersion for a current one.
	FromVersion int
	// DroppedMessages is the number of v1 messages that had not been acked
	// when the v1 queue was dropped.
	DroppedMessages int
}

// Migrated reports whether Migrate converted the database.
func (r MigrationResult) Migrated() bool { return r.FromVersion == v1Version }

// schemaState is what a database file holds.
type schemaState int

const (
	// stateFresh is a database with no peerbus schema in it.
	stateFresh schemaState = iota
	// stateV1 is a v1 database: user_version 0 with a peers table.
	stateV1
	// stateCurrent is a database at SchemaVersion.
	stateCurrent
)

// queryer is the part of *sql.DB and *sql.Tx that readState needs.
type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// readState classifies the database behind q. It fails with ErrNewerSchema
// for a version above SchemaVersion and with a plain error for any other
// version this build does not know.
func readState(q queryer) (schemaState, error) {
	var version int
	if err := q.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	switch {
	case version > SchemaVersion:
		return 0, fmt.Errorf("%w: it is at version %d, this build reads version %d",
			ErrNewerSchema, version, SchemaVersion)
	case version == SchemaVersion:
		return stateCurrent, nil
	case version != 0:
		return 0, fmt.Errorf("store: unsupported schema version %d", version)
	}
	var one int
	err := q.QueryRow(`SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'peers'`).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return stateFresh, nil
	case err != nil:
		return 0, fmt.Errorf("look for the v1 schema: %w", err)
	}
	return stateV1, nil
}

// memoryPath is the path of an ephemeral database that lives in its
// connection.
const memoryPath = ":memory:"

// dbFileMode is the mode a new database file is created with. The file holds
// every message body and the hashes of the login tokens, so only the user the
// broker runs as may read it, whatever the umask says. SQLite gives the WAL
// and shared-memory files next to it the mode of the database file.
const dbFileMode = 0o600

// uriPath escapes a file path for the path part of a SQLite "file:" URI: a
// '?' would start the query, a '#' the fragment and a '%' an escape, so a
// path that holds one of them would open another file than the one named.
var uriPath = strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23")

// createPrivate makes sure the database file at path exists, creating it
// empty and readable by its owner only. An existing file keeps its mode: the
// operator may have set it on purpose. An empty file is a database SQLite
// accepts.
func createPrivate(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, dbFileMode)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}
	return f.Close()
}

// openDB opens the SQLite file at path. With create set it creates a missing
// file, private to its owner, and puts the connection in WAL mode; without it
// a missing file is an error and no pragma that could rewrite the file is
// applied.
func openDB(path string, create bool) (*sql.DB, error) {
	// _txlock=immediate makes every transaction take the write lock when it
	// begins, so a transaction that reads and then writes waits for another
	// process (busy_timeout) instead of failing on a stale snapshot.
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_txlock=immediate", uriPath.Replace(path))
	if create {
		if path != memoryPath {
			if err := createPrivate(path); err != nil {
				return nil, err
			}
		}
		dsn += "&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)"
	} else {
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("open sqlite: %w", err)
		}
		dsn += "&mode=rw"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// One connection: an in-memory database lives in its connection, and a
	// single writer keeps every read-then-write transaction race-free inside
	// the process.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	return db, nil
}

// withTx runs fn inside one transaction and commits when fn returns nil.
// Any error rolls the whole transaction back.
func withTx(db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// withReadTx runs fn inside one read-only transaction, so every query in fn
// sees the same snapshot of the database. Unlike withTx it does not take the
// write lock: _txlock applies to read-write transactions only.
func withReadTx(db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// createSchema applies the v2 DDL and stamps the version. It runs inside the
// caller's transaction, so a failure leaves the database as it was.
func createSchema(tx *sql.Tx) error {
	if _, err := tx.Exec(schemaSQL); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
		return fmt.Errorf("set schema version: %w", err)
	}
	return nil
}

// Open opens the database at path, creating it with the v2 schema when it is
// missing or empty. Pass ":memory:" for an ephemeral database.
//
// Open never destroys data: a v1 database is left untouched and reported as
// ErrNeedsMigration, a database from a newer build as ErrNewerSchema.
func Open(path string, opts ...Option) (*Store, error) {
	db, err := openDB(path, true)
	if err != nil {
		return nil, err
	}
	if err := ensureSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return newStore(db, false, opts), nil
}

// ensureSchema creates the v2 schema in a fresh database and refuses every
// database that is not at SchemaVersion.
func ensureSchema(db *sql.DB) error {
	state, err := readState(db)
	if err != nil {
		return err
	}
	switch state {
	case stateCurrent:
		return nil
	case stateV1:
		return ErrNeedsMigration
	}
	return withTx(db, func(tx *sql.Tx) error {
		// Read again under the write lock: another process may have created
		// the schema since the first look.
		state, err := readState(tx)
		if err != nil {
			return err
		}
		switch state {
		case stateCurrent:
			return nil
		case stateV1:
			return ErrNeedsMigration
		}
		return createSchema(tx)
	})
}

// OpenAudit opens an existing database of any schema version for the Audit*
// methods only. It changes nothing: no schema is applied, nothing is
// migrated, and a missing file is an error rather than a new database. Every
// other method of the returned store fails with ErrAuditOnly.
func OpenAudit(path string) (*Store, error) {
	db, err := openDB(path, false)
	if err != nil {
		return nil, err
	}
	return newStore(db, true, nil), nil
}

// Migrate converts a v1 database at path to the v2 schema and is the only
// code that does. In one transaction it counts the v1 messages that were not
// acked, drops the v1 queue tables (peers, messages, sender_seq), creates the
// v2 tables and sets the schema version. The audit table and its hash chain
// are not touched. A failure rolls everything back and leaves the v1 database
// as it was.
//
// On a database that is already current, is empty or does not exist, Migrate
// does nothing and reports the version it found; Open creates the schema of a
// fresh database.
func Migrate(path string) (MigrationResult, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return MigrationResult{}, nil
	}
	db, err := openDB(path, false)
	if err != nil {
		return MigrationResult{}, err
	}
	defer func() { _ = db.Close() }()

	state, err := readState(db)
	if err != nil {
		return MigrationResult{}, err
	}
	if state != stateV1 {
		return untouched(state), nil
	}

	var res MigrationResult
	err = withTx(db, func(tx *sql.Tx) error {
		// Read again under the write lock: another process may have migrated
		// the database since the first look.
		state, err := readState(tx)
		if err != nil {
			return err
		}
		if state != stateV1 {
			res = untouched(state)
			return nil
		}
		res.FromVersion = v1Version
		if err := tx.QueryRow(`SELECT COUNT(*) FROM messages WHERE acked = 0`).Scan(&res.DroppedMessages); err != nil {
			return fmt.Errorf("count unacked v1 messages: %w", err)
		}
		for _, table := range []string{"peers", "messages", "sender_seq"} {
			if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + table); err != nil {
				return fmt.Errorf("drop v1 table %s: %w", table, err)
			}
		}
		return createSchema(tx)
	})
	if err != nil {
		return MigrationResult{}, fmt.Errorf("migrate v1 database: %w", err)
	}
	return res, nil
}

// untouched is the result of a Migrate call that found nothing to convert.
func untouched(state schemaState) MigrationResult {
	if state == stateCurrent {
		return MigrationResult{FromVersion: SchemaVersion}
	}
	return MigrationResult{}
}
