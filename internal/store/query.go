package store

import (
	"context"
	"database/sql"
	"fmt"
)

// scanner is the part of *sql.Row and *sql.Rows the scan helpers need.
type scanner interface {
	Scan(dest ...any) error
}

// queryer is the part of *sql.DB and *sql.Tx that reads one row.
type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// rowsQueryer is the part of *sql.DB and *sql.Tx that reads many rows.
type rowsQueryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// execer is the part of *sql.DB and *sql.Tx that runs a statement.
type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// queryAll runs a query and returns its rows in order, each read with scan.
// The rows are read to the end and closed before it returns, so a caller
// inside a transaction may go on using it. No row is a nil slice.
func queryAll[T any](q rowsQueryer, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func scanString(row scanner) (string, error) {
	var v string
	err := row.Scan(&v)
	return v, err
}

func scanInt64(row scanner) (int64, error) {
	var v int64
	err := row.Scan(&v)
	return v, err
}

// queryStrings runs a query that selects one text column and returns its
// values.
func queryStrings(q rowsQueryer, query string, args ...any) ([]string, error) {
	return queryAll(q, scanString, query, args...)
}

// execCount runs a statement and returns the number of rows it changed.
func execCount(q execer, query string, args ...any) (int, error) {
	res, err := q.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// withTx runs fn inside one transaction and commits when fn returns nil.
// Any error rolls the whole transaction back.
func withTx(db *sql.DB, fn func(tx *sql.Tx) error) error {
	return runTx(db, nil, fn)
}

// withReadTx runs fn inside one read-only transaction, so every query in fn
// sees the same snapshot of the database. Unlike withTx it does not take the
// write lock: _txlock applies to read-write transactions only.
func withReadTx(db *sql.DB, fn func(tx *sql.Tx) error) error {
	return runTx(db, &sql.TxOptions{ReadOnly: true}, fn)
}

// runTx runs fn inside one transaction begun with opts (nil for the default,
// a read-write one).
func runTx(db *sql.DB, opts *sql.TxOptions, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(context.Background(), opts)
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
