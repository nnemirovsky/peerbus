package store_test

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// v2Tables is what a database at the current schema holds.
var v2Tables = []string{"audit", "identities", "logs", "messages", "oauth_clients", "oauth_codes", "oauth_grants", "oauth_tokens", "oidc_groups_seen", "oidc_refresh", "oidc_released", "placements", "replays", "retired_logs", "sessions", "subscriptions", "tokens", "webhooks"}

// v1Tables is what a v1 database holds.
var v1Tables = []string{"audit", "messages", "peers", "sender_seq"}

// v1AuditEvents is the audit chain of the v1 fixture.
var v1AuditEvents = []string{`{"kind":"register","peer":"alice"}`, `{"kind":"register","peer":"bob"}`, `{"kind":"send","id":"m1"}`}

// v1Unacked is the number of messages in the v1 fixture that were not acked.
const v1Unacked = 3

// rawDB opens the SQLite file at path directly, without the store's schema
// handling. The file must exist.
func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// buildV1 creates a v1 database from testdata/v1_schema.sql with two peers,
// five queued messages (two of them acked) and an audit chain of three
// events, and returns its path.
func buildV1(t *testing.T) string {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("testdata", "v1_schema.sql"))
	if err != nil {
		t.Fatalf("read the v1 schema: %v", err)
	}
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	db.SetMaxOpenConns(1)
	mustExec(t, db, string(schema))
	for _, name := range []string{"alice", "bob"} {
		mustExec(t, db, `INSERT INTO peers (name, registered, ts) VALUES (?, 1, 1)`, name)
	}
	messages := []struct {
		id               string
		delivered, acked int
	}{
		{"m1", 1, 1},
		{"m2", 1, 1},
		{"m3", 1, 0},
		{"m4", 0, 0},
		{"m5", 0, 0},
	}
	for i, m := range messages {
		mustExec(t, db, `
			INSERT INTO messages (id, sender, recipient, envelope, delivered, acked, attempts, seq, ts)
			VALUES (?, 'alice', 'bob', ?, ?, ?, ?, ?, 1)`,
			m.id, []byte(`{"id":"`+m.id+`"}`), m.delivered, m.acked, m.delivered, i)
	}
	mustExec(t, db, `INSERT INTO sender_seq (sender, next) VALUES ('alice', ?)`, len(messages))
	if err := db.Close(); err != nil {
		t.Fatalf("close the v1 fixture: %v", err)
	}

	// The chain is written by the audit package itself, through the one open
	// path that accepts a v1 database.
	st, err := store.OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit(v1 fixture): %v", err)
	}
	app := audit.NewAppender(st)
	for _, ev := range v1AuditEvents {
		if _, err := app.Append([]byte(ev)); err != nil {
			t.Fatalf("append the audit fixture: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close the v1 fixture: %v", err)
	}
	return path
}

// buildV2 creates a current database that holds one identity and an audit
// row, and returns its path.
func buildV2(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v2.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, _, err := st.UpsertIdentity(store.Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if _, err := audit.NewAppender(st).Append([]byte(`{"kind":"login","login":"alice"}`)); err != nil {
		t.Fatalf("audit append: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return path
}

func userVersion(t *testing.T, path string) int {
	t.Helper()
	var v int
	if err := rawDB(t, path).QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	return v
}

func tables(t *testing.T, path string) []string {
	t.Helper()
	rows, err := rawDB(t, path).Query(
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list tables: %v", err)
	}
	return out
}

// snapshot renders everything a database holds: the schema version, every
// schema object and every row of every table. Two equal snapshots mean
// nothing was changed.
func snapshot(t *testing.T, path string) string {
	t.Helper()
	db := rawDB(t, path)
	var b strings.Builder
	fmt.Fprintf(&b, "user_version=%d\n", userVersion(t, path))
	dump := func(query string) {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatalf("snapshot %q: %v", query, err)
		}
		defer func() { _ = rows.Close() }()
		cols, err := rows.Columns()
		if err != nil {
			t.Fatalf("snapshot %q: %v", query, err)
		}
		fmt.Fprintf(&b, "-- %s\n", query)
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatalf("snapshot %q: %v", query, err)
			}
			for _, v := range vals {
				if raw, ok := v.([]byte); ok {
					v = string(raw)
				}
				fmt.Fprintf(&b, "%#v ", v)
			}
			b.WriteByte('\n')
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("snapshot %q: %v", query, err)
		}
	}
	dump(`SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name`)
	for _, table := range tables(t, path) {
		dump(`SELECT * FROM ` + table + ` ORDER BY rowid`)
	}
	return b.String()
}

// auditEvents reads the audit chain of the database at path, checks that it
// verifies, and returns its events.
func auditEvents(t *testing.T, path string) []string {
	t.Helper()
	st, err := store.OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit: %v", err)
	}
	defer func() { _ = st.Close() }()
	brk, err := audit.Verify(st)
	if err != nil {
		t.Fatalf("audit.Verify: %v", err)
	}
	if brk != nil {
		t.Fatalf("audit chain broken: %v", brk)
	}
	rows, err := st.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, string(r.Event))
	}
	return out
}

func TestOpenFresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, _, err := st.UpsertIdentity(store.Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if v := userVersion(t, path); v != store.SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, store.SchemaVersion)
	}
	if got := tables(t, path); !slices.Equal(got, v2Tables) {
		t.Fatalf("tables = %v, want %v", got, v2Tables)
	}

	// Opening it again is not a second creation: the data is still there.
	before := snapshot(t, path)
	st, err = store.Open(path)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	if _, err := st.GetIdentity("alice"); err != nil {
		t.Fatalf("GetIdentity after re-open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if after := snapshot(t, path); after != before {
		t.Fatalf("re-opening a current database changed it:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// TestOpenEmptyFile: a file that exists but holds nothing is a fresh
// database too.
func TestOpenEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("write the empty file: %v", err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := tables(t, path); !slices.Equal(got, v2Tables) {
		t.Fatalf("tables = %v, want %v", got, v2Tables)
	}
}

// TestOpenV1 is the first of the three open paths on a v1 database: Open
// refuses it and changes nothing.
func TestOpenV1(t *testing.T) {
	path := buildV1(t)
	before := snapshot(t, path)

	st, err := store.Open(path)
	if !errors.Is(err, store.ErrNeedsMigration) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("Open(v1): got %v, want ErrNeedsMigration", err)
	}
	if st != nil {
		t.Fatalf("Open(v1) returned a store next to the error")
	}
	if after := snapshot(t, path); after != before {
		t.Fatalf("Open changed the v1 database:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if got := tables(t, path); !slices.Equal(got, v1Tables) {
		t.Fatalf("tables = %v, want %v", got, v1Tables)
	}
}

// TestOpenAuditV1 is the second path: OpenAudit reads and verifies the chain
// of a v1 database and changes nothing.
func TestOpenAuditV1(t *testing.T) {
	path := buildV1(t)
	before := snapshot(t, path)

	if got := auditEvents(t, path); !slices.Equal(got, v1AuditEvents) {
		t.Fatalf("audit events = %q, want %q", got, v1AuditEvents)
	}

	st, err := store.OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit: %v", err)
	}
	if _, err := st.GetIdentity("alice"); !errors.Is(err, store.ErrAuditOnly) {
		t.Fatalf("GetIdentity on an audit-only store: got %v, want ErrAuditOnly", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if after := snapshot(t, path); after != before {
		t.Fatalf("OpenAudit changed the v1 database:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// TestOpenAuditMissing: OpenAudit never creates a database.
func TestOpenAuditMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	st, err := store.OpenAudit(path)
	if !errors.Is(err, fs.ErrNotExist) {
		if st != nil {
			_ = st.Close()
		}
		t.Fatalf("OpenAudit(missing): got %v, want a not-exist error", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("OpenAudit created %s (stat: %v)", path, err)
	}
}

// TestOpenAuditCurrent: OpenAudit reads a current database as well.
func TestOpenAuditCurrent(t *testing.T) {
	path := buildV2(t)
	before := snapshot(t, path)
	if got := auditEvents(t, path); len(got) != 1 {
		t.Fatalf("audit events = %q, want the one event", got)
	}
	if after := snapshot(t, path); after != before {
		t.Fatalf("OpenAudit changed the database:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// TestMigrateV1 is the third path: Migrate drops the v1 queue, reports how
// many unacked messages went with it and leaves the audit chain intact.
func TestMigrateV1(t *testing.T) {
	path := buildV1(t)

	res, err := store.Migrate(path)
	if err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	want := store.MigrationResult{FromVersion: 1, DroppedMessages: v1Unacked}
	if res != want || !res.Migrated() {
		t.Fatalf("Migrate = %+v (migrated %v), want %+v (migrated)", res, res.Migrated(), want)
	}

	if v := userVersion(t, path); v != store.SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, store.SchemaVersion)
	}
	if got := tables(t, path); !slices.Equal(got, v2Tables) {
		t.Fatalf("tables = %v, want %v", got, v2Tables)
	}
	var queued int
	if err := rawDB(t, path).QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&queued); err != nil {
		t.Fatalf("count messages: %v", err)
	}
	if queued != 0 {
		t.Fatalf("%d messages survived the migration, want an empty v2 log table", queued)
	}
	if got := auditEvents(t, path); !slices.Equal(got, v1AuditEvents) {
		t.Fatalf("audit events after Migrate = %q, want %q", got, v1AuditEvents)
	}

	// The migrated database opens, works and extends the same chain.
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("Open after Migrate: %v", err)
	}
	if _, _, err := st.UpsertIdentity(store.Identity{Login: "alice", Provider: "github", Subject: "1", Via: "user"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if _, err := audit.NewAppender(st).Append([]byte(`{"kind":"migrate","from":1,"to":2}`)); err != nil {
		t.Fatalf("audit append after Migrate: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := auditEvents(t, path); len(got) != len(v1AuditEvents)+1 {
		t.Fatalf("audit chain has %d events, want %d", len(got), len(v1AuditEvents)+1)
	}

	// A second Migrate finds a current database and does nothing.
	before := snapshot(t, path)
	res, err = store.Migrate(path)
	if err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if want := (store.MigrationResult{FromVersion: store.SchemaVersion}); res != want || res.Migrated() {
		t.Fatalf("second Migrate = %+v, want %+v", res, want)
	}
	if after := snapshot(t, path); after != before {
		t.Fatalf("the second Migrate changed the database:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// TestMigrateNoop: Migrate does nothing to a database that is not v1.
func TestMigrateNoop(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		res, err := store.Migrate(path)
		if err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		if res != (store.MigrationResult{}) || res.Migrated() {
			t.Fatalf("Migrate = %+v, want the zero result", res)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Migrate created %s (stat: %v)", path, err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "empty.db")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatalf("write the empty file: %v", err)
		}
		res, err := store.Migrate(path)
		if err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		if res != (store.MigrationResult{}) {
			t.Fatalf("Migrate = %+v, want the zero result", res)
		}
		if info, err := os.Stat(path); err != nil || info.Size() != 0 {
			t.Fatalf("Migrate wrote to the empty file (stat: %v, %v)", info, err)
		}
	})

	t.Run("current database", func(t *testing.T) {
		path := buildV2(t)
		before := snapshot(t, path)
		res, err := store.Migrate(path)
		if err != nil {
			t.Fatalf("Migrate: %v", err)
		}
		if want := (store.MigrationResult{FromVersion: store.SchemaVersion}); res != want || res.Migrated() {
			t.Fatalf("Migrate = %+v, want %+v", res, want)
		}
		if after := snapshot(t, path); after != before {
			t.Fatalf("Migrate changed a current database:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
}

// TestSchemaVersionRefused: a database from a newer build, or at a version
// this build has never written, is refused by Open and Migrate and left as it
// is. Its audit log stays readable.
func TestSchemaVersionRefused(t *testing.T) {
	tests := []struct {
		name      string
		version   int
		wantNewer bool
	}{
		{"one version ahead", store.SchemaVersion + 1, true},
		{"far ahead", 99, true},
		{"a version that never existed", 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := buildV2(t)
			mustExec(t, rawDB(t, path), fmt.Sprintf(`PRAGMA user_version = %d`, tc.version))
			before := snapshot(t, path)

			st, err := store.Open(path)
			if err == nil {
				_ = st.Close()
				t.Fatal("Open: want an error, got nil")
			}
			if errors.Is(err, store.ErrNewerSchema) != tc.wantNewer || errors.Is(err, store.ErrNeedsMigration) {
				t.Fatalf("Open: got %v, want ErrNewerSchema=%v", err, tc.wantNewer)
			}
			_, err = store.Migrate(path)
			if err == nil {
				t.Fatal("Migrate: want an error, got nil")
			}
			if errors.Is(err, store.ErrNewerSchema) != tc.wantNewer {
				t.Fatalf("Migrate: got %v, want ErrNewerSchema=%v", err, tc.wantNewer)
			}

			if got := auditEvents(t, path); len(got) != 1 {
				t.Fatalf("audit events = %q, want the one event", got)
			}
			if after := snapshot(t, path); after != before {
				t.Fatalf("a refused database was changed:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// TestMigrateFailureRollsBack injects a failure in the middle of the
// migration: the v1 database also holds a table with the name of the last v2
// table, so the transaction has already dropped the v1 queue and created five
// v2 tables when it fails. Everything must come back.
func TestMigrateFailureRollsBack(t *testing.T) {
	path := buildV1(t)
	mustExec(t, rawDB(t, path), `CREATE TABLE subscriptions (note TEXT)`)
	mustExec(t, rawDB(t, path), `INSERT INTO subscriptions (note) VALUES ('in the way')`)
	before := snapshot(t, path)

	res, err := store.Migrate(path)
	if err == nil {
		t.Fatalf("Migrate: want an error, got %+v", res)
	}
	if res != (store.MigrationResult{}) {
		t.Fatalf("a failed Migrate reported %+v, want the zero result", res)
	}

	if after := snapshot(t, path); after != before {
		t.Fatalf("a failed Migrate changed the database:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	want := append(slices.Clone(v1Tables), "subscriptions")
	slices.Sort(want)
	if got := tables(t, path); !slices.Equal(got, want) {
		t.Fatalf("tables = %v, want %v", got, want)
	}
	if got := auditEvents(t, path); !slices.Equal(got, v1AuditEvents) {
		t.Fatalf("audit events = %q, want %q", got, v1AuditEvents)
	}
	if _, err := store.Open(path); !errors.Is(err, store.ErrNeedsMigration) {
		t.Fatalf("Open after the failed Migrate: got %v, want ErrNeedsMigration", err)
	}
}

// TestOpenRefusesForeignTables: a database without a version that is not v1
// but already has a table with a v2 name is not taken over.
func TestOpenRefusesForeignTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("write the empty file: %v", err)
	}
	mustExec(t, rawDB(t, path), `CREATE TABLE tokens (note TEXT)`)
	mustExec(t, rawDB(t, path), `INSERT INTO tokens (note) VALUES ('not ours')`)
	before := snapshot(t, path)

	st, err := store.Open(path)
	if err == nil {
		_ = st.Close()
		t.Fatal("Open: want an error, got nil")
	}
	if errors.Is(err, store.ErrNeedsMigration) || errors.Is(err, store.ErrNewerSchema) {
		t.Fatalf("Open: got %v, want a plain schema error", err)
	}
	if after := snapshot(t, path); after != before {
		t.Fatalf("a refused database was changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// TestOpenPathErrors: paths that cannot hold a database fail on every open
// path.
func TestOpenPathErrors(t *testing.T) {
	dir := t.TempDir()
	noDir := filepath.Join(dir, "no-such-dir", "peerbus.db")
	notDB := filepath.Join(dir, "not-a-database.db")
	if err := os.WriteFile(notDB, []byte(strings.Repeat("this is not a sqlite file\n", 200)), 0o600); err != nil {
		t.Fatalf("write %s: %v", notDB, err)
	}

	tests := []struct {
		name string
		open func() error
	}{
		{"Open in a missing directory", func() error {
			st, err := store.Open(noDir)
			if err == nil {
				_ = st.Close()
			}
			return err
		}},
		{"Open on a file that is not a database", func() error {
			st, err := store.Open(notDB)
			if err == nil {
				_ = st.Close()
			}
			return err
		}},
		{"Migrate on a file that is not a database", func() error {
			_, err := store.Migrate(notDB)
			return err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.open(); err == nil {
				t.Fatal("want an error, got nil")
			}
		})
	}
}

// TestOpenCreatesThePrivateFile: the database holds every message body and
// the hashes of the login tokens, so a new file is readable by its owner
// only, whatever the umask, and so are the WAL and shared-memory files
// SQLite puts next to it. A file that exists keeps the mode it has.
func TestOpenCreatesThePrivateFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("windows has no POSIX file modes")
	}
	modeOf := func(t *testing.T, path string) fs.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}

	t.Run("a new database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "peerbus.db")
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		// a write, so the WAL and shared-memory files are there
		if _, _, err := s.UpsertIdentity(store.Identity{Login: "alice", Provider: "static", Subject: "alice", Via: "static"}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{path, path + "-wal", path + "-shm"} {
			if mode := modeOf(t, name); mode != 0o600 {
				t.Errorf("%s has mode %o, want 600: other users of the host can read the messages", filepath.Base(name), mode)
			}
		}
	})

	t.Run("an existing file keeps its mode", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "peerbus.db")
		if err := os.WriteFile(path, nil, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o640); err != nil { // WriteFile is subject to the umask
			t.Fatal(err)
		}
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if mode := modeOf(t, path); mode != 0o640 {
			t.Fatalf("the mode of an existing database changed to %o, want 640 as the operator set it", mode)
		}
	})
}

// TestOpenTakesThePathLiterally: the path goes into a SQLite "file:" URI,
// where '?' starts the query, '#' the fragment and '%' an escape. A path
// that holds one of them still names the file it says, for every way a
// database is opened.
func TestOpenTakesThePathLiterally(t *testing.T) {
	names := []string{"odd#name.db", "100%25.db", "a b.db"}
	if runtime.GOOS != "windows" { // windows allows no '?' in a file name
		names = append(names, "what?mode=memory.db", "x?_pragma=foreign_keys(OFF)#y%41.db")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, name)
			s, err := store.Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, _, err := s.UpsertIdentity(store.Identity{Login: "alice", Provider: "static", Subject: "alice", Via: "static"}); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var files []string
			for _, e := range entries {
				files = append(files, e.Name())
			}
			if !slices.Contains(files, name) {
				t.Fatalf("the directory holds %q, want the database %q", files, name)
			}
			for _, f := range files {
				if !strings.HasPrefix(f, name) {
					t.Fatalf("the directory holds %q: another file than the one named was opened", files)
				}
			}

			// what was written is found again through every open path
			again, err := store.Open(path)
			if err != nil {
				t.Fatalf("Open again: %v", err)
			}
			if _, err := again.GetIdentity("alice"); err != nil {
				t.Fatalf("the reopened database has no alice: %v", err)
			}
			_ = again.Close()
			if res, err := store.Migrate(path); err != nil || res.Migrated() {
				t.Fatalf("Migrate = %+v, %v; want nothing to do", res, err)
			}
			ro, err := store.OpenAudit(path)
			if err != nil {
				t.Fatalf("OpenAudit: %v", err)
			}
			_ = ro.Close()
		})
	}
}
