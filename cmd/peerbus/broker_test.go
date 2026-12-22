package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// testTimeout bounds every wait of these tests for a broker.
const testTimeout = 20 * time.Second

// brokerEnv are the variables a broker reads. A test of `serve` clears them
// all first, so the environment of whoever runs the tests does not leak in.
var brokerEnv = []string{
	broker.EnvListen, broker.EnvDB, broker.EnvStaticTokens, broker.EnvGitHubClientID,
	broker.EnvGitHubAllowedOrgs, broker.EnvGitHubAllowedUsers, broker.EnvGitHubDeniedUsers,
	broker.EnvGitHubOrgToken, broker.EnvGitHubRecheck, broker.EnvGitHubURL, broker.EnvGitHubAPIURL,
	broker.EnvTokenTTL, broker.EnvRetention, broker.EnvSessionTTL, broker.EnvRateLimit,
	broker.EnvRateWindow, broker.EnvMaxMessageBytes, broker.EnvLegacyTokens, cli.EnvHMACSecret,
	broker.EnvStaticKeys, broker.EnvRequireSigned, broker.EnvMCP, broker.EnvPublicURL, broker.EnvOAuthCIMD,
}

// setBrokerEnv clears the broker's variables and sets the given ones, until
// the test ends.
func setBrokerEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, name := range brokerEnv {
		t.Setenv(name, "")
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
}

// staticToken returns the token a test configures for a static login.
func staticToken(login string) string {
	return "token-of-" + login + "-" + strings.Repeat("x", 32)
}

// syncBuffer is an output a broker writes to while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// listeningLine is the log line a broker writes once it listens.
var listeningLine = regexp.MustCompile(`msg="broker listening" addr=(\S+)`)

// addrWatcher is the stderr of a broker under test. It reports the address
// the broker logs that it listens on.
type addrWatcher struct {
	syncBuffer
	once  sync.Once
	addrs chan string
}

func newAddrWatcher() *addrWatcher { return &addrWatcher{addrs: make(chan string, 1)} }

func (w *addrWatcher) Write(p []byte) (int, error) {
	n, err := w.syncBuffer.Write(p)
	if m := listeningLine.FindStringSubmatch(w.String()); m != nil {
		w.once.Do(func() { w.addrs <- m[1] })
	}
	return n, err
}

// assemble builds the broker `serve` would run with the given environment
// over the database at db, and returns it with what it logged.
func assemble(t *testing.T, db string, env map[string]string) (*assembledBroker, *syncBuffer) {
	t.Helper()
	setBrokerEnv(t, env)
	cfg, err := broker.LoadConfig(broker.Config{DBPath: db})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	log := &syncBuffer{}
	b, err := assembleBroker(context.Background(), cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatalf("assembleBroker: %v", err)
	}
	t.Cleanup(b.close)
	return b, log
}

// postJSON posts a request to an API and returns the status and the body of
// the reply.
func postJSON(t *testing.T, base, path, token string) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("POST %s: read the reply: %v", path, err)
	}
	return resp.StatusCode, body
}

// whoami asks the API at base who the token is, and returns the status and
// the login.
func whoami(t *testing.T, base, token string) (int, string) {
	t.Helper()
	status, body := postJSON(t, base, wire.PathWhoAmI, token)
	if status != http.StatusOK {
		return status, ""
	}
	var who wire.WhoAmIReply
	if err := json.Unmarshal(body, &who); err != nil {
		t.Fatalf("decode whoami %s: %v", body, err)
	}
	return status, who.Login
}

// getInfo reads the info of the API at base.
func getInfo(t *testing.T, base string) wire.InfoReply {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+wire.PathInfo, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET info: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET info: status %d", resp.StatusCode)
	}
	var info wire.InfoReply
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("decode info: %v", err)
	}
	return info
}

// auditEvents returns the events of a store's audit log in order, after
// checking that the hash chain holds.
func auditEvents(t *testing.T, st *store.Store) []string {
	t.Helper()
	if brk, err := audit.Verify(st); err != nil || brk != nil {
		t.Fatalf("audit chain: break %v, err %v", brk, err)
	}
	rows, err := st.AuditRows()
	if err != nil {
		t.Fatalf("AuditRows: %v", err)
	}
	events := make([]string, 0, len(rows))
	for _, row := range rows {
		events = append(events, string(row.Event))
	}
	return events
}

// v1AuditEvents is the audit chain of the v1 fixture.
var v1AuditEvents = []string{
	`{"kind":"register","peer":"alice"}`,
	`{"kind":"register","peer":"bob"}`,
	`{"kind":"enqueue","id":"m1"}`,
}

// buildV1 creates a v1 database from the store's v1 schema, with two peers,
// five queued messages (two of them acked) and an audit chain, and returns
// its path.
func buildV1(t *testing.T) string {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "..", "internal", "store", "testdata", "v1_schema.sql"))
	if err != nil {
		t.Fatalf("read the v1 schema: %v", err)
	}
	path := filepath.Join(t.TempDir(), "v1.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	db.SetMaxOpenConns(1)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("exec %q: %v", query, err)
		}
	}
	exec(string(schema))
	for _, name := range []string{"alice", "bob"} {
		exec(`INSERT INTO peers (name, registered, ts) VALUES (?, 1, 1)`, name)
	}
	for i, acked := range []int{1, 1, 0, 0, 0} {
		id := fmt.Sprintf("m%d", i+1)
		exec(`INSERT INTO messages (id, sender, recipient, envelope, delivered, acked, attempts, seq, ts)
			VALUES (?, 'alice', 'bob', ?, ?, ?, 1, ?, 1)`, id, []byte(`{"id":"`+id+`"}`), acked, acked, i)
	}
	exec(`INSERT INTO sender_seq (sender, next) VALUES ('alice', 5)`)
	if err := db.Close(); err != nil {
		t.Fatalf("close the v1 fixture: %v", err)
	}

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

// v1State describes what a v1 database holds: its schema version, its
// tables and how many rows each has. Two equal descriptions mean that
// nothing was converted or dropped.
func v1State(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = db.Close() }()
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatalf("read the schema version: %v", err)
	}
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list the tables: %v", err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("list the tables: %v", err)
	}
	state := fmt.Sprintf("version %d", version)
	for _, table := range tables {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		state += fmt.Sprintf(", %s %d", table, n)
	}
	return state
}

// v1Untouched is the v1State of the database buildV1 creates.
const v1Untouched = "version 0, audit 3, messages 5, peers 2, sender_seq 1"

// TestBrokerServe_Usage: a flag `serve` does not know and an argument it
// does not take are usage errors, and --version prints the version.
func TestBrokerServe_Usage(t *testing.T) {
	setBrokerEnv(t, nil)
	for _, args := range [][]string{{"serve", "--no-such-flag"}, {"serve", "extra"}, {"serve", "--db"}} {
		var out, errb bytes.Buffer
		if code := dispatch(args, &out, &errb); code != 2 {
			t.Errorf("%v exit %d, want 2 (stderr=%q)", args, code, errb.String())
		}
		if !strings.Contains(errb.String(), "usage: peerbus serve") {
			t.Errorf("%v stderr = %q, want the usage of serve", args, errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := dispatch([]string{"serve", "--version"}, &out, &errb); code != 0 {
		t.Fatalf("serve --version exit %d, want 0 (stderr=%q)", code, errb.String())
	}
	if strings.TrimSpace(out.String()) != version.String() {
		t.Errorf("serve --version printed %q, want %q", out.String(), version.String())
	}
}

// TestBrokerServe_ConfigErrors: a configuration the broker cannot run with
// stops `serve` with exit 2 and a message that says what to set. No message
// repeats a token, and no database is created.
func TestBrokerServe_ConfigErrors(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"no provider", nil, []string{"no identity provider", broker.EnvStaticTokens, broker.EnvGitHubClientID}},
		{
			"the v1 token list",
			map[string]string{broker.EnvLegacyTokens: staticToken("alice")},
			[]string{broker.EnvLegacyTokens + " is the v1 token list", "set " + broker.EnvStaticTokens},
		},
		{
			"both providers",
			map[string]string{
				broker.EnvStaticTokens: "alice:" + staticToken("alice"), broker.EnvGitHubClientID: "Iv1.0123456789abcdef",
			},
			[]string{"exactly one identity provider"},
		},
		{
			"a static token that is too short",
			map[string]string{broker.EnvStaticTokens: "alice:short-token"},
			[]string{broker.EnvStaticTokens, "entry 1"},
		},
		{
			"static keys on a github broker",
			map[string]string{
				broker.EnvGitHubClientID: "Iv1.0123456789abcdef", broker.EnvGitHubAllowedUsers: "alice",
				broker.EnvStaticKeys: "alice=ssh-ed25519 AAAA",
			},
			[]string{broker.EnvStaticKeys, "static provider"},
		},
		{
			"static keys of a login without a token",
			map[string]string{
				broker.EnvStaticTokens: "alice:" + staticToken("alice"),
				broker.EnvStaticKeys:   "bob=" + testPublicKey(t),
			},
			[]string{broker.EnvStaticKeys, `"bob"`},
		},
		{
			"static keys that are not keys",
			map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice"), broker.EnvStaticKeys: "alice=nope"},
			[]string{broker.EnvStaticKeys},
		},
		{
			"a require-signed value that is not a switch",
			map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice"), broker.EnvRequireSigned: "maybe"},
			[]string{broker.EnvRequireSigned},
		},
		{
			"github without an allowlist",
			map[string]string{broker.EnvGitHubClientID: "Iv1.0123456789abcdef"},
			[]string{broker.EnvGitHubAllowedOrgs},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setBrokerEnv(t, tt.env)
			db := filepath.Join(t.TempDir(), "peerbus.db")
			var out, errb bytes.Buffer
			if code := dispatch([]string{"serve", "--db", db}, &out, &errb); code != 2 {
				t.Fatalf("serve exit %d, want 2 (stderr=%q)", code, errb.String())
			}
			for _, want := range tt.want {
				if !strings.Contains(errb.String(), want) {
					t.Errorf("stderr = %q, want it to hold %q", errb.String(), want)
				}
			}
			if strings.Contains(errb.String(), staticToken("alice")) || strings.Contains(errb.String(), "short-token") {
				t.Errorf("stderr repeats a token: %q", errb.String())
			}
			if out.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", out.String())
			}
			if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("serve created %s although it did not start (stat: %v)", db, err)
			}
		})
	}
}

// TestBrokerServe_StartFailures: a broker that is configured and cannot
// start exits 1 and says why.
func TestBrokerServe_StartFailures(t *testing.T) {
	static := map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice")}

	t.Run("the database cannot be opened", func(t *testing.T) {
		setBrokerEnv(t, static)
		db := filepath.Join(t.TempDir(), "no-such-dir", "peerbus.db")
		var out, errb bytes.Buffer
		if code := dispatch([]string{"serve", "--db", db}, &out, &errb); code != 1 {
			t.Fatalf("serve exit %d, want 1 (stderr=%q)", code, errb.String())
		}
		if !strings.Contains(errb.String(), "peerbus: serve: open the database") {
			t.Errorf("stderr = %q, want the open failure", errb.String())
		}
	})

	t.Run("the address is taken", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = ln.Close() }()
		setBrokerEnv(t, static)
		t.Setenv(broker.EnvListen, ln.Addr().String())
		// PEERBUS_DB overrides --db.
		db := filepath.Join(t.TempDir(), "peerbus.db")
		t.Setenv(broker.EnvDB, db)
		var out, errb syncBuffer
		if code := dispatch([]string{"serve", "--db", filepath.Join(t.TempDir(), "unused.db")}, &out, &errb); code != 1 {
			t.Fatalf("serve exit %d, want 1 (stderr=%q)", code, errb.String())
		}
		if !strings.Contains(errb.String(), "peerbus: serve: broker: listen on "+ln.Addr().String()) {
			t.Errorf("stderr = %q, want the listen failure", errb.String())
		}
		if _, err := os.Stat(db); err != nil {
			t.Errorf("the database named by %s was not used: %v", broker.EnvDB, err)
		}
		if strings.Contains(out.String(), "shut down cleanly") {
			t.Errorf("stdout = %q after a failed start", out.String())
		}
	})
}

// TestAssembledBroker_StaticOnFreshDatabase is the smoke test of the wiring:
// the broker assembled the way `serve` assembles it answers info without a
// token and whoami with a token of the static configuration, on a database
// that did not exist.
func TestAssembledBroker_StaticOnFreshDatabase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	b, log := assemble(t, db, map[string]string{
		broker.EnvStaticTokens: "alice:" + staticToken("alice") + ", Bob:" + staticToken("bob"),
	})
	srv := httptest.NewServer(b.svc.Handler())
	t.Cleanup(srv.Close)

	info := getInfo(t, srv.URL)
	if info.ProtocolVersion != wire.ProtocolVersion || info.Auth.Provider != identity.ProviderStatic || info.Auth.DeviceFlow {
		t.Errorf("info = %+v, want v2 with the static provider", info)
	}
	for _, login := range []string{"alice", "bob"} {
		if status, got := whoami(t, srv.URL, staticToken(login)); status != http.StatusOK || got != login {
			t.Errorf("whoami of %s = %d %q", login, status, got)
		}
	}
	if status, _ := whoami(t, srv.URL, staticToken("carol")); status != http.StatusUnauthorized {
		t.Errorf("whoami with a token that is not configured = %d, want 401", status)
	}
	if events := auditEvents(t, b.store); len(events) != 0 {
		t.Errorf("a fresh start wrote audit events: %v", events)
	}
	if !strings.Contains(log.String(), `msg="broker ready"`) || !strings.Contains(log.String(), "provider=static") {
		t.Errorf("the log does not report the start:\n%s", log.String())
	}
	if strings.Contains(log.String(), staticToken("alice")) {
		t.Errorf("the log holds a token:\n%s", log.String())
	}
}

// TestAssembledBroker_OAuthLogLine: the start says whether the OAuth facade
// is on, with the issuer, or off, with the reason.
func TestAssembledBroker_OAuthLogLine(t *testing.T) {
	tokens := "alice:" + staticToken("alice")
	for name, tc := range map[string]struct {
		env  map[string]string
		want []string
	}{
		"on":            {map[string]string{broker.EnvPublicURL: "https://broker.example/"}, []string{`msg="oauth on"`, "issuer=https://broker.example"}},
		"no public url": {nil, []string{`msg="oauth off"`, `reason="no ` + broker.EnvPublicURL + `"`}},
		"mcp off": {
			map[string]string{broker.EnvPublicURL: "https://broker.example", broker.EnvMCP: "off"},
			[]string{`msg="oauth off"`, "the remote MCP is off"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{broker.EnvStaticTokens: tokens}
			for k, v := range tc.env {
				env[k] = v
			}
			_, log := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"), env)
			for _, want := range tc.want {
				if !strings.Contains(log.String(), want) {
					t.Errorf("the log lacks %q:\n%s", want, log.String())
				}
			}
		})
	}
}

// TestAssembledBroker_GitHub: the GitHub provider is built from the
// configuration, device flow included.
func TestAssembledBroker_GitHub(t *testing.T) {
	b, _ := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"), map[string]string{
		broker.EnvGitHubClientID:     "Iv1.0123456789abcdef",
		broker.EnvGitHubAllowedUsers: "alice",
		broker.EnvGitHubURL:          "http://127.0.0.1:1",
		broker.EnvGitHubAPIURL:       "http://127.0.0.1:1",
	})
	if info := b.svc.Info(); info.Auth.Provider != identity.ProviderGitHub || !info.Auth.DeviceFlow {
		t.Errorf("info = %+v, want the github provider with a device flow", info)
	}

	// A URL the provider refuses stops the assembly, and the store it opened
	// is closed again.
	setBrokerEnv(t, map[string]string{
		broker.EnvGitHubClientID:     "Iv1.0123456789abcdef",
		broker.EnvGitHubAllowedUsers: "alice",
		broker.EnvGitHubURL:          "ftp://github.example",
	})
	cfg, err := broker.LoadConfig(broker.Config{DBPath: filepath.Join(t.TempDir(), "peerbus.db")})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := assembleBroker(context.Background(), cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "the github provider") {
		t.Errorf("assembleBroker with a bad GitHub URL = %v, want an error of the provider", err)
	}
}

// TestAssembledBroker_MigrationIsAuditedThoughTheStartFails: the conversion
// of a v1 database cannot be undone, and the next start finds nothing to
// convert. So the migrate event is in the audit log as soon as the database
// is converted, also when what comes after it (here: the identity provider)
// makes the start fail, and a later start adds no second one.
func TestAssembledBroker_MigrationIsAuditedThoughTheStartFails(t *testing.T) {
	db := buildV1(t)
	wantAudit := append(slices.Clone(v1AuditEvents), `{"event":"migrate","from":1,"to":2,"dropped_messages":3}`)

	setBrokerEnv(t, map[string]string{
		broker.EnvGitHubClientID:     "client-id",
		broker.EnvGitHubAllowedUsers: "alice",
		broker.EnvGitHubURL:          "ftp://github.example", // the provider refuses it
	})
	cfg, err := broker.LoadConfig(broker.Config{DBPath: db})
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := assembleBroker(context.Background(), cfg, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), "the github provider") {
		t.Fatalf("assembleBroker = %v, want it to fail at the provider", err)
	}
	st, err := store.OpenAudit(db)
	if err != nil {
		t.Fatal(err)
	}
	got := auditEvents(t, st)
	_ = st.Close()
	if !slices.Equal(got, wantAudit) {
		t.Fatalf("audit events after the failed start = %v, want the migrate event at the end: %v", got, wantAudit)
	}

	b, _ := assemble(t, db, map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice")})
	if got := auditEvents(t, b.store); !slices.Equal(got, wantAudit) {
		t.Fatalf("audit events after the next start = %v, want %v", got, wantAudit)
	}
}

// TestAssembledBroker_MigratesV1: `serve` converts a v1 database when it
// starts. The v1 queue is gone, the audit chain is kept and gets the migrate
// event, and it still verifies. The next start finds nothing to convert.
func TestAssembledBroker_MigratesV1(t *testing.T) {
	db := buildV1(t)
	if got := v1State(t, db); got != v1Untouched {
		t.Fatalf("the fixture holds %q, want %q", got, v1Untouched)
	}
	env := map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice")}
	b, log := assemble(t, db, env)

	wantAudit := append(slices.Clone(v1AuditEvents), `{"event":"migrate","from":1,"to":2,"dropped_messages":3}`)
	if got := auditEvents(t, b.store); !slices.Equal(got, wantAudit) {
		t.Errorf("audit events = %v, want %v", got, wantAudit)
	}
	if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "dropped_messages=3") {
		t.Errorf("the log does not report the conversion:\n%s", log.String())
	}
	srv := httptest.NewServer(b.svc.Handler())
	if status, got := whoami(t, srv.URL, staticToken("alice")); status != http.StatusOK || got != "alice" {
		t.Errorf("whoami on the converted database = %d %q", status, got)
	}
	srv.Close()
	b.close()

	again, log := assemble(t, db, env)
	if got := auditEvents(t, again.store); !slices.Equal(got, wantAudit) {
		t.Errorf("audit events after the second start = %v, want %v", got, wantAudit)
	}
	if strings.Contains(log.String(), "converted") {
		t.Errorf("the second start reports a conversion:\n%s", log.String())
	}
	again.close()

	// The command sees the chain as intact, too.
	var out, errb bytes.Buffer
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 0 {
		t.Errorf("audit verify exit %d (stdout=%q stderr=%q)", code, out.String(), errb.String())
	}
}

// TestAssembledBroker_StaticTakesLoginOver: a login that GitHub admitted and
// that is in the static configuration now changes hands when the broker
// starts. What its former holder had is gone, and the audit log says so.
func TestAssembledBroker_StaticTakesLoginOver(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	for _, id := range []store.Identity{
		{Login: "alice", Provider: identity.ProviderGitHub, Subject: "1001", Via: identity.ViaUser},
		{Login: "bob", Provider: identity.ProviderGitHub, Subject: "2002", Via: identity.ViaUser},
	} {
		if _, _, err := st.UpsertIdentity(id); err != nil {
			t.Fatalf("UpsertIdentity(%s): %v", id.Login, err)
		}
	}
	oldTokens := map[string]string{}
	for _, login := range []string{"alice", "bob"} {
		oldTokens[login] = "github-era-token-of-" + login + "-" + strings.Repeat("y", 24)
		if _, err := st.CreateToken(store.Token{Hash: identity.HashToken(oldTokens[login]), Login: login, Label: "login"}); err != nil {
			t.Fatalf("CreateToken(%s): %v", login, err)
		}
	}
	for _, session := range []struct{ login, name string }{{"alice", "desk"}, {"alice", "laptop"}, {"bob", "desk"}} {
		if _, _, err := st.EnsureSession(store.SessionKey{Login: session.login, Name: session.name}, false); err != nil {
			t.Fatalf("EnsureSession(%s/%s): %v", session.login, session.name, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	b, log := assemble(t, db, map[string]string{broker.EnvStaticTokens: "alice:" + staticToken("alice")})
	wantAudit := []string{
		`{"event":"token_revoke","login":"alice","reason":"provider_changed"}`,
		`{"event":"session_delete","session":"alice/desk","reason":"provider_changed"}`,
		`{"event":"session_delete","session":"alice/laptop","reason":"provider_changed"}`,
	}
	if got := auditEvents(t, b.store); !slices.Equal(got, wantAudit) {
		t.Errorf("audit events = %v, want %v", got, wantAudit)
	}
	if _, err := b.store.LookupToken(identity.HashToken(oldTokens["alice"])); !errors.Is(err, store.ErrUnknownToken) {
		t.Errorf("LookupToken(alice's old token) = %v, want ErrUnknownToken", err)
	}
	sessions, err := b.store.ListSessions(time.Time{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	var peers []string
	for _, session := range sessions {
		peers = append(peers, session.Key().Peer())
	}
	if want := []string{"bob/desk"}; !slices.Equal(peers, want) {
		t.Errorf("sessions after the start = %v, want %v", peers, want)
	}
	if id, err := b.store.GetIdentity("alice"); err != nil || id.Provider != identity.ProviderStatic {
		t.Errorf("identity of alice = %+v, %v, want one of the static provider", id, err)
	}

	srv := httptest.NewServer(b.svc.Handler())
	t.Cleanup(srv.Close)
	if status, got := whoami(t, srv.URL, staticToken("alice")); status != http.StatusOK || got != "alice" {
		t.Errorf("whoami with the static token = %d %q", status, got)
	}
	// The tokens of the GitHub days are refused: alice's is gone, bob's
	// belongs to an identity of another provider.
	for login, token := range oldTokens {
		if status, _ := whoami(t, srv.URL, token); status != http.StatusUnauthorized {
			t.Errorf("whoami with the old token of %s = %d, want 401", login, status)
		}
	}
	if !strings.Contains(log.String(), `msg="login changed hands" login=alice reason=provider_changed`) {
		t.Errorf("the log does not report the hand-over:\n%s", log.String())
	}
}

// TestServe_GracefulShutdown: `serve` listens where it is told to, answers
// the API, and when it is told to stop it shuts down and exits 0.
func TestServe_GracefulShutdown(t *testing.T) {
	db := filepath.Join(t.TempDir(), "peerbus.db")
	setBrokerEnv(t, map[string]string{
		broker.EnvListen:       "127.0.0.1:0",
		broker.EnvStaticTokens: "alice:" + staticToken("alice"),
		cli.EnvHMACSecret:      strings.Repeat("s", 32),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout syncBuffer
	stderr := newAddrWatcher()
	exit := make(chan int, 1)
	go func() { exit <- serveUntil(ctx, []string{"--db", db}, &stdout, stderr) }()

	var base string
	select {
	case addr := <-stderr.addrs:
		base = "http://" + addr
	case code := <-exit:
		t.Fatalf("serve exited %d before it listened (stderr=%q)", code, stderr.String())
	case <-time.After(testTimeout):
		t.Fatalf("serve never listened (stderr=%q)", stderr.String())
	}
	if info := getInfo(t, base); info.Auth.Provider != identity.ProviderStatic {
		t.Errorf("info = %+v", info)
	}
	if status, got := whoami(t, base, staticToken("alice")); status != http.StatusOK || got != "alice" {
		t.Errorf("whoami = %d %q", status, got)
	}

	cancel()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("serve exit %d after a shutdown, want 0 (stderr=%q)", code, stderr.String())
		}
	case <-time.After(testTimeout):
		t.Fatal("serve did not return after its context ended")
	}
	if !strings.Contains(stdout.String(), "peerbus: shut down cleanly") {
		t.Errorf("stdout = %q, want the clean-shutdown line", stdout.String())
	}
	log := stderr.String()
	if !strings.Contains(log, cli.EnvHMACSecret+" is set, but the broker does not use it") {
		t.Errorf("stderr does not warn about the HMAC secret:\n%s", log)
	}
	if strings.Contains(log, staticToken("alice")) || strings.Contains(log, strings.Repeat("s", 32)) {
		t.Errorf("stderr holds a secret:\n%s", log)
	}
	// The store is closed: the database opens again, with what serve wrote.
	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("store.Open after the shutdown: %v", err)
	}
	defer func() { _ = st.Close() }()
	if id, err := st.GetIdentity("alice"); err != nil || id.Provider != identity.ProviderStatic {
		t.Errorf("identity of alice = %+v, %v", id, err)
	}
}

// TestBrokerSecretWarning: the broker never needs the end-to-end HMAC secret,
// so having it in the broker's environment draws a warning and an empty one
// does not.
func TestBrokerSecretWarning(t *testing.T) {
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	if w := brokerSecretWarning(getenv); w != "" {
		t.Fatalf("warning without the secret set: %q", w)
	}
	env[cli.EnvHMACSecret] = strings.Repeat("x", 32)
	if w := brokerSecretWarning(getenv); !strings.Contains(w, cli.EnvHMACSecret) || !strings.Contains(w, "does not use it") {
		t.Fatalf("warning = %q, want one naming %s", w, cli.EnvHMACSecret)
	}
}

// TestBrokerAuditVerify: `audit` without `verify` is a usage error; `audit
// verify` reports an intact chain on an existing store and exits 0; on a path
// that holds no database it exits 2 and does not create one.
func TestBrokerAuditVerify(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "peerbus.db")

	var out, errb bytes.Buffer
	if code := dispatch([]string{"audit", "--db", db}, &out, &errb); code != 2 {
		t.Fatalf("`audit` without verb exit %d, want 2", code)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 2 {
		t.Fatalf("`audit verify` on a missing database exit %d, want 2 (stdout=%q)", code, out.String())
	}
	if !strings.Contains(errb.String(), "open store") || out.Len() != 0 {
		t.Fatalf("stderr = %q, stdout = %q, want an open error and no verdict", errb.String(), out.String())
	}
	if _, err := os.Stat(db); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("`audit verify` created %s (stat: %v)", db, err)
	}

	st, err := store.Open(db)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	app := audit.NewAppender(st)
	for _, ev := range []string{`{"kind":"login","login":"alice"}`, `{"kind":"session_create","session":"alice/laptop"}`} {
		if _, err := app.Append([]byte(ev)); err != nil {
			t.Fatalf("audit append: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 0 {
		t.Fatalf("`audit verify` exit %d, want 0 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "audit chain OK") {
		t.Fatalf("stdout = %q, want 'audit chain OK'", out.String())
	}

	// --db is honoured on either side of the verb; anything else after the
	// verb is a usage error.
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"audit", "--db", db, "verify"}, 0},
		{[]string{"audit", "verify", "--db", filepath.Join(dir, "other.db")}, 2},
		{[]string{"audit", "--db", filepath.Join(dir, "other.db"), "verify", "--db", db}, 0},
		{[]string{"audit", "verify", "--db", db, "extra"}, 2},
		{[]string{"audit", "verify", "--no-such-flag"}, 2},
		{[]string{"audit", "--no-such-flag", "verify"}, 2},
	} {
		out.Reset()
		errb.Reset()
		if code := dispatch(tc.args, &out, &errb); code != tc.want {
			t.Fatalf("%v exit %d, want %d (stdout=%q stderr=%q)", tc.args, code, tc.want, out.String(), errb.String())
		}
	}

	// A tampered row is reported as a break with exit 1. The tampering goes
	// through the same audit-only open path the command uses.
	ro, err := store.OpenAudit(db)
	if err != nil {
		t.Fatalf("store.OpenAudit: %v", err)
	}
	if err := ro.AuditTamper(1, []byte(`{"kind":"forged"}`), "00"); err != nil {
		t.Fatalf("AuditTamper: %v", err)
	}
	if err := ro.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	out.Reset()
	errb.Reset()
	if code := dispatch([]string{"audit", "verify", "--db", db}, &out, &errb); code != 1 {
		t.Fatalf("`audit verify` on a tampered chain exit %d, want 1 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "audit chain BROKEN") {
		t.Fatalf("stdout = %q, want 'audit chain BROKEN'", out.String())
	}
}

// testPublicKey returns a fresh ed25519 public key in authorized_keys form.
func testPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// TestBrokerKeyTokenWarning: a GitHub broker without an org token is warned
// about its key lookups; a broker with a token, and a static one, are not.
func TestBrokerKeyTokenWarning(t *testing.T) {
	github := broker.Config{GitHubClientID: "Iv1.0123456789abcdef", GitHubAllowedUsers: []string{"alice"}}
	if w := brokerKeyTokenWarning(github); !strings.Contains(w, broker.EnvGitHubOrgToken) || !strings.Contains(w, "60") {
		t.Errorf("warning for a github broker without a token = %q, want it to name %s and the limit", w, broker.EnvGitHubOrgToken)
	}
	github.GitHubOrgToken = "org-token"
	if w := brokerKeyTokenWarning(github); w != "" {
		t.Errorf("warning for a github broker with a token = %q, want none", w)
	}
	if w := brokerKeyTokenWarning(broker.Config{StaticTokens: "alice:" + staticToken("alice")}); w != "" {
		t.Errorf("warning for a static broker = %q, want none", w)
	}
	if w := brokerKeyTokenWarning(broker.Config{}); w != "" {
		t.Errorf("warning for a broker with no provider = %q, want none", w)
	}
}

// TestBrokerServe_NoTokenWarning: serve prints the warning for a GitHub
// broker without a token before it starts, and not for one with a token.
func TestBrokerServe_NoTokenWarning(t *testing.T) {
	env := map[string]string{
		broker.EnvGitHubClientID: "Iv1.0123456789abcdef", broker.EnvGitHubAllowedUsers: "alice",
		broker.EnvListen: "127.0.0.1:0",
	}
	for _, withToken := range []bool{false, true} {
		e := maps.Clone(env)
		if withToken {
			e[broker.EnvGitHubOrgToken] = "org-token"
		}
		setBrokerEnv(t, e)
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // the broker stops as soon as it has started
		var out, errb bytes.Buffer
		// exit 0 shows the serve got as far as the warning would be, so no
		// warning in the with-token run is no early failure
		if code := serveUntil(ctx, []string{"--db", filepath.Join(t.TempDir(), "peerbus.db")}, &out, &errb); code != 0 {
			t.Fatalf("with a token = %v: serve exited %d, want 0; stderr:\n%s", withToken, code, errb.String())
		}
		if got := strings.Contains(errb.String(), "warning: "+broker.EnvGitHubOrgToken); got == withToken {
			t.Errorf("with a token = %v: warning printed = %v, stderr:\n%s", withToken, got, errb.String())
		}
	}
}

// TestAssembledBroker_Signing: the info of the broker reports the signing
// switch, and a static broker answers for its configured keys.
func TestAssembledBroker_Signing(t *testing.T) {
	pub := testPublicKey(t)
	b, _ := assemble(t, filepath.Join(t.TempDir(), "peerbus.db"), map[string]string{
		broker.EnvStaticTokens:  "alice:" + staticToken("alice"),
		broker.EnvStaticKeys:    "Alice=" + pub,
		broker.EnvRequireSigned: "on",
	})
	info := b.svc.Info()
	if !info.Signing.RequireSigned || !slices.Equal(info.Signing.Algorithms, []string{wire.AlgHMAC, wire.AlgSSHSig}) {
		t.Errorf("signing = %+v, want require_signed with both algorithms", info.Signing)
	}
	set, err := b.svc.KeyResolver().Keys(context.Background(), "alice", "")
	if err != nil || len(set.Keys) != 1 {
		t.Errorf("Keys(alice) = %+v, %v, want the configured key", set, err)
	}
}
