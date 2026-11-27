//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	_ "modernc.org/sqlite" // the driver that edits the broker's database in the tampering test
)

// sharedSecret is an HMAC secret of more than the minimum length.
var sharedSecret = strings.Repeat("shared-secret-", 3)

// statusJSON is the part of `peerbus status --json` these tests read.
type statusJSON struct {
	Broker struct {
		Reachable bool   `json:"reachable"`
		Provider  string `json:"provider"`
	} `json:"broker"`
	Identity struct {
		LoggedIn bool   `json:"logged_in"`
		Login    string `json:"login"`
	} `json:"identity"`
}

// status runs `peerbus status --json` and decodes it. status exits 0 whether
// or not the user is logged in, because the report is the answer.
func (u *user) status() statusJSON {
	u.t.Helper()
	var s statusJSON
	if err := json.Unmarshal([]byte(u.must("status", "--json").stdout), &s); err != nil {
		u.t.Fatalf("status --json is not JSON: %v", err)
	}
	return s
}

// whoAmI asks the broker who a token belongs to, as a client other than the
// CLI would.
func whoAmI(t testing.TB, url, token string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	who, err := client.New(url, token).WhoAmI(ctx)
	if err != nil {
		return "", err
	}
	return who.Login, nil
}

// requireUnauthorized fails the test unless err is the broker's refusal of a
// token.
func requireUnauthorized(t testing.TB, what string, err error) {
	t.Helper()
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeUnauthorized {
		t.Fatalf("%s: want an unauthorized error from the broker, got %v", what, err)
	}
}

// ---- login --------------------------------------------------------------------

func TestLoginGitHub(t *testing.T) {
	gh := githubfake.New(t)
	gh.SetInterval(1)
	gh.AddUser("alice", 1, "example-org")
	gh.AddUser("bob", 2, "example-org")
	gh.AddUser("mallory", 3, "other-org")
	b := startBroker(t, withGitHub(gh))

	alice := newUser(t, b, "alice")
	t.Run("device flow logs in and status shows the identity", func(t *testing.T) {
		res := alice.loginGitHub(gh, "alice")
		if res.code != 0 || !strings.Contains(res.stdout, "as alice") {
			t.Fatalf("login: exit %d\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
		}
		st := alice.status()
		if !st.Identity.LoggedIn || st.Identity.Login != "alice" || st.Broker.Provider != "github" {
			t.Fatalf("status after login: %+v", st)
		}
	})

	t.Run("a non-member is refused", func(t *testing.T) {
		mallory := newUser(t, b, "mallory")
		res := mallory.loginGitHub(gh, "mallory")
		if res.code != 1 || !strings.Contains(res.stderr, "not allowed") {
			t.Fatalf("login of a non-member: exit %d, want 1 and \"not allowed\"\nstderr:\n%s", res.code, res.stderr)
		}
		if st := mallory.status(); st.Identity.LoggedIn {
			t.Fatalf("a refused login left the user logged in: %+v", st)
		}
	})

	t.Run("logout revokes the stored token", func(t *testing.T) {
		token := alice.token()
		if login, err := whoAmI(t, b.url, token); err != nil || login != "alice" {
			t.Fatalf("the token does not work before logout: %q, %v", login, err)
		}
		if res := alice.must("logout"); !strings.Contains(res.stdout, "logged out") {
			t.Fatalf("logout printed %q", res.stdout)
		}
		_, err := whoAmI(t, b.url, token)
		requireUnauthorized(t, "the token after logout", err)
		if st := alice.status(); st.Identity.LoggedIn {
			t.Fatalf("status after logout: %+v", st)
		}
	})

	t.Run("logout leaves a PEERBUS_TOKEN of another login working", func(t *testing.T) {
		second := newUser(t, b, "alice")
		if res := second.loginGitHub(gh, "alice"); res.code != 0 {
			t.Fatalf("second login: exit %d: %s", res.code, res.stderr)
		}
		bob := newUser(t, b, "bob")
		if res := bob.loginGitHub(gh, "bob"); res.code != 0 {
			t.Fatalf("bob's login: exit %d: %s", res.code, res.stderr)
		}
		aliceToken, bobToken := second.token(), bob.token()

		second.withEnv("PEERBUS_TOKEN=" + bobToken)
		res := second.must("logout")
		if !strings.Contains(res.stderr, "PEERBUS_TOKEN") {
			t.Fatalf("logout did not say that PEERBUS_TOKEN was left alone:\n%s", res.stderr)
		}
		_, err := whoAmI(t, b.url, aliceToken)
		requireUnauthorized(t, "the stored token of the logged-out login", err)
		if login, err := whoAmI(t, b.url, bobToken); err != nil || login != "bob" {
			t.Fatalf("the token from PEERBUS_TOKEN was revoked: %q, %v", login, err)
		}
		// and the CLI keeps working with it
		second.must("topic", "list")
	})
}

func TestLoginStatic(t *testing.T) {
	b := startBroker(t, withStatic("alice"))

	t.Run("token on stdin", func(t *testing.T) {
		u := newUser(t, b, "alice")
		u.loginStatic()
		st := u.status()
		if !st.Identity.LoggedIn || st.Identity.Login != "alice" || st.Broker.Provider != "static" {
			t.Fatalf("status after a static login: %+v", st)
		}
	})

	t.Run("a wrong token is refused and nothing is stored", func(t *testing.T) {
		u := newUser(t, b, "alice")
		s := u.spec("login", "--url", b.url, "--token-stdin")
		s.stdin, s.hasStdin = "not-a-token-"+strings.Repeat("x", 32)+"\n", true
		res := runSpec(t, s)
		if res.code != 1 || !strings.Contains(res.stderr, "did not accept the token") {
			t.Fatalf("login with a wrong token: exit %d\nstderr:\n%s", res.code, res.stderr)
		}
		if st := u.status(); st.Identity.LoggedIn {
			t.Fatalf("a refused token was stored: %+v", st)
		}
	})
}

// ---- surfaces -----------------------------------------------------------------

// endpoint is one client surface logged in as one session: what it sends and
// how it shows what it received.
type endpoint struct {
	name string
	peer string
	// sending
	post      func(topic, text string)
	direct    func(to, text string)
	broadcast func(text string)
	// receiving: subscribe is called for a topic before start, start before
	// anything is sent, and collect returns the messages once n have
	// arrived, after a last look that no duplicate follows.
	subscribe func(topic string)
	start     func()
	collect   func(n int) []shown
}

// endpointFactory builds an endpoint for a login and a session name.
type endpointFactory func(t *testing.T, b *broker, login, session string) *endpoint

// cliSend fills the sending side of an endpoint with `peerbus send`.
func cliSend(u *user, e *endpoint) {
	e.post = func(topic, text string) { u.must("send", "--topic", topic, text) }
	e.direct = func(to, text string) { u.must("send", "--to", to, text) }
	e.broadcast = func(text string) { u.must("send", "--broadcast", text) }
}

// toolSend fills the sending side of an endpoint with the bus_* tools.
func toolSend(h *mcpHost, e *endpoint) {
	e.post = func(topic, text string) {
		h.mustCall("bus_publish", map[string]any{"topic": topic, "body": sentText(text)})
	}
	e.direct = func(to, text string) {
		h.mustCall("bus_send", map[string]any{"to": to, "body": sentText(text)})
	}
	e.broadcast = func(text string) {
		h.mustCall("bus_broadcast", map[string]any{"body": sentText(text)})
	}
}

// subscribeTool subscribes through bus_subscribe from the start of a topic.
func subscribeTool(h *mcpHost) func(string) {
	return func(topic string) {
		h.mustCall("bus_subscribe", map[string]any{"topic": topic, "from": "start"})
	}
}

// cliEndpoint is the CLI: `send`, and `pull` to receive.
func cliEndpoint(t *testing.T, b *broker, login, session string) *endpoint {
	u := staticUser(t, b, login, session)
	e := &endpoint{name: "cli pull", peer: u.peer(), start: func() {}}
	cliSend(u, e)
	e.subscribe = func(topic string) { u.must("subscribe", topic, "--from", "start") }
	e.collect = func(n int) []shown {
		var all []shown
		eventually(t, fmt.Sprintf("pull to return %d messages", n), func() bool {
			all = append(all, u.pull()...)
			return len(all) >= n
		})
		return append(all, u.pull()...) // a duplicate would show here
	}
	return e
}

// cliFollowEndpoint is the CLI receiving with `pull --follow`.
func cliFollowEndpoint(t *testing.T, b *broker, login, session string) *endpoint {
	u := staticUser(t, b, login, session)
	e := &endpoint{name: "cli follow", peer: u.peer()}
	cliSend(u, e)
	var f *follower
	e.subscribe = func(topic string) { u.must("subscribe", topic, "--from", "start") }
	e.start = func() { f = u.follow() }
	e.collect = func(n int) []shown { return f.waitCount(n) }
	return e
}

// ccEndpoint is the claude/channel adapter: the tools send, pushes receive.
func ccEndpoint(t *testing.T, b *broker, login, session string) *endpoint {
	u := staticUser(t, b, login, session)
	h := u.startAdapter("cc")
	h.handshake()
	h.waitNotice()
	e := &endpoint{name: "cc", peer: u.peer(), start: func() {}}
	toolSend(h, e)
	e.subscribe = subscribeTool(h)
	e.collect = func(n int) []shown {
		h.waitPushes(n)
		h.request("ping", nil) // every push written before the answer has been read
		return h.messages()
	}
	return e
}

// genericEndpoint is the plain stdio adapter: the tools send, bus_drain
// receives.
func genericEndpoint(t *testing.T, b *broker, login, session string) *endpoint {
	u := staticUser(t, b, login, session)
	h := u.startAdapter("generic")
	h.handshake()
	e := &endpoint{name: "generic", peer: u.peer(), start: func() {}}
	toolSend(h, e)
	e.subscribe = subscribeTool(h)
	e.collect = func(n int) []shown {
		all := h.drainCount(n)
		return append(all, h.drain()...)
	}
	return e
}

// TestSurfaceCombinations sends a topic, a direct and a broadcast message
// from one surface to another through the real broker and checks that the
// receiver shows both messages, once, in order, with the sender, the kind
// and the tier the sender's surface implies.
func TestSurfaceCombinations(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob"))
	combos := []struct {
		name     string
		from, to endpointFactory
	}{
		{"cli to cc push", cliEndpoint, ccEndpoint},
		{"cc tool to cli pull", ccEndpoint, cliEndpoint},
		{"generic bus_publish to cli follow", genericEndpoint, cliFollowEndpoint},
		{"cli to generic bus_drain", cliEndpoint, genericEndpoint},
		{"cc to cc between two logins", ccEndpoint, ccEndpoint},
	}
	for i, combo := range combos {
		for _, kind := range []wire.Kind{wire.KindTopic, wire.KindDirect, wire.KindBroadcast} {
			t.Run(fmt.Sprintf("%s/%s", combo.name, kind), func(t *testing.T) {
				prefix := fmt.Sprintf("c%d-%s", i, kind)
				receiver := combo.to(t, b, "bob", prefix+"-rcv")
				sender := combo.from(t, b, "alice", prefix+"-snd")
				topic := "e2e/" + prefix
				if kind == wire.KindTopic {
					receiver.subscribe(topic)
				}
				receiver.start()

				first, second := "first-"+prefix, "second-"+prefix
				for _, text := range []string{first, second} {
					switch kind {
					case wire.KindTopic:
						sender.post(topic, text)
					case wire.KindDirect:
						sender.direct(receiver.peer, text)
					default:
						sender.broadcast(text)
					}
				}

				got := receiver.collect(2)
				requireTexts(t, receiver.name+" received", got, first, second)
				for _, g := range got {
					if g.from != sender.peer || g.kind != string(kind) || g.tier != string(trust.TierAttested) {
						t.Fatalf("%s: a message arrived with from=%q kind=%q tier=%q, want from=%q kind=%q tier=attested\n%s",
							receiver.name, g.from, g.kind, g.tier, sender.peer, kind, describe(got))
					}
					if kind == wire.KindTopic && g.topic != topic {
						t.Fatalf("%s: topic %q, want %q", receiver.name, g.topic, topic)
					}
				}
			})
		}
	}
}

// ---- durable replay -----------------------------------------------------------

func TestDurableReplay(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob", "carol"))
	const topic = "conflict/widgets/12+15"
	alice := staticUser(t, b, "alice", "early")
	bodies := []string{"history-1", "history-2", "history-3"}
	for _, text := range bodies {
		alice.must("send", "--topic", topic, text)
	}

	t.Run("a session created later reads the whole topic with the CLI", func(t *testing.T) {
		bob := staticUser(t, b, "bob", "late-cli")
		bob.must("subscribe", topic, "--from", "start")
		requireTexts(t, "pull", bob.pull(), bodies...)
	})

	t.Run("a cc adapter that starts later replays the topic", func(t *testing.T) {
		carol := staticUser(t, b, "carol", "late-cc")
		h := carol.startAdapter("cc")
		h.handshake()
		h.mustCall("bus_subscribe", map[string]any{"topic": topic, "from": "start"})
		got := h.waitPushes(len(bodies))
		requireTexts(t, "cc pushes", got, bodies...)
		for _, g := range got {
			if g.from != alice.peer() || g.topic != topic {
				t.Fatalf("a replayed push has from=%q topic=%q\n%s", g.from, g.topic, describe(got))
			}
		}
		h.stop()
	})
}

// ---- restart ------------------------------------------------------------------

func TestBrokerRestart(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob", "dave"))
	const topic = "restart/topic"
	alice := staticUser(t, b, "alice", "sender")
	alice.must("topic", "create", topic)
	bob := staticUser(t, b, "bob", "follower")
	dave := staticUser(t, b, "dave", "puller")
	bob.must("subscribe", topic, "--from", "start")
	dave.must("subscribe", topic, "--from", "start")
	follow := bob.follow()

	alice.must("send", "--topic", topic, "before-restart")
	follow.waitCount(1)

	b.restart()
	alice.must("send", "--topic", topic, "after-restart")

	// the follow, never restarted, reattaches on its own and prints each
	// message once
	requireTexts(t, "the follow across the restart", follow.waitCount(2), "before-restart", "after-restart")
	// what was posted before the restart is still there for a puller that
	// was not attached
	requireTexts(t, "pull after the restart", dave.pull(), "before-restart", "after-restart")
	if got := follow.messages(); len(got) != 2 {
		t.Fatalf("the follow printed %d messages, want 2\n%s", len(got), describe(got))
	}
	follow.stop()
}

// ---- signatures ---------------------------------------------------------------

// tamperPayload rewrites the payload text of the one stored message that
// contains from, which is what an attacker with the broker's disk could do.
// The broker must not be running.
func tamperPayload(t *testing.T, dbPath, from, to string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("open the database: %v", err)
	}
	defer func() { _ = db.Close() }()
	res, err := db.Exec(`UPDATE messages
		SET payload = CAST(replace(CAST(payload AS TEXT), ?, ?) AS BLOB)
		WHERE instr(CAST(payload AS TEXT), ?) > 0`, from, to, from)
	if err != nil {
		t.Fatalf("tamper with the payload: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("tampered with %d messages (%v), want exactly 1", n, err)
	}
}

func TestSignatures(t *testing.T) {
	b := startBroker(t, withStatic("alice", "bob", "carol", "dave"))
	alice := staticUser(t, b, "alice", "signer")
	bob := staticUser(t, b, "bob", "with-secret")
	carol := staticUser(t, b, "carol", "no-secret")
	for _, u := range []*user{alice, bob} {
		u.setSecret(sharedSecret)
	}

	t.Run("tiers", func(t *testing.T) {
		const topic = "sig/tiers"
		alice.must("send", "--topic", topic, "signed-text")
		bob.must("subscribe", topic, "--from", "start")
		carol.must("subscribe", topic, "--from", "start")

		withSecret := bob.pull()
		requireTexts(t, "the receiver with the secret", withSecret, "signed-text")
		if withSecret[0].tier != string(trust.TierSigned) {
			t.Fatalf("with the secret the tier is %q, want signed\n%s", withSecret[0].tier, describe(withSecret))
		}
		without := carol.pull()
		requireTexts(t, "the receiver without the secret", without, "signed-text")
		if without[0].tier != string(trust.TierAttested) || without[0].note == "" {
			t.Fatalf("without the secret the tier is %q (note %q), want attested with a note\n%s",
				without[0].tier, without[0].note, describe(without))
		}
	})

	t.Run("a record edited in the database is dropped", func(t *testing.T) {
		const topic = "sig/tamper"
		alice.must("send", "--topic", topic, "genuine-1")

		b.stop()
		tamperPayload(t, b.db, "genuine-1", "forged-one")
		b.launch()

		alice.must("send", "--topic", topic, "genuine-2")

		// the CLI
		bob.must("subscribe", topic, "--from", "start")
		res := bob.must("pull", "--json")
		got := parsePulled(t, res.stdout)
		requireTexts(t, "the CLI after the tampering", got, "genuine-2")
		if got[0].tier != string(trust.TierSigned) {
			t.Fatalf("the intact message has tier %q, want signed", got[0].tier)
		}
		if !strings.Contains(res.stderr, "dropped 1 invalid message") {
			t.Fatalf("the CLI did not report the dropped message:\n%s", res.stderr)
		}
		if strings.Contains(res.stdout, "forged-one") {
			t.Fatalf("the CLI printed the forged message:\n%s", res.stdout)
		}

		// the cc adapter: the forged record comes first in the log, so
		// once the intact one has been pushed the forged one is gone for
		// good
		dave := staticUser(t, b, "dave", "cc-with-secret")
		dave.setSecret(sharedSecret)
		h := dave.startAdapter("cc")
		h.handshake()
		h.mustCall("bus_subscribe", map[string]any{"topic": topic, "from": "start"})
		h.waitPushes(1)
		h.request("ping", nil)
		pushed := h.messages()
		requireTexts(t, "the cc adapter after the tampering", pushed, "genuine-2")
		for _, g := range pushed {
			if strings.Contains(g.text, "forged-one") || strings.Contains(g.text, "genuine-1") {
				t.Fatalf("the cc adapter pushed the forged message\n%s", describe(pushed))
			}
		}
		h.stop()
	})
}

// ---- operator -----------------------------------------------------------------

func TestOperatorTokenRevoke(t *testing.T) {
	gh := githubfake.New(t)
	gh.SetInterval(1)
	gh.AddUser("alice", 1, "example-org")
	gh.AddUser("bob", 2, "example-org")
	b := startBroker(t, withGitHub(gh))

	alice := newUser(t, b, "alice")
	if res := alice.loginGitHub(gh, "alice"); res.code != 0 {
		t.Fatalf("alice's login: exit %d: %s", res.code, res.stderr)
	}
	alice.use("watcher")
	bob := newUser(t, b, "bob")
	if res := bob.loginGitHub(gh, "bob"); res.code != 0 {
		t.Fatalf("bob's login: exit %d: %s", res.code, res.stderr)
	}
	bob.use("talker")

	follow := alice.follow()
	bob.must("send", "--to", alice.peer(), "still-allowed")
	follow.waitCount(1)

	// the operator revokes alice's tokens on the broker's host, next to the
	// running broker
	res := runPlain(t, "token", "revoke", "--login", "alice", "--db", b.db)
	if res.code != 0 || !strings.Contains(res.stdout, "revoked 1 token") {
		t.Fatalf("token revoke: exit %d\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
	}
	if list := runPlain(t, "token", "list", "--login", "alice", "--db", b.db); !strings.Contains(list.stdout, "revoked") {
		t.Fatalf("token list does not show the revocation:\n%s", list.stdout)
	}

	// the next call is refused with 401
	refused := alice.run("topic", "list")
	if refused.code != 1 || !strings.Contains(strings.ToLower(refused.stderr), "unauthorized") {
		t.Fatalf("a call with a revoked token: exit %d, want 1 and unauthorized\nstderr:\n%s", refused.code, refused.stderr)
	}
	_, err := whoAmI(t, b.url, alice.token())
	requireUnauthorized(t, "whoami with the revoked token", err)

	// the running follow ends on its own: the broker closes the stream at
	// its next keep-alive, and the client does not retry a refusal
	if code := follow.p.wait(2 * waitTimeout); code != 1 {
		t.Fatalf("the follow of a revoked token exited %d, want 1\nstderr:\n%s", code, follow.p.stderr.String())
	}

	// nobody else is touched
	bob.must("topic", "list")

	b.stop()
	b.verifyAudit()
}

// ---- upgrade ------------------------------------------------------------------

// buildV1Database creates a v1 database at path from the store's fixture
// schema: two peers, five queued messages and an audit chain of three events.
func buildV1Database(t *testing.T, path string) {
	t.Helper()
	schema, err := os.ReadFile(filepath.Join("..", "internal", "store", "testdata", "v1_schema.sql"))
	if err != nil {
		t.Fatalf("read the v1 schema: %v", err)
	}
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
	for i := range 5 {
		id := fmt.Sprintf("m%d", i+1)
		exec(`INSERT INTO messages (id, sender, recipient, envelope, delivered, acked, attempts, seq, ts)
			VALUES (?, 'alice', 'bob', ?, 0, 0, 0, ?, 1)`, id, []byte(`{"id":"`+id+`"}`), i)
	}
	exec(`INSERT INTO sender_seq (sender, next) VALUES ('alice', 5)`)
	if err := db.Close(); err != nil {
		t.Fatalf("close the v1 fixture: %v", err)
	}

	// the audit chain is written by the audit package, through the one open
	// path that accepts a v1 database
	st, err := store.OpenAudit(path)
	if err != nil {
		t.Fatalf("OpenAudit(v1 fixture): %v", err)
	}
	app := audit.NewAppender(st)
	for _, ev := range []string{`{"op":"register","peer":"alice"}`, `{"op":"register","peer":"bob"}`, `{"op":"deliver","id":"m1"}`} {
		if _, err := app.Append([]byte(ev)); err != nil {
			t.Fatalf("append to the v1 audit log: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close the v1 fixture: %v", err)
	}
}

// snapshot is the content hash of every file in dir, by name.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string)
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return out
}

func sameSnapshot(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func names(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestUpgradeFromV1(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v1.db")
	buildV1Database(t, path)

	t.Run("the read-only operator commands leave a v1 database alone", func(t *testing.T) {
		before := snapshot(t, dir)
		verify := runPlain(t, "audit", "verify", "--db", path)
		if verify.code != 0 || !strings.Contains(verify.stdout, "audit chain OK") {
			t.Fatalf("audit verify on a v1 database: exit %d\nstdout:\n%s\nstderr:\n%s", verify.code, verify.stdout, verify.stderr)
		}
		list := runPlain(t, "token", "list", "--login", "alice", "--db", path)
		if list.code != 1 || !strings.Contains(list.stderr, "v1 database") {
			t.Fatalf("token list on a v1 database: exit %d, want 1 and a v1 hint\nstderr:\n%s", list.code, list.stderr)
		}
		if after := snapshot(t, dir); !sameSnapshot(before, after) {
			t.Fatalf("the commands changed the v1 database directory\nbefore: %v\nafter:  %v", names(before), names(after))
		}
	})

	t.Run("serve migrates it and the audit chain continues", func(t *testing.T) {
		b := startBroker(t, withStatic("alice"), withDB(path))
		log := b.p.stderr.String()
		if !strings.Contains(log, "the v1 database was converted") || !strings.Contains(log, "dropped_messages=5") {
			t.Fatalf("the broker did not report the conversion:\n%s", log)
		}
		alice := staticUser(t, b, "alice", "after-upgrade")
		alice.must("topic", "create", "upgraded")
		alice.must("send", "--topic", "upgraded", "hello after the upgrade")
		b.stop()
		b.verifyAudit()

		list := runPlain(t, "token", "list", "--login", "alice", "--db", path)
		if list.code != 0 || !strings.Contains(list.stdout, "active") {
			t.Fatalf("token list after the migration: exit %d\nstdout:\n%s\nstderr:\n%s", list.code, list.stdout, list.stderr)
		}
	})
}
