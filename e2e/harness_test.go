//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/identity/oidcfake"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// The bounds of every wait of this suite. Nothing waits without one.
const (
	// cmdTimeout bounds one short-lived command.
	cmdTimeout = 30 * time.Second
	// stopTimeout bounds the wait for a process to end after a signal or a
	// closed stdin.
	stopTimeout = 20 * time.Second
	// waitTimeout bounds a wait for something another process has to do.
	waitTimeout = 30 * time.Second
	// readyTimeout bounds the start of a broker.
	readyTimeout = 30 * time.Second
	// pollInterval is how often a wait looks again.
	pollInterval = 10 * time.Millisecond
)

// ---- processes --------------------------------------------------------------

// syncBuffer is a bytes.Buffer that one goroutine can write while another
// reads.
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

// lineWriter cuts what is written to it into lines and hands each complete
// line to fn, and keeps everything it saw.
type lineWriter struct {
	all syncBuffer
	fn  func(line string)

	mu      sync.Mutex
	partial []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	_, _ = w.all.Write(p)
	if w.fn == nil {
		return len(p), nil
	}
	w.mu.Lock()
	w.partial = append(w.partial, p...)
	var lines []string
	for {
		i := bytes.IndexByte(w.partial, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, string(w.partial[:i]))
		w.partial = w.partial[i+1:]
	}
	w.mu.Unlock()
	for _, l := range lines {
		w.fn(l)
	}
	return len(p), nil
}

// proc is a running subprocess. It is always waited for: a test that does
// not stop it leaves that to its cleanup.
type proc struct {
	t      testing.TB
	name   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *lineWriter
	stderr *syncBuffer
	done   chan struct{}

	mu       sync.Mutex
	stopping bool
}

// baseEnv is the environment of every subprocess: the test process's own,
// without any PEERBUS_ variable, so a developer's setup cannot leak in.
//
// A binary built with the race detector (see TestMain) ends at the first
// race it finds, with exit code 66, so the test that drives the process
// fails instead of finishing over a report nobody reads. The detector's
// pause of one second at every exit is cut short: this suite runs hundreds
// of short commands.
func baseEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PEERBUS_") {
			env = append(env, kv)
		}
	}
	if raceEnabled {
		env = append(env, "GORACE=halt_on_error=1 atexit_sleep_ms=10")
	}
	return env
}

// spec describes a process to start.
type spec struct {
	// bin is the program to run; empty means peerbus.
	bin      string
	args     []string
	env      []string // added to baseEnv
	dir      string
	stdin    string // given on stdin and closed; ignored with openStdin
	hasStdin bool
	// openStdin keeps stdin open, as a pipe the test writes to and closes.
	openStdin bool
	onStdout  func(line string)
}

// start runs peerbus with the spec. The process is stopped and waited for
// when the test ends, whatever happens.
func start(t testing.TB, name string, s spec) *proc {
	t.Helper()
	bin := peerbusBin
	if s.bin != "" {
		bin = s.bin
	}
	cmd := exec.Command(bin, s.args...)
	cmd.Env = append(baseEnv(), s.env...)
	cmd.Dir = s.dir
	p := &proc{
		t: t, name: name, cmd: cmd, done: make(chan struct{}),
		stdout: &lineWriter{fn: s.onStdout}, stderr: &syncBuffer{},
	}
	cmd.Stdout, cmd.Stderr = p.stdout, p.stderr
	switch {
	case s.openStdin:
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatalf("%s: stdin pipe: %v", name, err)
		}
		p.stdin = in
	case s.hasStdin:
		cmd.Stdin = strings.NewReader(s.stdin)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: start: %v", name, err)
	}
	go func() {
		_ = cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		p.shutdown()
		if t.Failed() {
			t.Logf("%s stderr:\n%s", name, p.stderr.String())
		}
	})
	return p
}

// exited reports whether the process has ended.
func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// exitCode returns the exit code of an ended process.
func (p *proc) exitCode() int {
	<-p.done
	return p.cmd.ProcessState.ExitCode()
}

// signal sends sig to the process.
func (p *proc) signal(sig os.Signal) {
	p.t.Helper()
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	if err := p.cmd.Process.Signal(sig); err != nil && !p.exited() {
		p.t.Errorf("%s: signal %v: %v", p.name, sig, err)
	}
}

// wait waits for the process to end on its own, up to timeout, and returns
// its exit code. A process that is still running then is killed and the test
// fails.
func (p *proc) wait(timeout time.Duration) int {
	p.t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode()
	case <-timer.C:
		_ = p.cmd.Process.Kill()
		<-p.done
		p.t.Fatalf("%s did not end within %v\nstdout:\n%s\nstderr:\n%s",
			p.name, timeout, p.stdout.all.String(), p.stderr.String())
		return -1
	}
}

// terminate sends SIGTERM and waits for the exit code, as an operator or a
// service manager stops a process.
func (p *proc) terminate() int {
	p.t.Helper()
	if !p.exited() {
		p.signal(syscall.SIGTERM)
	}
	return p.wait(stopTimeout)
}

// shutdown is the cleanup: SIGTERM, then a kill, and always a wait.
func (p *proc) shutdown() {
	if p.exited() {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-timer.C:
		_ = p.cmd.Process.Kill()
		<-p.done
		p.t.Errorf("%s did not stop on SIGTERM and was killed", p.name)
	}
}

// waitOutput waits until the text of stderr or stdout matches re and returns
// the first submatch list. It fails the test when the process ends or the
// timeout passes first.
func (p *proc) waitOutput(re *regexp.Regexp, fromStderr bool) []string {
	p.t.Helper()
	read := func() string { return p.stdout.all.String() }
	if fromStderr {
		read = p.stderr.String
	}
	deadline := time.NewTimer(waitTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		if m := re.FindStringSubmatch(read()); m != nil {
			return m
		}
		if p.exited() {
			p.t.Fatalf("%s ended before it printed %v\nstdout:\n%s\nstderr:\n%s",
				p.name, re, p.stdout.all.String(), p.stderr.String())
		}
		select {
		case <-deadline.C:
			p.t.Fatalf("%s did not print %v in time\nstdout:\n%s\nstderr:\n%s",
				p.name, re, p.stdout.all.String(), p.stderr.String())
		case <-tick.C:
		}
	}
}

// ---- the broker --------------------------------------------------------------

// broker is a `peerbus serve` process on a free loopback port, over a
// database file that outlives a restart.
type broker struct {
	t    testing.TB
	addr string
	url  string
	db   string
	env  []string
	p    *proc
}

// brokerConfig collects the options of startBroker.
type brokerConfig struct {
	env []string
	db  string
	// oauth turns the OAuth facade on: the public URL is the broker's own
	// address, known only once a free port was picked.
	oauth bool
	// addr is the address to listen on, when a test needs it before the
	// broker starts (an issuer that must know the callback). Empty picks a
	// free one.
	addr string
}

// brokerOption changes a brokerConfig.
type brokerOption func(*brokerConfig)

// staticToken is the token of a login of a static-provider broker.
func staticToken(login string) string {
	return "tok-" + login + "-" + strings.Repeat("0123456789", 4)
}

// withStatic selects the static provider with these logins.
func withStatic(logins ...string) brokerOption {
	entries := make([]string, len(logins))
	for i, l := range logins {
		entries[i] = l + ":" + staticToken(l)
	}
	return withEnv("PEERBUS_STATIC_TOKENS", strings.Join(entries, ","))
}

// withGitHub selects the github provider, pointed at the fake, for the
// members of example-org.
func withGitHub(gh *githubfake.Server) brokerOption {
	return func(c *brokerConfig) {
		c.env = append(c.env,
			"PEERBUS_GITHUB_CLIENT_ID="+githubfake.ClientID,
			"PEERBUS_GITHUB_URL="+gh.URL(),
			"PEERBUS_GITHUB_API_URL="+gh.URL(),
			"PEERBUS_GITHUB_ALLOWED_ORGS=example-org",
		)
	}
}

// oidcKey is the PEERBUS_OIDC_KEY of the brokers of these tests, built here so
// that no literal key stands in the source.
func oidcKey() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x2b}, 32))
}

// withOIDC selects the oidc provider, pointed at the fake issuer, for the
// members of the group eng, with the refresh tokens sealed by a key built here.
func withOIDC(idp *oidcfake.Server) brokerOption {
	return func(c *brokerConfig) {
		c.env = append(c.env,
			"PEERBUS_OIDC_ISSUER="+idp.URL(),
			"PEERBUS_OIDC_CLIENT_ID="+idp.ClientID(),
			"PEERBUS_OIDC_ALLOWED_GROUPS=eng",
			"PEERBUS_OIDC_KEY="+oidcKey(),
		)
		if secret := idp.ClientSecret(); secret != "" {
			c.env = append(c.env, "PEERBUS_OIDC_CLIENT_SECRET="+secret)
		}
	}
}

// withEnv adds one environment variable to the broker.
func withEnv(key, value string) brokerOption {
	return func(c *brokerConfig) { c.env = append(c.env, key+"="+value) }
}

// withOAuth turns on the OAuth facade of the remote MCP, with the address of
// the broker as its public URL.
func withOAuth() brokerOption {
	return func(c *brokerConfig) { c.oauth = true }
}

// withAddr makes the broker listen on a loopback address the test picked.
func withAddr(addr string) brokerOption {
	return func(c *brokerConfig) { c.addr = addr }
}

// withDB makes the broker use an existing database path.
func withDB(path string) brokerOption {
	return func(c *brokerConfig) { c.db = path }
}

// withWebhooks turns on webhook delivery for destinations on loopback, with a
// key built here so that no literal secret stands in the source.
func withWebhooks() brokerOption {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x17}, 32))
	return func(c *brokerConfig) {
		c.env = append(c.env, "PEERBUS_WEBHOOK_ALLOW=127.0.0.0/8", "PEERBUS_WEBHOOK_KEY="+key)
	}
}

// freeAddr returns a loopback address that was free a moment ago.
func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find a free port: %v", err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatalf("release the port: %v", err)
	}
	return addr
}

// startBroker starts a broker and waits until it answers /v2/info. When the
// test ends it stops the broker with SIGTERM, then checks that the audit
// chain of the database is intact.
func startBroker(t testing.TB, opts ...brokerOption) *broker {
	t.Helper()
	var cfg brokerConfig
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.db == "" {
		cfg.db = filepath.Join(t.TempDir(), "peerbus.db")
	}
	addr := cfg.addr
	if addr == "" {
		addr = freeAddr(t)
	}
	if cfg.oauth {
		cfg.env = append(cfg.env, "PEERBUS_PUBLIC_URL=http://"+addr)
	}
	b := &broker{
		t: t, addr: addr, url: "http://" + addr, db: cfg.db,
		env: append(cfg.env, "PEERBUS_LISTEN="+addr, "PEERBUS_DB="+cfg.db),
	}
	b.launch()
	t.Cleanup(func() {
		if !b.p.exited() {
			if code := b.p.terminate(); code != 0 {
				t.Errorf("the broker exited %d on SIGTERM, want 0", code)
			}
		}
		b.verifyAudit()
		if t.Failed() {
			t.Logf("broker log:\n%s", b.p.stderr.String())
		}
	})
	return b
}

// launch starts the process and waits for it to be ready.
func (b *broker) launch() {
	b.t.Helper()
	b.p = start(b.t, "broker", spec{args: []string{"serve"}, env: b.env})
	httpc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	deadline := time.NewTimer(readyTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		resp, err := httpc.Get(b.url + wire.PathInfo)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if b.p.exited() {
			b.t.Fatalf("the broker ended while starting (exit %d):\n%s", b.p.exitCode(), b.p.stderr.String())
		}
		select {
		case <-deadline.C:
			b.t.Fatalf("the broker did not answer %s in time:\n%s", wire.PathInfo, b.p.stderr.String())
		case <-tick.C:
		}
	}
}

// stop ends the broker with SIGTERM and requires a clean exit.
func (b *broker) stop() {
	b.t.Helper()
	if b.p.exited() {
		return
	}
	if code := b.p.terminate(); code != 0 {
		b.t.Fatalf("the broker exited %d on SIGTERM, want 0:\n%s", code, b.p.stderr.String())
	}
}

// restart stops the broker and starts it again on the same address and
// database.
func (b *broker) restart() {
	b.t.Helper()
	b.stop()
	b.launch()
}

// verifyAudit runs `peerbus audit verify` on the database, if there is one,
// and fails the test unless the chain is intact. The broker must not be
// running.
func (b *broker) verifyAudit() {
	b.t.Helper()
	if _, err := os.Stat(b.db); err != nil {
		return
	}
	res := runPlain(b.t, "audit", "verify", "--db", b.db)
	if res.code != 0 || !strings.Contains(res.stdout, "audit chain OK") {
		b.t.Errorf("audit verify: exit %d, stdout %q, stderr %q", res.code, res.stdout, res.stderr)
	}
}

// ---- commands ----------------------------------------------------------------

// result is the outcome of a command that ended.
type result struct {
	stdout string
	stderr string
	code   int
}

// runPlain runs peerbus with no configuration directory.
func runPlain(t testing.TB, args ...string) result {
	t.Helper()
	return runSpec(t, spec{args: args})
}

// runSpec runs a command to its end within cmdTimeout.
func runSpec(t testing.TB, s spec) result {
	t.Helper()
	name := "peerbus " + strings.Join(s.args, " ")
	p := start(t, name, s)
	code := p.wait(cmdTimeout)
	return result{stdout: p.stdout.all.String(), stderr: p.stderr.String(), code: code}
}

// ---- users -------------------------------------------------------------------

// user is one login and one session on a machine of its own: a config
// directory and a working directory the session is bound to.
type user struct {
	t       testing.TB
	b       *broker
	login   string
	dir     string // PEERBUS_CONFIG_DIR
	work    string // working directory of every command
	session string
	env     []string
}

// newUser makes the directories of a user. It does not log in.
func newUser(t testing.TB, b *broker, login string) *user {
	t.Helper()
	root := t.TempDir()
	u := &user{t: t, b: b, login: login, dir: filepath.Join(root, "config"), work: filepath.Join(root, "work")}
	if err := os.MkdirAll(u.work, 0o750); err != nil {
		t.Fatalf("create the working directory: %v", err)
	}
	return u
}

// staticUser logs a login in to a static broker with its token and binds the
// session to the working directory.
func staticUser(t testing.TB, b *broker, login, session string) *user {
	t.Helper()
	u := newUser(t, b, login)
	u.loginStatic()
	u.use(session)
	return u
}

// spec returns the spec of a command of this user.
func (u *user) spec(args ...string) spec {
	env := append([]string{"PEERBUS_CONFIG_DIR=" + u.dir}, u.env...)
	return spec{args: args, env: env, dir: u.work}
}

// run runs a command of this user to its end.
func (u *user) run(args ...string) result {
	u.t.Helper()
	return runSpec(u.t, u.spec(args...))
}

// must runs a command and fails the test unless it exits 0.
func (u *user) must(args ...string) result {
	u.t.Helper()
	res := u.run(args...)
	if res.code != 0 {
		u.t.Fatalf("peerbus %s (%s): exit %d\nstdout:\n%s\nstderr:\n%s",
			strings.Join(args, " "), u.login, res.code, res.stdout, res.stderr)
	}
	return res
}

// withEnv adds environment variables to the commands of this user.
func (u *user) withEnv(kv ...string) *user {
	u.env = append(u.env, kv...)
	return u
}

// loginStatic runs `peerbus login --token-stdin` with the static token of
// the login.
func (u *user) loginStatic() {
	u.t.Helper()
	s := u.spec("login", "--url", u.b.url, "--token-stdin")
	s.stdin, s.hasStdin = staticToken(u.login)+"\n", true
	res := runSpec(u.t, s)
	if res.code != 0 {
		u.t.Fatalf("login of %s: exit %d: %s", u.login, res.code, res.stderr)
	}
}

// loginGitHub runs the device flow of the broker against the fake, approving
// the code as ghLogin, and returns the result of the login command.
func (u *user) loginGitHub(gh *githubfake.Server, ghLogin string) result {
	u.t.Helper()
	p := start(u.t, "peerbus login ("+ghLogin+")", u.spec("login", "--url", u.b.url))
	code := p.waitOutput(regexp.MustCompile(`enter the code (\S+)`), true)[1]
	gh.Approve(code, ghLogin)
	exit := p.wait(cmdTimeout)
	return result{stdout: p.stdout.all.String(), stderr: p.stderr.String(), code: exit}
}

// loginOIDC runs the device flow of the broker against the fake issuer,
// approving the code as the account sub, and returns the result of the login
// command.
func (u *user) loginOIDC(idp *oidcfake.Server, sub string) result {
	u.t.Helper()
	p := start(u.t, "peerbus login ("+sub+")", u.spec("login", "--url", u.b.url))
	code := p.waitOutput(regexp.MustCompile(`enter the code (\S+)`), true)[1]
	idp.ApproveDevice(code, sub)
	exit := p.wait(cmdTimeout)
	return result{stdout: p.stdout.all.String(), stderr: p.stderr.String(), code: exit}
}

// use makes a session and binds the working directory to it.
func (u *user) use(session string) {
	u.t.Helper()
	u.must("session", "use", session)
	u.session = session
}

// peer returns the full peer name of the user's session.
func (u *user) peer() string { return u.login + "/" + u.session }

// token returns the login token stored in the credentials file.
func (u *user) token() string {
	u.t.Helper()
	data, err := os.ReadFile(filepath.Join(u.dir, "credentials.json"))
	if err != nil {
		u.t.Fatalf("read the credentials of %s: %v", u.login, err)
	}
	var c struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(data, &c); err != nil || c.Token == "" {
		u.t.Fatalf("the credentials of %s hold no token: %v", u.login, err)
	}
	return c.Token
}

// setSecret stores a shared HMAC secret for this user.
func (u *user) setSecret(secret string) {
	u.t.Helper()
	s := u.spec("hmac", "set")
	s.stdin, s.hasStdin = secret+"\n", true
	if res := runSpec(u.t, s); res.code != 0 {
		u.t.Fatalf("hmac set for %s: exit %d: %s", u.login, res.code, res.stderr)
	}
}

// ---- what a surface showed ----------------------------------------------------

// shown is one message as a surface showed it to its consumer.
type shown struct {
	from  string
	kind  string
	topic string
	tier  string
	note  string
	text  string // the framed text, header and prefixed body
}

// sentText is the body of the messages these tests send: {"text": s}.
func sentText(s string) map[string]string { return map[string]string{"text": s} }

// pulledRecord is one line of `peerbus pull --json`.
type pulledRecord struct {
	wire.Message
	Tier     string `json:"tier"`
	TierNote string `json:"tier_note"`
	Text     string `json:"text"`
}

// toShown converts a line of `pull --json`.
func (p pulledRecord) toShown() (shown, error) {
	payload, err := wire.ParsePayload([]byte(p.Payload))
	if err != nil {
		return shown{}, fmt.Errorf("the payload of a pulled record does not parse: %w", err)
	}
	s := shown{from: payload.From, kind: string(p.Log.Kind), tier: p.Tier, note: p.TierNote, text: p.Text}
	if p.Log.Kind == wire.KindTopic {
		s.topic = p.Log.Name
	}
	return s, nil
}

// decodeRecord converts one line of `pull --json`.
func decodeRecord(line string) (shown, error) {
	var rec pulledRecord
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return shown{}, fmt.Errorf("a line of pull --json is not a record: %q: %w", line, err)
	}
	return rec.toShown()
}

// parsePulled decodes the output of `pull --json`.
func parsePulled(t testing.TB, out string) []shown {
	t.Helper()
	var all []shown
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		s, err := decodeRecord(sc.Text())
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, s)
	}
	return all
}

// pull runs `peerbus pull --json` for the user and returns what it printed.
func (u *user) pull() []shown {
	u.t.Helper()
	return parsePulled(u.t, u.must("pull", "--json").stdout)
}

// unread returns what is unread for the user's session, without acking it:
// `peerbus pull --no-ack --json`. Nothing is unread once every consumer of
// the session has acked what it showed, and from then on the broker has
// nothing to send a second time.
func (u *user) unread() []shown {
	u.t.Helper()
	return parsePulled(u.t, u.must("pull", "--no-ack", "--json").stdout)
}

// follower is a `peerbus pull --follow --json` process and what it printed.
type follower struct {
	t testing.TB
	p *proc

	mu  sync.Mutex
	got []shown
}

// follow starts `pull --follow --json` for the user.
func (u *user) follow() *follower {
	u.t.Helper()
	f := &follower{t: u.t}
	s := u.spec("pull", "--follow", "--json")
	s.onStdout = func(line string) {
		m, err := decodeRecord(line)
		if err != nil {
			f.t.Errorf("%v", err)
			return
		}
		f.mu.Lock()
		f.got = append(f.got, m)
		f.mu.Unlock()
	}
	f.p = start(u.t, "peerbus pull --follow ("+u.login+")", s)
	return f
}

// messages returns what the follow has printed so far.
func (f *follower) messages() []shown {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]shown(nil), f.got...)
}

// waitCount waits until the follow has printed n messages.
func (f *follower) waitCount(n int) []shown {
	f.t.Helper()
	brokertest.Eventually(f.t, waitTimeout, fmt.Sprintf("the follow to print %d messages", n), func() bool {
		if f.p.exited() {
			f.t.Fatalf("the follow ended (exit %d) after %d of %d messages:\n%s",
				f.p.exitCode(), len(f.messages()), n, f.p.stderr.String())
		}
		return len(f.messages()) >= n
	})
	return f.messages()
}

// settled waits until the follow has printed n messages and acked every one
// of them, and returns everything it printed. The broker sends a record
// again only while its ack is missing, so what is printed by then is all
// there will be: a message shown twice is in it.
func (f *follower) settled(u *user, n int) []shown {
	f.t.Helper()
	f.waitCount(n)
	brokertest.Eventually(f.t, waitTimeout, "the follow to ack what it printed", func() bool { return len(u.unread()) == 0 })
	return f.messages()
}

// stop interrupts the follow and requires a clean exit.
func (f *follower) stop() {
	f.t.Helper()
	if code := f.p.terminate(); code != 0 {
		f.t.Fatalf("the follow exited %d on SIGTERM, want 0:\n%s", code, f.p.stderr.String())
	}
}

// ---- assertions ----------------------------------------------------------------

// requireTexts fails the test unless the messages carry exactly the markers,
// in order: each one appears in the framed text of its message.
func requireTexts(t testing.TB, what string, got []shown, markers ...string) {
	t.Helper()
	if len(got) != len(markers) {
		t.Fatalf("%s: got %d messages, want %d (%q)\n%s", what, len(got), len(markers), markers, describe(got))
	}
	for i, m := range markers {
		if !strings.Contains(got[i].text, m) {
			t.Fatalf("%s: message %d does not carry %q\n%s", what, i, m, describe(got))
		}
	}
}

// describe lists what was shown, for a failure message.
func describe(got []shown) string {
	var b strings.Builder
	for i, g := range got {
		fmt.Fprintf(&b, "  [%d] from=%s kind=%s topic=%s tier=%s note=%q\n      %s\n",
			i, g.from, g.kind, g.topic, g.tier, g.note, strings.ReplaceAll(g.text, "\n", "\n      "))
	}
	return b.String()
}

// ---- ssh-agent ----------------------------------------------------------------

// countingAgent is an ssh-agent keyring that counts the signatures it makes,
// so a test can tell a message signed through the agent from one signed by a
// key file.
type countingAgent struct {
	agent.ExtendedAgent
	signs *atomic.Int64
}

// Sign counts and signs.
func (c countingAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	c.signs.Add(1)
	return c.ExtendedAgent.Sign(key, data)
}

// SignWithFlags counts and signs.
func (c countingAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	c.signs.Add(1)
	return c.ExtendedAgent.SignWithFlags(key, data, flags)
}

// testAgent is an in-process ssh-agent on a unix socket. The binaries reach
// it through SSH_AUTH_SOCK.
type testAgent struct {
	sock  string
	ring  agent.ExtendedAgent
	signs atomic.Int64

	mu    sync.Mutex
	ln    net.Listener
	conns []net.Conn
	wg    sync.WaitGroup
}

// startAgent serves an empty agent until the test ends. A unix socket path is
// short-limited, so the socket lives in a directory of its own under the
// system's temporary directory, not under t.TempDir.
func startAgent(t testing.TB) *testAgent {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("ssh-agent is a unix socket here, and this suite has no Windows named-pipe agent")
	}
	dir, err := os.MkdirTemp("", "pb")
	if err != nil {
		t.Fatalf("create the agent directory: %v", err)
	}
	a := &testAgent{sock: filepath.Join(dir, "agent.sock")}
	ring, ok := agent.NewKeyring().(agent.ExtendedAgent)
	if !ok {
		t.Fatal("the keyring is no extended agent")
	}
	a.ring = countingAgent{ExtendedAgent: ring, signs: &a.signs}
	a.ln, err = net.Listen("unix", a.sock)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen on the agent socket: %v", err)
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		for {
			c, err := a.ln.Accept()
			if err != nil {
				return
			}
			a.mu.Lock()
			a.conns = append(a.conns, c)
			a.mu.Unlock()
			a.wg.Add(1)
			go func() {
				defer a.wg.Done()
				defer func() { _ = c.Close() }()
				_ = agent.ServeAgent(a.ring, c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = a.ln.Close()
		a.mu.Lock()
		for _, c := range a.conns {
			_ = c.Close()
		}
		a.mu.Unlock()
		a.wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return a
}

// add puts the private key file into the agent.
func (a *testAgent) add(t testing.TB, keyFile string) {
	t.Helper()
	data, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatalf("read the key: %v", err)
	}
	priv, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		t.Fatalf("parse the key: %v", err)
	}
	if err := a.ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatalf("add the key to the agent: %v", err)
	}
}

// githubUser logs a user in to a GitHub broker as ghLogin, binds the session
// and points the commands at the fake GitHub for key lookups.
func githubUser(t testing.TB, b *broker, gh *githubfake.Server, ghLogin, session string) *user {
	t.Helper()
	u := newUser(t, b, ghLogin)
	if res := u.loginGitHub(gh, ghLogin); res.code != 0 {
		t.Fatalf("login of %s: exit %d: %s", ghLogin, res.code, res.stderr)
	}
	u.withEnv("PEERBUS_GITHUB_API_URL=" + gh.URL())
	u.use(session)
	return u
}

// signingUser is a githubUser with a signing key made by `peerbus key init`,
// registered on the fake GitHub and held by ag; the commands select the key by
// its public key file, so only the agent can sign with it. It returns the
// fingerprint printed by key init.
func signingUser(t testing.TB, b *broker, gh *githubfake.Server, ag *testAgent, ghLogin, session string) (*user, string) {
	t.Helper()
	u := githubUser(t, b, gh, ghLogin, session)
	out := u.must("key", "init").stdout
	m := regexp.MustCompile(`fingerprint: (SHA256:\S+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("key init printed no fingerprint:\n%s", out)
	}
	keyFile := filepath.Join(u.dir, "id_ed25519_peerbus")
	pubData, err := os.ReadFile(keyFile + ".pub")
	if err != nil {
		t.Fatalf("read the public key: %v", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatalf("parse the public key: %v", err)
	}
	if got := ssh.FingerprintSHA256(pub); got != m[1] {
		t.Fatalf("key init printed %s, the public key file has %s", m[1], got)
	}
	gh.AddSigningKey(ghLogin, pub)
	ag.add(t, keyFile)
	u.withEnv("SSH_AUTH_SOCK="+ag.sock, "PEERBUS_SSH_KEY="+keyFile+".pub")
	return u, m[1]
}

// sentID returns the id `peerbus send` printed.
func sentID(t testing.TB, out string) string {
	t.Helper()
	m := regexp.MustCompile(`^sent (\S+) to `).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("send printed no id: %q", out)
	}
	return m[1]
}
