package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/adapter"
	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/channel"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/mcptest"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// Received is one message as a surface showed it to its consumer.
type Received struct {
	ID    string
	From  string
	Kind  string
	Topic string
	Tier  string
	// Note explains a tier where it needs explaining, empty otherwise.
	Note string
	// KeyFP and KeySource are the fingerprint and the source of the key a
	// signed message was verified with, as the receiver computed them.
	KeyFP, KeySource string
	// Framed is the text the consumer reads: header, notice and the
	// prefixed body.
	Framed string
	// Check is the broker's check of the signature (sig_check) on a surface
	// that has no keys of its own and shows the broker's word in place of a
	// tier: the webhook and the remote MCP. It is empty everywhere else, and
	// there KeyFP and KeySource are the receiver's own.
	Check string
	// escaped says that Framed holds a body escaped for the channel tag.
	escaped bool
}

// Header returns the first line of the framed text.
func (r Received) Header() string {
	line, _, _ := strings.Cut(r.Framed, "\n")
	return line
}

// bodyLines returns the lines after the header and the notice, as shown.
func (r Received) bodyLines() []string {
	lines := strings.Split(r.Framed, "\n")
	if len(lines) < 2 {
		return nil
	}
	return lines[2:]
}

// Body returns the body text with the line prefixes removed.
func (r Received) Body() string {
	lines := r.bodyLines()
	for i, line := range lines {
		line = strings.TrimPrefix(line, "|")
		lines[i] = strings.TrimPrefix(line, " ")
	}
	body := strings.Join(lines, "\n")
	if r.escaped {
		body = html.UnescapeString(body)
	}
	return body
}

// Driver is one client surface of the bus, logged in as one session. Every
// method fails the test on an unexpected problem; the ones that send return
// the error a failed send is meant to show.
type Driver interface {
	// Name is the surface: api, cli, cc or generic.
	Name() string
	// Self is the peer name of the session, "<login>/<session>".
	Self() string
	// Post posts a body to a topic.
	Post(topic string, body any) error
	// Direct sends a body to one peer.
	Direct(to string, body any) error
	// Broadcast posts a body to the general broadcast log.
	Broadcast(body any) error
	// Subscribe subscribes the session to a topic; from may be empty.
	Subscribe(topic, from string) error
	// Receive returns what the surface shows now, once: a pull-based
	// surface reads what is unread, a push-based one waits until the broker
	// has nothing left for the session and returns what was pushed.
	Receive(timeout time.Duration) []Received
}

// driverConfig says which session a driver is and how it is set up.
type driverConfig struct {
	login   string
	session string
	// secret is the HMAC secret the driver signs and verifies with; empty
	// means none.
	secret string
	// url overrides the address of the broker, for a proxy in front of it.
	url string

	// ssh is the key the driver signs with. It wins over secret.
	ssh *sshKey
	// accept is what the driver lets through, as PEERBUS_ACCEPT says.
	accept client.Accept
	// pins are the keys the driver pins by login on the broker.
	pins map[string][]ssh.PublicKey
	// github is the GitHub the driver fetches keys from: the provider
	// recorded at login is github and this proxy is its API URL.
	github *ghProxy
	// apiURLOnly is a GitHub API URL the driver is given without a recorded
	// provider (PEERBUS_GITHUB_API_URL alone): it must never be asked.
	apiURLOnly *ghProxy
	// verifySSH makes the driver verify ssh signatures even with no pin and
	// no GitHub: a signature whose math holds then has no key source.
	verifySSH bool
}

// receiverMissRefresh is the miss refresh of the key cache of a client
// (internal/cli clientMissRefresh).
const receiverMissRefresh = 10 * time.Minute

func (c driverConfig) self() string {
	return wire.PeerName(wire.NormalizeLogin(c.login), c.session)
}

func (c driverConfig) baseURL(b *brokertest.Broker) string {
	if c.url != "" {
		return c.url
	}
	return b.URL()
}

// trust returns the signer and the verifiers of the driver: the ssh key
// signs when there is one, else the secret; the verifiers are the secret's,
// and the ssh one when the driver has pins, a GitHub or asks for it. The
// clock of the key cache is the broker's.
func (c driverConfig) trust(t testing.TB, b *brokertest.Broker) (trust.Signer, []trust.Verifier) {
	t.Helper()
	var signer trust.Signer
	var verifiers []trust.Verifier
	if c.secret != "" {
		s, err := trust.NewHMACSigner([]byte(c.secret))
		if err != nil {
			t.Fatal(err)
		}
		v, err := trust.NewHMACVerifier([]byte(c.secret))
		if err != nil {
			t.Fatal(err)
		}
		signer, verifiers = s, []trust.Verifier{v}
	}
	if c.ssh != nil {
		s, err := trust.NewSSHSigner(c.ssh.signer)
		if err != nil {
			t.Fatal(err)
		}
		signer = s
	}
	if c.verifySSH || c.github != nil || len(c.pins) > 0 {
		pins := func(_ context.Context, login string) ([]ssh.PublicKey, error) { return c.pins[login], nil }
		lookup := keys.Lookup{Pins: pins}
		if c.github != nil {
			lookup.Next = keys.NewCache(keys.CacheConfig{
				Source:      &keys.GitHub{APIURL: c.github.URL()},
				MissRefresh: receiverMissRefresh,
				Clock:       b.Now,
			})
		}
		verifiers = append(verifiers, trust.SSHVerifier{Keys: lookup})
	}
	return signer, verifiers
}

// factory starts a driver of one surface.
type factory struct {
	name  string
	start func(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver
}

// The four surfaces. receivers is the set every scenario runs against.
var (
	apiFactory     = factory{"api", startAPI}
	cliFactory     = factory{"cli", startCLI}
	ccFactory      = factory{"cc", startCC}
	genericFactory = factory{"generic", startGeneric}
	receivers      = []factory{apiFactory, cliFactory, ccFactory, genericFactory}
	// cliFollowFactory is the CLI on the event stream, which has no deferred
	// ack, like cc.
	cliFollowFactory = factory{"cli-follow", startCLIFollow}
)

// testLog sends the log lines of a component to the test log.
type testLog struct{ t testing.TB }

func (w testLog) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func (w testLog) logger() *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// fromSurfaced converts a classified record to what a consumer saw.
func fromSurfaced(s trust.Surfaced) Received {
	r := Received{
		ID:     s.Message.ID,
		From:   s.Payload.From,
		Kind:   string(s.Payload.Kind),
		Tier:   string(s.Tier),
		Note:   s.Note,
		Framed: framing.Text(s),

		KeyFP: s.KeyFP, KeySource: s.KeySource,
	}
	if s.Payload.Kind == wire.KindTopic {
		r.Topic = s.Payload.To
	}
	return r
}

func marshal(t testing.TB, body any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode a body: %v", err)
	}
	return raw
}

// ---- api: the client library -------------------------------------------

type apiDriver struct {
	t      testing.TB
	c      *client.Client
	cfg    driverConfig
	sender *client.Sender
	rcv    *client.Receiver
}

func startAPI(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	t.Helper()
	c := client.New(cfg.baseURL(b), b.Token(cfg.login))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: cfg.session}); err != nil {
		t.Fatalf("ensure the session %s: %v", cfg.self(), err)
	}
	signer, verifiers := cfg.trust(t, b)
	return &apiDriver{
		t: t, c: c, cfg: cfg,
		sender: &client.Sender{Client: c, Session: cfg.session, Peer: cfg.self(), Signer: signer},
		rcv: &client.Receiver{
			Self: cfg.self(), Verifiers: verifiers, Accept: cfg.accept, Dedupe: client.NewDedupe(),
			Logger: testLog{t}.logger(),
		},
	}
}

func (d *apiDriver) Name() string { return "api" }
func (d *apiDriver) Self() string { return d.cfg.self() }

func (d *apiDriver) send(kind wire.Kind, to string, body any) error {
	_, err := d.sender.Send(context.Background(), kind, to, marshal(d.t, body))
	return err
}

func (d *apiDriver) Post(topic string, body any) error { return d.send(wire.KindTopic, topic, body) }
func (d *apiDriver) Direct(to string, body any) error  { return d.send(wire.KindDirect, to, body) }
func (d *apiDriver) Broadcast(body any) error {
	return d.send(wire.KindBroadcast, wire.BroadcastTo, body)
}

func (d *apiDriver) Subscribe(topic, from string) error {
	_, err := d.c.Subscribe(context.Background(), wire.SubscribeRequest{Session: d.cfg.session, Topic: topic, From: from})
	return err
}

// Receive pulls page after page the way the client library documents: the
// ids of a page stay in the seen-id cache until its ack is confirmed, so a
// page whose ack was lost comes back deduped.
func (d *apiDriver) Receive(timeout time.Duration) []Received {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out []Received
	for {
		reply, err := d.c.Pull(ctx, wire.PullRequest{Session: d.cfg.session})
		if err != nil {
			d.t.Fatalf("api pull: %v", err)
		}
		var held client.Holdback
		surfaced, acks, _ := d.rcv.FilterHeld(ctx, reply.Messages, &held)
		if err := held.Err(); err != nil {
			d.t.Fatalf("api filter: %v", err)
		}
		for _, s := range surfaced {
			out = append(out, fromSurfaced(s))
		}
		if len(acks) > 0 {
			if _, err := d.c.Ack(ctx, wire.AckRequest{Session: d.cfg.session, Acks: acks}); err != nil {
				// the ids stay in the cache: the next pull is deduped
				return out
			}
			for _, m := range reply.Messages {
				d.rcv.Forget(m.ID)
			}
		}
		if !reply.More || len(reply.Messages) == 0 {
			return out
		}
	}
}

// ---- cli: the commands, in process --------------------------------------

type cliDriver struct {
	t    testing.TB
	cfg  driverConfig
	vars map[string]string
	cwd  string
	// clock is the broker's: the key cache of each command runs on it.
	clock func() time.Time
}

func startCLI(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	return newCLIDriver(t, b, cfg)
}

func newCLIDriver(t testing.TB, b *brokertest.Broker, cfg driverConfig) *cliDriver {
	t.Helper()
	c := client.New(cfg.baseURL(b), b.Token(cfg.login))
	if _, err := c.SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: cfg.session}); err != nil {
		t.Fatalf("ensure the session %s: %v", cfg.self(), err)
	}
	vars := map[string]string{
		cli.EnvConfigDir: t.TempDir(),
		cli.EnvURL:       cfg.baseURL(b),
		cli.EnvToken:     b.Token(cfg.login),
		cli.EnvSession:   cfg.session,
	}
	if cfg.secret != "" {
		vars[cli.EnvHMACSecret] = cfg.secret
	}
	if cfg.ssh != nil {
		vars[cli.EnvSSHKey] = cfg.ssh.file(t)
	}
	if cfg.accept == client.AcceptSigned {
		vars[cli.EnvAccept] = "signed"
	}
	if cfg.apiURLOnly != nil {
		vars[cli.EnvGitHubAPIURL] = cfg.apiURLOnly.URL()
	}
	if cfg.github != nil {
		// what `peerbus login` records for a broker that uses GitHub
		vars[cli.EnvGitHubAPIURL] = cfg.github.URL()
		creds := cli.Credentials{URL: cfg.baseURL(b), Provider: "github"}
		if err := cli.SaveCredentials(vars[cli.EnvConfigDir], creds); err != nil {
			t.Fatalf("save the credentials: %v", err)
		}
	}
	d := &cliDriver{t: t, cfg: cfg, vars: vars, cwd: t.TempDir(), clock: b.Now}
	for login, list := range cfg.pins {
		for _, key := range list {
			file := filepath.Join(t.TempDir(), "pin.pub")
			if err := os.WriteFile(file, ssh.MarshalAuthorizedKey(key), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := d.do("key", "pin", login, "@"+file); err != nil {
				t.Fatalf("pin a key of %s: %v", login, err)
			}
		}
	}
	return d
}

func (d *cliDriver) Name() string { return "cli" }
func (d *cliDriver) Self() string { return d.cfg.self() }

// run runs one command and returns what it printed and its exit code.
func (d *cliDriver) run(ctx context.Context, stdout io.Writer, args ...string) (stderr string, code int) {
	var errBuf bytes.Buffer
	code = cli.RunContext(ctx, args, cli.Env{
		Stdin:  strings.NewReader(""),
		Stdout: stdout,
		Stderr: &errBuf,
		Getenv: func(k string) string { return d.vars[k] },
		Cwd:    d.cwd,
		Clock:  d.clock,
	})
	return errBuf.String(), code
}

// do runs a command to its end and turns a failure into an error that
// carries what the command said.
func (d *cliDriver) do(args ...string) (string, error) {
	var out bytes.Buffer
	stderr, code := d.run(context.Background(), &out, args...)
	if code != cli.ExitOK {
		return out.String(), fmt.Errorf("peerbus %s exited %d: %s", args[0], code, strings.TrimSpace(stderr))
	}
	return out.String(), nil
}

func (d *cliDriver) send(target []string, body any) error {
	args := append([]string{"send"}, target...)
	_, err := d.do(append(args, "--json", string(marshal(d.t, body)))...)
	return err
}

func (d *cliDriver) Post(topic string, body any) error {
	return d.send([]string{"--topic", topic}, body)
}

func (d *cliDriver) Direct(to string, body any) error {
	return d.send([]string{"--to", to}, body)
}

func (d *cliDriver) Broadcast(body any) error { return d.send([]string{"--broadcast"}, body) }

func (d *cliDriver) Subscribe(topic, from string) error {
	args := []string{"subscribe", topic}
	if from != "" {
		args = append(args, "--from", from)
	}
	_, err := d.do(args...)
	return err
}

// pullRecord is one line of `peerbus pull --json`.
type pullRecord struct {
	wire.Message
	Tier      string `json:"tier"`
	TierNote  string `json:"tier_note"`
	KeyFP     string `json:"key_fp"`
	KeySource string `json:"key_source"`
	Text      string `json:"text"`
}

// received converts a line of `pull --json`.
func (d *cliDriver) received(line []byte) Received {
	d.t.Helper()
	var rec pullRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		d.t.Fatalf("cli: a line of pull --json is not a record: %q: %v", line, err)
	}
	p, err := wire.ParsePayload([]byte(rec.Payload))
	if err != nil {
		d.t.Fatalf("cli: the payload of a pulled record does not parse: %v", err)
	}
	r := Received{
		ID: rec.ID, From: p.From, Kind: string(rec.Log.Kind),
		Tier: rec.Tier, Note: rec.TierNote, Framed: rec.Text,
		KeyFP: rec.KeyFP, KeySource: rec.KeySource,
	}
	if rec.Log.Kind == wire.KindTopic {
		r.Topic = rec.Log.Name
	}
	return r
}

func (d *cliDriver) Receive(timeout time.Duration) []Received {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out bytes.Buffer
	stderr, code := d.run(ctx, &out, "pull", "--json")
	if code != cli.ExitOK {
		d.t.Fatalf("peerbus pull exited %d: %s", code, stderr)
	}
	var rs []Received
	sc := bufio.NewScanner(&out)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		rs = append(rs, d.received(sc.Bytes()))
	}
	return rs
}

// receiveRaw runs `peerbus pull --json` once and returns the records it
// printed, its stderr and its exit code, without judging the code: a pull
// that holds a log back prints the other logs and exits 1.
func (d *cliDriver) receiveRaw() (rs []Received, stderr string, code int) {
	d.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	var out bytes.Buffer
	stderr, code = d.run(ctx, &out, "pull", "--json")
	sc := bufio.NewScanner(&out)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		rs = append(rs, d.received(sc.Bytes()))
	}
	return rs, stderr, code
}

// ReceiveText runs the plain `peerbus pull`, the form a person reads, and
// returns exactly what it printed.
func (d *cliDriver) ReceiveText() string {
	d.t.Helper()
	var out bytes.Buffer
	stderr, code := d.run(context.Background(), &out, "pull")
	if code != cli.ExitOK {
		d.t.Fatalf("peerbus pull exited %d: %s", code, stderr)
	}
	return out.String()
}

// ---- cli-follow: the CLI on the event stream ----------------------------

// collector gathers what a stream-based surface pushed.
type collector struct {
	mu  sync.Mutex
	got []Received
}

func (c *collector) add(r Received) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, r)
}

func (c *collector) take() []Received {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.got
	c.got = nil
	return out
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

// lineWriter calls fn for every complete line written to it.
type lineWriter struct {
	mu  sync.Mutex
	buf []byte
	fn  func(line []byte)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := bytes.Clone(w.buf[:i])
		w.buf = w.buf[i+1:]
		w.fn(line)
	}
}

type cliFollowDriver struct {
	*cliDriver
	gathered *collector
	b        *brokertest.Broker
	done     chan int
	// stderr is what the command wrote to stderr; it is set before its
	// exit code is sent on done.
	stderr string
}

func startCLIFollow(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	t.Helper()
	d := &cliFollowDriver{
		cliDriver: newCLIDriver(t, b, cfg),
		gathered:  &collector{},
		b:         b,
		done:      make(chan int, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := &lineWriter{fn: func(line []byte) { d.gathered.add(d.received(line)) }}
	go func() {
		stderr, code := d.run(ctx, out, "pull", "--follow", "--json")
		d.stderr = stderr
		d.done <- code
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-d.done:
		case <-time.After(testTimeout):
			t.Error("peerbus pull --follow did not stop")
		}
	})
	return d
}

func (d *cliFollowDriver) Name() string { return "cli-follow" }

func (d *cliFollowDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	d.b.WaitDrained(d.cfg.login, d.cfg.session)
	return d.gathered.take()
}

// ---- MCP host: the adapters ----------------------------------------------

// mcpHost is a minimal MCP host (internal/mcptest) on pipes to an adapter
// that runs in a goroutine. It hands every notification to onNote, in order,
// before it reads the next message.
type mcpHost struct {
	*mcptest.Host
	t      testing.TB
	stdin  *io.PipeWriter
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
}

// startMCPHost runs the adapter built from cfg and stops it with the test.
func startMCPHost(t testing.TB, mode string, cfg adapter.Config, onNote func(string, json.RawMessage)) *mcpHost {
	t.Helper()
	ctor, err := adapter.Resolve(mode)
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	cfg.Stdin, cfg.Stdout = inR, outW
	cfg.Logger = testLog{t}.logger()
	m, err := ctor(cfg)
	if err != nil {
		t.Fatalf("build the %s adapter: %v", mode, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &mcpHost{t: t, stdin: inW, cancel: cancel, done: make(chan error, 1)}
	ended := make(chan struct{})
	opts := mcptest.Options{Name: "the " + mode + " adapter", Timeout: testTimeout, Ended: ended}
	if onNote != nil {
		opts.OnNote = func(m mcptest.Message) { onNote(m.Method, m.Params) }
	}
	h.Host = mcptest.New(t, inW, opts)
	go func() {
		h.done <- m.Run(ctx)
		close(ended)
		_ = outW.Close()
	}()
	go h.Follow(outR)
	t.Cleanup(h.stop)
	return h
}

// connect completes the handshake and waits until the adapter has reached the
// broker: it serves MCP before that, and its session exists only once it has.
// It returns the peer name the adapter works as.
func (h *mcpHost) connect() string {
	h.t.Helper()
	h.Handshake()
	var out struct {
		Self string `json:"self"`
	}
	if err := json.Unmarshal(h.MustCall("bus_peers", map[string]any{}).Data, &out); err != nil || out.Self == "" {
		h.t.Fatalf("bus_peers names no peer: %v", err)
	}
	return out.Self
}

// stop ends the adapter and waits for it. It is safe to call twice.
func (h *mcpHost) stop() {
	h.once.Do(func() {
		h.cancel()
		_ = h.stdin.Close()
		select {
		case err := <-h.done:
			h.done <- err
		case <-time.After(testTimeout):
			h.t.Error("the adapter did not stop")
		}
	})
}

// toolDriver is the part of the two adapter drivers that calls bus_* tools.
type toolDriver struct {
	t    testing.TB
	name string
	cfg  driverConfig
	host *mcpHost
}

func (d *toolDriver) Name() string { return d.name }
func (d *toolDriver) Self() string { return d.cfg.self() }

func (d *toolDriver) tool(name string, args any) error {
	r := d.host.Call(name, args)
	if r.IsError {
		return errors.New(r.Text)
	}
	return nil
}

func (d *toolDriver) Post(topic string, body any) error {
	return d.tool("bus_publish", map[string]any{"topic": topic, "body": body})
}

func (d *toolDriver) Direct(to string, body any) error {
	return d.tool("bus_send", map[string]any{"to": to, "body": body})
}

func (d *toolDriver) Broadcast(body any) error {
	return d.tool("bus_broadcast", map[string]any{"body": body})
}

func (d *toolDriver) Subscribe(topic, from string) error {
	args := map[string]any{"topic": topic}
	if from != "" {
		args["from"] = from
	}
	return d.tool("bus_subscribe", args)
}

// adapterConfig is the adapter.Config of a driver.
func adapterConfig(t testing.TB, b *brokertest.Broker, cfg driverConfig) adapter.Config {
	t.Helper()
	signer, verifiers := cfg.trust(t, b)
	return adapter.Config{
		Push:      true,
		Client:    client.New(cfg.baseURL(b), b.Token(cfg.login)),
		Session:   cfg.session,
		Login:     cfg.login,
		Signer:    signer,
		Verifiers: verifiers,
		Accept:    cfg.accept,
		// a log held back is read again soon, not after the minute of the
		// key cache's backoff: the tests move the cache's clock by hand
		HeldPause: 20 * time.Millisecond,
	}
}

// ---- generic adapter -------------------------------------------------------

type genericDriver struct{ toolDriver }

func startGeneric(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	t.Helper()
	h := startMCPHost(t, adapter.ModeGeneric, adapterConfig(t, b, cfg), nil)
	if self := h.connect(); self != cfg.self() {
		t.Fatalf("the generic adapter works as %q, want %q", self, cfg.self())
	}
	return &genericDriver{toolDriver{t: t, name: "generic", cfg: cfg, host: h}}
}

// Receive calls bus_drain. The ack of the batch is sent by the next drain.
func (d *genericDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	rs, _ := d.drain()
	return rs
}

// drain calls bus_drain once and says whether the broker has more for the
// session behind it (a held log does that).
func (d *genericDriver) drain() (rs []Received, more bool) {
	d.t.Helper()
	rs, more, failure := d.drainOnce()
	if failure != "" {
		d.t.Fatalf("bus_drain failed: %s", failure)
	}
	return rs, more
}

// drainOnce is drain that hands an in-band error back: a drain that consumed
// nothing because every log with something unread is held answers one.
func (d *genericDriver) drainOnce() (rs []Received, more bool, failure string) {
	d.t.Helper()
	r := d.host.Call("bus_drain", map[string]any{})
	if r.IsError {
		return nil, false, r.Text
	}
	var out struct {
		More     bool `json:"more"`
		Messages []struct {
			ID        string `json:"id"`
			From      string `json:"from"`
			Kind      string `json:"kind"`
			Topic     string `json:"topic"`
			Tier      string `json:"tier"`
			TierNote  string `json:"tier_note"`
			KeyFP     string `json:"key_fp"`
			KeySource string `json:"key_source"`
			Text      string `json:"text"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(r.Data, &out); err != nil {
		d.t.Fatalf("decode the drain: %v", err)
	}
	for _, m := range out.Messages {
		rs = append(rs, Received{
			ID: m.ID, From: m.From, Kind: m.Kind, Topic: m.Topic,
			Tier: m.Tier, Note: m.TierNote, Framed: m.Text,
			KeyFP: m.KeyFP, KeySource: m.KeySource,
		})
	}
	return rs, out.More, ""
}

// ---- cc adapter -------------------------------------------------------------

// ccHeaderTier finds the tier and its parenthesised note in a header.
var ccHeaderTier = regexp.MustCompile(` · tier (\S+)(?: \(([^)]*)\))? · id `)

type ccDriver struct {
	toolDriver
	gathered *collector
	b        *brokertest.Broker

	mu      sync.Mutex
	notices []channel.PushParams
	pushes  []channel.PushParams
}

func startCC(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	return startCCDriver(t, b, cfg)
}

func startCCDriver(t testing.TB, b *brokertest.Broker, cfg driverConfig) *ccDriver {
	t.Helper()
	d := &ccDriver{gathered: &collector{}, b: b}
	d.t, d.name, d.cfg = t, "cc", cfg
	d.host = startMCPHost(t, adapter.ModeCC, adapterConfig(t, b, cfg), d.onNote)
	if self := d.host.connect(); self != cfg.self() {
		t.Fatalf("the cc adapter works as %q, want %q", self, cfg.self())
	}
	return d
}

// onNote files one push: a system notice or a message.
func (d *ccDriver) onNote(method string, params json.RawMessage) {
	if method != channel.PushMethod {
		d.t.Errorf("unexpected notification %q", method)
		return
	}
	var p channel.PushParams
	if err := json.Unmarshal(params, &p); err != nil {
		d.t.Errorf("a push is not well formed: %v", err)
		return
	}
	if p.Meta[framing.MetaKind] == channel.KindSystem {
		d.mu.Lock()
		d.notices = append(d.notices, p)
		d.mu.Unlock()
		return
	}
	d.mu.Lock()
	d.pushes = append(d.pushes, p)
	d.mu.Unlock()
	r := Received{
		ID: p.Meta[framing.MetaMsgID], From: p.Meta[framing.MetaFrom], Kind: p.Meta[framing.MetaKind],
		Topic: p.Meta[framing.MetaTopic], Tier: p.Meta[framing.MetaTier], Framed: p.Content, escaped: true,
		KeyFP: p.Meta[framing.MetaKeyFP], KeySource: p.Meta[framing.MetaKeySource],
	}
	if m := ccHeaderTier.FindStringSubmatch(r.Header()); m != nil && r.Tier != string(trust.TierSigned) {
		r.Note = m[2]
	}
	d.gathered.add(r)
}

// Receive waits until the broker has nothing unread for the session, then
// makes sure every push written so far has been read and returns them.
func (d *ccDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	d.b.WaitDrained(d.cfg.login, d.cfg.session)
	// the response to a request comes after every notification written
	// before it, and the host handled those first
	d.host.Request("ping", nil)
	return d.gathered.take()
}

// systemNotices returns every notice of the adapter itself: its metadata and
// its text.
func (d *ccDriver) systemNotices() []channel.PushParams {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]channel.PushParams(nil), d.notices...)
}

// rawPushes returns every message push so far, as the host saw it.
func (d *ccDriver) rawPushes() []channel.PushParams {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]channel.PushParams(nil), d.pushes...)
}

// pushed returns how many messages the adapter pushed that nobody has taken
// yet.
func (d *ccDriver) pushed() int { return d.gathered.count() }

// pushed returns how many messages the follow printed that nobody has taken
// yet.
func (d *cliFollowDriver) pushed() int { return d.gathered.count() }

// streamDriver is a surface that follows the event stream.
type streamDriver interface {
	Driver
	pushed() int
	// take returns what the stream showed so far, without waiting for the
	// broker to have nothing unread.
	take() []Received
}

func (d *ccDriver) take() []Received { return d.gathered.take() }

func (d *cliFollowDriver) take() []Received { return d.gathered.take() }
