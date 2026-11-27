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
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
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
	// Framed is the text the consumer reads: header, notice and the
	// prefixed body.
	Framed string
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
}

func (c driverConfig) self() string {
	return wire.PeerName(wire.NormalizeLogin(c.login), c.session)
}

func (c driverConfig) baseURL(b *brokertest.Broker) string {
	if c.url != "" {
		return c.url
	}
	return b.URL()
}

// trust returns the signer and the verifiers of the secret, none without it.
func (c driverConfig) trust(t testing.TB) (trust.Signer, []trust.Verifier) {
	t.Helper()
	if c.secret == "" {
		return nil, nil
	}
	s, err := trust.NewHMACSigner([]byte(c.secret))
	if err != nil {
		t.Fatal(err)
	}
	v, err := trust.NewHMACVerifier([]byte(c.secret))
	if err != nil {
		t.Fatal(err)
	}
	return s, []trust.Verifier{v}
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
	signer, verifiers := cfg.trust(t)
	return &apiDriver{
		t: t, c: c, cfg: cfg,
		sender: &client.Sender{Client: c, Session: cfg.session, Peer: cfg.self(), Signer: signer},
		rcv: &client.Receiver{
			Self: cfg.self(), Verifiers: verifiers, Dedupe: client.NewDedupe(0),
			Log: testLog{t}.logger(),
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
		surfaced, acks := d.rcv.Filter(reply.Messages)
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
	return &cliDriver{t: t, cfg: cfg, vars: vars, cwd: t.TempDir()}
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
	Tier     string `json:"tier"`
	TierNote string `json:"tier_note"`
	Text     string `json:"text"`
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
	admin    *client.Client
	done     chan int
}

func startCLIFollow(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	t.Helper()
	d := &cliFollowDriver{
		cliDriver: newCLIDriver(t, b, cfg),
		gathered:  &collector{},
		admin:     client.New(b.URL(), b.Token(cfg.login)),
		done:      make(chan int, 1),
	}
	ctx, cancel := context.WithCancel(context.Background())
	out := &lineWriter{fn: func(line []byte) { d.gathered.add(d.received(line)) }}
	go func() {
		_, code := d.run(ctx, out, "pull", "--follow", "--json")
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
	waitDrained(d.t, d.admin, d.cfg.session)
	return d.gathered.take()
}

// ---- MCP host: the adapters ----------------------------------------------

// rpcMessage is one JSON-RPC message from an adapter.
type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// mcpHost is a minimal MCP host: it speaks JSON-RPC over pipes to an adapter
// that runs in a goroutine and hands every notification to onNote, in
// order, before it reads the next message.
type mcpHost struct {
	t      testing.TB
	stdin  *io.PipeWriter
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	onNote func(method string, params json.RawMessage)

	mu      sync.Mutex
	nextID  int
	waiting map[string]chan rpcMessage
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
	cfg.Log = testLog{t}.logger()
	m, err := ctor(cfg)
	if err != nil {
		t.Fatalf("build the %s adapter: %v", mode, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &mcpHost{
		t: t, stdin: inW, cancel: cancel, done: make(chan error, 1),
		onNote: onNote, waiting: make(map[string]chan rpcMessage),
	}
	go func() {
		h.done <- m.Run(ctx)
		_ = outW.Close()
	}()
	go h.read(outR)
	t.Cleanup(h.stop)
	return h
}

func (h *mcpHost) read(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var m rpcMessage
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			h.t.Errorf("the adapter wrote something that is not JSON: %q", sc.Text())
			continue
		}
		if len(m.ID) > 0 && m.Method == "" {
			h.mu.Lock()
			ch := h.waiting[string(m.ID)]
			delete(h.waiting, string(m.ID))
			h.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		if h.onNote != nil {
			h.onNote(m.Method, m.Params)
		}
	}
}

func (h *mcpHost) write(v map[string]any) {
	h.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.stdin.Write(append(raw, '\n')); err != nil {
		h.t.Fatalf("write to the adapter: %v", err)
	}
}

// request sends one request and waits for its response.
func (h *mcpHost) request(method string, params any) rpcMessage {
	h.t.Helper()
	h.mu.Lock()
	h.nextID++
	id := h.nextID
	ch := make(chan rpcMessage, 1)
	key, _ := json.Marshal(id)
	h.waiting[string(key)] = ch
	h.mu.Unlock()
	h.write(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	select {
	case m := <-ch:
		return m
	case <-time.After(testTimeout):
		h.t.Fatalf("no response to %s", method)
		return rpcMessage{}
	}
}

// handshake runs initialize and notifications/initialized.
func (h *mcpHost) handshake() {
	h.t.Helper()
	res := h.request("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if res.Error != nil {
		h.t.Fatalf("initialize: %s", res.Error.Message)
	}
	h.write(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

// toolResult is the decoded result of a tools/call.
type toolResult struct {
	isError bool
	text    string
	data    json.RawMessage
}

// call calls a tool and returns its result.
func (h *mcpHost) call(tool string, args any) toolResult {
	h.t.Helper()
	res := h.request("tools/call", map[string]any{"name": tool, "arguments": args})
	if res.Error != nil {
		h.t.Fatalf("%s: JSON-RPC error %d %s", tool, res.Error.Code, res.Error.Message)
	}
	var out struct {
		IsError    bool                    `json:"isError"`
		Content    []struct{ Text string } `json:"content"`
		Structured json.RawMessage         `json:"structuredContent"`
	}
	if err := json.Unmarshal(res.Result, &out); err != nil {
		h.t.Fatalf("%s: decode the result: %v", tool, err)
	}
	r := toolResult{isError: out.IsError, data: out.Structured}
	if len(out.Content) > 0 {
		r.text = out.Content[0].Text
	}
	return r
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
	r := d.host.call(name, args)
	if r.isError {
		return errors.New(r.text)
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
	signer, verifiers := cfg.trust(t)
	return adapter.Config{
		Client:    client.New(cfg.baseURL(b), b.Token(cfg.login)),
		Session:   cfg.session,
		Login:     cfg.login,
		Signer:    signer,
		Verifiers: verifiers,
	}
}

// ---- generic adapter -------------------------------------------------------

type genericDriver struct{ toolDriver }

func startGeneric(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	t.Helper()
	h := startMCPHost(t, adapter.ModeGeneric, adapterConfig(t, b, cfg), nil)
	h.handshake()
	return &genericDriver{toolDriver{t: t, name: "generic", cfg: cfg, host: h}}
}

// Receive calls bus_drain. The ack of the batch is sent by the next drain.
func (d *genericDriver) Receive(time.Duration) []Received {
	d.t.Helper()
	r := d.host.call("bus_drain", map[string]any{})
	if r.isError {
		d.t.Fatalf("bus_drain failed: %s", r.text)
	}
	var out struct {
		Messages []struct {
			ID       string `json:"id"`
			From     string `json:"from"`
			Kind     string `json:"kind"`
			Topic    string `json:"topic"`
			Tier     string `json:"tier"`
			TierNote string `json:"tier_note"`
			Text     string `json:"text"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(r.data, &out); err != nil {
		d.t.Fatalf("decode the drain: %v", err)
	}
	var rs []Received
	for _, m := range out.Messages {
		rs = append(rs, Received{
			ID: m.ID, From: m.From, Kind: m.Kind, Topic: m.Topic,
			Tier: m.Tier, Note: m.TierNote, Framed: m.Text,
		})
	}
	return rs
}

// ---- cc adapter -------------------------------------------------------------

// ccHeaderTier finds the tier and its parenthesised note in a header.
var ccHeaderTier = regexp.MustCompile(` · tier (\S+)(?: \(([^)]*)\))? · id `)

type ccDriver struct {
	toolDriver
	gathered *collector
	admin    *client.Client

	mu      sync.Mutex
	notices []map[string]string
	pushes  []channel.PushParams
}

func startCC(t testing.TB, b *brokertest.Broker, cfg driverConfig) Driver {
	return startCCDriver(t, b, cfg)
}

func startCCDriver(t testing.TB, b *brokertest.Broker, cfg driverConfig) *ccDriver {
	t.Helper()
	d := &ccDriver{gathered: &collector{}, admin: client.New(b.URL(), b.Token(cfg.login))}
	d.t, d.name, d.cfg = t, "cc", cfg
	d.host = startMCPHost(t, adapter.ModeCC, adapterConfig(t, b, cfg), d.onNote)
	d.host.handshake()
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
	if p.Meta[channel.MetaKind] == channel.KindSystem {
		d.mu.Lock()
		d.notices = append(d.notices, p.Meta)
		d.mu.Unlock()
		return
	}
	d.mu.Lock()
	d.pushes = append(d.pushes, p)
	d.mu.Unlock()
	r := Received{
		ID: p.Meta[channel.MetaMsgID], From: p.Meta[channel.MetaFrom], Kind: p.Meta[channel.MetaKind],
		Topic: p.Meta[channel.MetaTopic], Tier: p.Meta[channel.MetaTier], Framed: p.Content, escaped: true,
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
	waitDrained(d.t, d.admin, d.cfg.session)
	// the response to a request comes after every notification written
	// before it, and the host handled those first
	d.host.request("ping", nil)
	return d.gathered.take()
}

// systemNotices returns the metadata of every notice of the adapter itself.
func (d *ccDriver) systemNotices() []map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]map[string]string(nil), d.notices...)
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
}
