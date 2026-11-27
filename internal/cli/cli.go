package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// Exit codes of the commands.
const (
	ExitOK      = 0
	ExitFailed  = 1
	ExitUsage   = 2
	programName = "peerbus"
)

// Env is everything a command takes from the process around it, so a test
// can run a command without touching the real one.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	// Cwd is the working directory; it selects the directory binding.
	Cwd string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// Sleep waits for d or until ctx ends. Nil means a real timer. A test
	// replaces it so that a polling loop needs no real waiting.
	Sleep func(ctx context.Context, d time.Duration) error
}

// exitError carries an exit code. An empty message prints nothing: the
// command has already said what is wrong.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// usagef is a usage or configuration error: exit code 2.
func usagef(format string, args ...any) error {
	return &exitError{code: ExitUsage, err: fmt.Errorf(format, args...)}
}

// failf is a failed operation: exit code 1.
func failf(format string, args ...any) error {
	return &exitError{code: ExitFailed, err: fmt.Errorf(format, args...)}
}

// failWrap is a failed operation whose cause stays reachable.
func failWrap(err error, format string, args ...any) error {
	return &exitError{code: ExitFailed, err: fmt.Errorf(format+": %w", append(args, err)...)}
}

// apiFail is a failed operation whose cause is a broker call. A rate-limit
// error also says how long to wait.
func apiFail(err error, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	var we *wire.Error
	if errors.As(err, &we) && we.Code == wire.CodeRateLimited && we.RetryAfterSeconds > 0 {
		return &exitError{code: ExitFailed, err: fmt.Errorf("%s: %w (retry in %d seconds)", msg, err, we.RetryAfterSeconds)}
	}
	return &exitError{code: ExitFailed, err: fmt.Errorf("%s: %w", msg, err)}
}

// errSilentUsage is returned after the flag package printed its own
// complaint.
var errSilentUsage = &exitError{code: ExitUsage}

// app is a command run: the environment plus the helpers every command
// shares.
type app struct {
	env Env
}

func (a *app) now() time.Time {
	if a.env.Now != nil {
		return a.env.Now()
	}
	return time.Now()
}

func (a *app) sleep(ctx context.Context, d time.Duration) error {
	if a.env.Sleep != nil {
		return a.env.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (a *app) getenv(key string) string {
	if a.env.Getenv != nil {
		return a.env.Getenv(key)
	}
	return ""
}

func (a *app) stdout() io.Writer { return a.env.Stdout }
func (a *app) stderr() io.Writer { return a.env.Stderr }

func (a *app) stdin() io.Reader {
	if a.env.Stdin != nil {
		return a.env.Stdin
	}
	return strings.NewReader("")
}

// command is one entry of the subcommand table.
type command struct {
	name    string
	usage   string
	summary string
	run     func(a *app, ctx context.Context, args []string) error
}

// commands returns the subcommand table.
func commands() []command {
	return []command{
		{
			"login", "login [--url URL] [--token-stdin | --start [--json] | --finish [--wait DURATION]]",
			"log in to a broker", (*app).login,
		},
		{"logout", "logout", "revoke the login token and forget it", (*app).logout},
		{
			"status", "status [--json] [--url URL] [--session NAME]",
			"show the broker, identity, session and signing", (*app).status,
		},
		{"hmac", "hmac set|clear", "store or remove the shared HMAC secret (read from stdin)", (*app).hmac},
		{"session", "session use|show|list|rm", "manage the session of this directory", (*app).session},
		{"peers", "peers [--all]", "list the sessions on the broker", (*app).peers},
		{"topic", "topic create|info|list", "create, inspect or list topics", (*app).topic},
		{"subscribe", "subscribe TOPIC [--from FROM]", "subscribe the session to a topic", (*app).subscribe},
		{"unsubscribe", "unsubscribe TOPIC", "unsubscribe the session from a topic", (*app).unsubscribe},
		{
			"send", "send (--topic T | --to LOGIN/SESSION | --broadcast) [--json JSON | --file PATH | TEXT...]",
			"send a message", (*app).send,
		},
		{"message", "message get ID [--json]", "show a message by id", (*app).message},
		{
			"pull", "pull [--follow] [--json] [--no-ack] [--limit N]",
			"print unread messages and ack them", (*app).pull,
		},
	}
}

// Handles reports whether name is a command of this package.
func Handles(name string) bool {
	for _, c := range commands() {
		if c.name == name {
			return true
		}
	}
	return false
}

// Usage writes one line per command of this package to w.
func Usage(w io.Writer) {
	for _, c := range commands() {
		_, _ = fmt.Fprintf(w, "  %-26s %s\n", c.usage, c.summary)
	}
}

// Run runs one command and returns the exit code: 0 success, 1 a failed
// operation, 2 a usage or configuration error.
func Run(args []string, env Env) int {
	return RunContext(context.Background(), args, env)
}

// RunContext is Run with a context that ends a long-running command (a
// login that waits, a follow).
func RunContext(ctx context.Context, args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = io.Discard
	}
	if env.Stderr == nil {
		env.Stderr = io.Discard
	}
	a := &app{env: env}
	if len(args) == 0 {
		_, _ = fmt.Fprintf(env.Stderr, "%s: a command is required\n", programName)
		return ExitUsage
	}
	for _, c := range commands() {
		if c.name != args[0] {
			continue
		}
		err := c.run(a, ctx, args[1:])
		return a.report(err)
	}
	_, _ = fmt.Fprintf(env.Stderr, "%s: unknown command %q\n", programName, args[0])
	return ExitUsage
}

// report prints an error as "peerbus: <message>" and maps it to an exit
// code.
func (a *app) report(err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if msg := ee.Error(); msg != "" {
			_, _ = fmt.Fprintf(a.stderr(), "%s: %s\n", programName, msg)
		}
		return ee.code
	}
	_, _ = fmt.Fprintf(a.stderr(), "%s: %v\n", programName, err)
	var ce *ConfigError
	if errors.As(err, &ce) {
		return ExitUsage
	}
	return ExitFailed
}

// flagSet returns a flag set that prints its complaints to stderr.
func (a *app) flagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(programName+" "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr())
	fs.Usage = func() { _, _ = fmt.Fprintf(a.stderr(), "usage: %s %s\n", programName, usage) }
	return fs
}

// parse parses args and rejects leftover arguments: the command takes none.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errSilentUsage
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return errSilentUsage
	}
	return nil
}

// parseMixed parses args with flags allowed before, between and after the
// positional arguments, and returns the positional ones. It rejects a count
// outside [minArgs, 1].
func parseMixed(fs *flag.FlagSet, args []string, minArgs int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errSilentUsage
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) < minArgs || len(pos) > 1 {
		fs.Usage()
		return nil, errSilentUsage
	}
	return pos, nil
}

// resolve resolves the configuration for a command.
func (a *app) resolve(flags Flags) (Resolved, error) {
	return Resolve(flags, a.getenv, a.env.Cwd)
}

// conn is a command's connection to the broker: the resolved configuration
// and a client carrying the token.
type conn struct {
	a      *app
	r      Resolved
	client *client.Client
}

// connect resolves the configuration and builds a client. It needs a
// broker address and a token and says how to get them when one is missing.
func (a *app) connect() (*conn, error) {
	r, err := a.resolve(Flags{})
	if err != nil {
		return nil, err
	}
	if r.URL == "" {
		return nil, usagef("no broker address: run `peerbus login --url URL` or set %s", EnvURL)
	}
	if r.Token == "" {
		return nil, usagef("%s", r.NoTokenHint())
	}
	return &conn{a: a, r: r, client: client.New(r.URL, r.Token)}, nil
}

// session returns the resolved session name, or a usage error with the hint
// that tells how to set one.
func (c *conn) session() (string, error) {
	if c.r.Session == "" {
		return "", usagef("no session is set: run `peerbus session use NAME`")
	}
	return c.r.Session, nil
}

// peer returns the caller's full peer name "<login>/<session>", asking the
// broker for the login when the credentials file does not hold it.
func (c *conn) peer(ctx context.Context) (string, error) {
	session, err := c.session()
	if err != nil {
		return "", err
	}
	login, err := c.login(ctx)
	if err != nil {
		return "", err
	}
	return wire.PeerName(login, session), nil
}

// signer returns the HMAC signer when a secret is configured, and nil
// otherwise.
func (c *conn) signer() (trust.Signer, error) {
	if c.r.HMACSecret == "" {
		return nil, nil
	}
	s, err := trust.NewHMACSigner([]byte(c.r.HMACSecret))
	if err != nil {
		return nil, configErrorf(err, "the HMAC secret")
	}
	return s, nil
}

// sender builds a Sender for the resolved session.
func (c *conn) sender(ctx context.Context) (*client.Sender, error) {
	peer, err := c.peer(ctx)
	if err != nil {
		return nil, err
	}
	signer, err := c.signer()
	if err != nil {
		return nil, err
	}
	return &client.Sender{
		Client:  c.client,
		Session: c.r.Session,
		Peer:    peer,
		Signer:  signer,
		Now:     c.a.now,
	}, nil
}

// receiver builds a Receiver for the resolved session; its Self is the
// caller's peer name and it verifies HMAC signatures when a secret is
// configured.
func (c *conn) receiver(ctx context.Context) (*client.Receiver, error) {
	peer, err := c.peer(ctx)
	if err != nil {
		return nil, err
	}
	r := &client.Receiver{
		Self:   peer,
		Dedupe: client.NewDedupe(0),
		Log:    slog.New(slog.NewTextHandler(c.a.stderr(), nil)),
	}
	if r.Verifiers, err = c.verifiers(); err != nil {
		return nil, err
	}
	return r, nil
}

// verifiers returns the signature verifiers the configuration allows: the
// HMAC one when a secret is set, none otherwise.
func (c *conn) verifiers() ([]trust.Verifier, error) {
	if c.r.HMACSecret == "" {
		return nil, nil
	}
	v, err := trust.NewHMACVerifier([]byte(c.r.HMACSecret))
	if err != nil {
		return nil, configErrorf(err, "the HMAC secret")
	}
	return []trust.Verifier{v}, nil
}

// login returns the caller's login: the one in the credentials file, else
// what the broker says.
func (c *conn) login(ctx context.Context) (string, error) {
	if c.r.Login != "" {
		return c.r.Login, nil
	}
	who, err := c.client.WhoAmI(ctx)
	if err != nil {
		return "", apiFail(err, "cannot tell who you are")
	}
	return who.Login, nil
}

// jsonLine encodes v as one line of JSON that is safe to print: besides what
// encoding/json escapes on its own (the C0 controls, U+2028 and U+2029), DEL
// and the C1 controls are written as \u00XX escapes. A string taken from a
// peer (a payload, a body) can hold them, and printed raw they would reach a
// terminal as control characters, or, for NEL, cut the line in two for a
// consumer that splits by Unicode rules. The decoded value is unchanged.
func jsonLine(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(raw, 0x7f) < 0 && bytes.IndexByte(raw, 0xc2) < 0 {
		return append(raw, '\n'), nil
	}
	out := make([]byte, 0, len(raw)+16)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == 0x7f:
			out = append(out, `\u007f`...)
		case c == 0xc2 && i+1 < len(raw) && raw[i+1] >= 0x80 && raw[i+1] <= 0x9f:
			// U+0080..U+009F is encoded as C2 80..C2 9F: the second byte
			// is the code point.
			out = fmt.Appendf(out, `\u%04x`, raw[i+1])
			i++
		default:
			out = append(out, c)
		}
	}
	return append(out, '\n'), nil
}

// errInterrupted is what readInput returns when the command was told to stop
// while it was waiting for input.
var errInterrupted = errors.New("interrupted while waiting for input")

// readInput reads r to its end, at most limit+1 bytes, or until ctx ends
// (errInterrupted).
//
// A read from a terminal, or from a pipe whose writer stays open and silent,
// has no end and cannot be given a context. Left to itself it would keep a
// command alive through SIGINT and SIGTERM, which only cancel the context, so
// the read runs in a goroutine of its own and the command stops waiting for
// it when the context ends. The goroutine is left behind then; the process
// is about to exit.
func readInput(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, limit+1))
		done <- result{data, err}
	}()
	select {
	case res := <-done:
		return res.data, res.err
	case <-ctx.Done():
		return nil, errInterrupted
	}
}

// readSecret reads a single-line secret from stdin: at most limit bytes,
// surrounding whitespace removed. It stops waiting when ctx ends.
func (a *app) readSecret(ctx context.Context, limit int64) (string, error) {
	data, err := readInput(ctx, a.stdin(), limit)
	if err != nil {
		return "", failWrap(err, "cannot read stdin")
	}
	if int64(len(data)) > limit {
		return "", usagef("the value on stdin is longer than %d bytes", limit)
	}
	return strings.TrimSpace(string(data)), nil
}

// DefaultEnv returns the Env of the running process.
func DefaultEnv() Env {
	cwd, _ := os.Getwd()
	return Env{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Getenv: os.Getenv,
		Cwd:    cwd,
		Now:    time.Now,
	}
}
