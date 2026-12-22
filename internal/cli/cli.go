package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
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
	// Clock is the source of time. Nil means time.Now.
	Clock func() time.Time
	// Sleep waits for d or until ctx ends. Nil means a real timer. A test
	// replaces it so that a polling loop needs no real waiting.
	Sleep func(ctx context.Context, d time.Duration) error
	// Executable returns the path of the running binary. Nil means
	// os.Executable. `mcp-config` prints it.
	Executable func() (string, error)
	// LookPath finds a program on PATH. Nil means exec.LookPath.
	// `mcp-config` prefers its answer for peerbus when it is the same file
	// as Executable.
	LookPath func(file string) (string, error)
	// LookupIP resolves a host name to its addresses. Nil means the system
	// resolver. `login --paste` resolves the host of a sign-in address with
	// it and refuses one that is not a loopback address.
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// pasteTimeout replaces the bound of a `login --paste` delivery when it
	// is not zero. A test shortens it.
	pasteTimeout time.Duration
	// listen replaces net.Listen for the loopback listener of `login
	// --browser`, and after replaces time.After for its expiry. Tests set
	// them.
	listen func(network, address string) (net.Listener, error)
	after  func(d time.Duration) <-chan time.Time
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
	// flagHook, when set, sees every flag set flagSet builds. Commands uses
	// it to learn the flags of each command and verb.
	flagHook func(name, usage string, fs *flag.FlagSet)
}

func (a *app) now() time.Time {
	if a.env.Clock != nil {
		return a.env.Clock()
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
	name string
	// usage is the line of the command in the list `peerbus help` prints.
	usage string
	// detail is the usage the command itself prints, for a command that says
	// more there than its line of the list has room for. Empty means usage.
	detail  string
	summary string
	run     func(a *app, ctx context.Context, args []string) error
}

// commands returns the subcommand table. It is the one place that holds the
// usage of a command: the list of every command (Usage) and the command
// itself (usageOf) both read it here.
func commands() []command {
	return []command{
		{
			name:    "login",
			usage:   "login [--url URL] [--github-api-url URL] [--token-stdin | --paste | --browser | --start [--json] | --finish [--wait DURATION]]",
			summary: "log in to a broker", run: (*app).login,
		},
		{name: "logout", usage: "logout", summary: "revoke the login token and forget it", run: (*app).logout},
		{
			name:    "status",
			usage:   "status [--json] [--url URL] [--session NAME]",
			summary: "show the broker, identity, session and signing", run: (*app).status,
		},
		{
			name: "hmac", usage: "hmac set|clear",
			summary: "store or remove the shared HMAC secret (read from stdin)", run: (*app).hmac,
		},
		{
			name: "session", usage: "session use|show|list|rm",
			detail:  "session use NAME [--dir DIR] | show | list | rm NAME",
			summary: "manage the session of this directory", run: (*app).session,
		},
		{
			name: "key", usage: "key init|show|fetch|pin|unpin|pins",
			detail: "key init [--file PATH] [--comment TEXT] | show | fetch LOGIN [--fresh] | " +
				"pin LOGIN KEY|@FILE | unpin LOGIN [FINGERPRINT] | pins",
			summary: "manage the ssh signing key and the pinned keys of senders", run: (*app).key,
		},
		{name: "peers", usage: "peers [--all] [--session NAME]", summary: "list the sessions on the broker", run: (*app).peers},
		{
			name: "topic", usage: "topic create|info|list",
			detail:  "topic create NAME | info NAME | list [PREFIX]",
			summary: "create, inspect or list topics", run: (*app).topic,
		},
		{
			name: "subscribe", usage: "subscribe TOPIC [--from FROM]",
			detail:  "subscribe TOPIC [--from start|end|seq:N|session:NAME]",
			summary: "subscribe the session to a topic", run: (*app).subscribe,
		},
		{
			name: "unsubscribe", usage: "unsubscribe TOPIC",
			summary: "unsubscribe the session from a topic", run: (*app).unsubscribe,
		},
		{
			name:    "send",
			usage:   "send (--topic T | --to LOGIN/SESSION | --broadcast) [--json JSON | --file PATH | TEXT...]",
			summary: "send a message", run: (*app).send,
		},
		{
			name: "webhook", usage: "webhook set|show|clear|test",
			detail: "webhook set URL [--format github|standard] [--header NAME] [--prefix TEXT] " +
				"[--encoding hex|base64] (secret on stdin) | show [--json] | clear | test",
			summary: "push the session's messages to a webhook", run: (*app).webhook,
		},
		{
			name:    "mcp-config",
			usage:   "mcp-config claude|codex|stdio|remote [--session NAME] [--name NAME] [--oauth]",
			summary: "print the MCP server config for a host", run: (*app).mcpConfig,
		},
		{name: "message", usage: "message get ID [--json]", summary: "show a message by id", run: (*app).message},
		{
			name: "verify", usage: "verify ID [--json]",
			summary: "check a stored message against fresh keys of its sender", run: (*app).verify,
		},
		{
			name:    "pull",
			usage:   "pull [--follow] [--json] [--no-ack] [--limit N]",
			summary: "print unread messages and ack them", run: (*app).pull,
		},
	}
}

// verbs returns the alternatives right after the command's name in its usage
// line ("use|show|list|rm", or a single "get"); nil when the word after the
// name is no verb (a flag, a placeholder).
func (c command) verbs() []string {
	words := strings.Fields(c.usage)
	if len(words) < 2 || words[1][0] < 'a' || words[1][0] > 'z' {
		return nil
	}
	return strings.Split(words[1], "|")
}

// usageOf returns the usage the command called name prints about itself.
func usageOf(name string) string {
	for _, c := range commands() {
		if c.name == name {
			if c.detail != "" {
				return c.detail
			}
			return c.usage
		}
	}
	return name
}

// Command is a client command as the table holds it, with the flags its
// flag sets define. The skills' drift check reads it.
type Command struct {
	// Name is the word that starts the command.
	Name string
	// Flags are the flag names (without dashes) the command itself defines,
	// sorted.
	Flags []string
	// Verbs are the alternatives after the name, in table order.
	Verbs []Verb
}

// Verb is one alternative after a command's name.
type Verb struct {
	// Name is the verb.
	Name string
	// Flags are the flag names (without dashes) its flag set defines,
	// sorted.
	Flags []string
}

// flagSetInfo is one flag set a probe saw built.
type flagSetInfo struct {
	name, usage string
	fs          *flag.FlagSet
}

// probe runs c with args on a silent app and returns every flag set it
// built. Callers pass -h, so the run ends in the flag parse, before any
// side effect.
func probe(c command, args []string) []flagSetInfo {
	var got []flagSetInfo
	a := &app{
		env: Env{Stdout: io.Discard, Stderr: io.Discard},
		flagHook: func(name, usage string, fs *flag.FlagSet) {
			got = append(got, flagSetInfo{name: name, usage: usage, fs: fs})
		},
	}
	_ = c.run(a, context.Background(), args)
	return got
}

// flagNames returns the sorted names of the flags every set defines.
func flagNames(sets []flagSetInfo) []string {
	seen := map[string]bool{}
	for _, s := range sets {
		s.fs.VisitAll(func(f *flag.Flag) { seen[f.Name] = true })
	}
	return slices.Sorted(maps.Keys(seen))
}

// Commands returns every client command with its verbs and the flags its
// flag sets define, in table order. The flags are collected by running each
// command and verb with -h, so they cannot drift from the code.
//
// Its one caller is the skills' drift check in cmd/peerbus, which reads the
// skills of the plugin root and cannot reach a test-only seam of this
// package; so the hook it needs (app.flagHook, nil in every real run, where
// it costs a nil check per flag set) and Command, Verb and probe are
// production code.
func Commands() []Command {
	var out []Command
	for _, c := range commands() {
		cmd := Command{Name: c.name, Flags: flagNames(probe(c, []string{"-h"}))}
		for _, v := range c.verbs() {
			cmd.Verbs = append(cmd.Verbs, Verb{Name: v, Flags: flagNames(probe(c, []string{v, "-h"}))})
		}
		out = append(out, cmd)
	}
	return out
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

// RunContext runs one command and returns the exit code: 0 success, 1 a
// failed operation, 2 a usage or configuration error. ctx ends a command that
// waits (a login, a follow, a read of stdin).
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
			a.printError(msg)
		}
		return ee.code
	}
	a.printError(err.Error())
	var ce *ConfigError
	if errors.As(err, &ce) {
		return ExitUsage
	}
	return ExitFailed
}

// printError writes an error message to stderr, every line of it after
// "peerbus: ". A message can hold strings from outside (the broker's error
// message, a key server's answer), so its control characters are replaced
// and each of its lines carries the prefix: it can neither act on a terminal
// nor print a line that looks like the output of a command.
func (a *app) printError(msg string) {
	var b strings.Builder
	for line := range strings.SplitSeq(framing.PlainText(msg), "\n") {
		b.WriteString(programName + ": " + line + "\n")
	}
	_, _ = io.WriteString(a.stderr(), b.String())
}

// flagSet returns a flag set that prints its complaints to stderr.
func (a *app) flagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(programName+" "+name, flag.ContinueOnError)
	fs.SetOutput(a.stderr())
	fs.Usage = func() { _, _ = fmt.Fprintf(a.stderr(), "usage: %s %s\n", programName, usage) }
	if a.flagHook != nil {
		a.flagHook(name, usage, fs)
	}
	return fs
}

// commandFlags returns the flag set of the command called name, with the
// usage the subcommand table holds for it.
func (a *app) commandFlags(name string) *flag.FlagSet {
	return a.flagSet(name, usageOf(name))
}

// parseFlags parses args and turns a failure into what a command returns:
// flag.ErrHelp after -h, and errSilentUsage for anything else, because the
// flag package has printed its complaint by then.
func parseFlags(fs *flag.FlagSet, args []string) error {
	err := fs.Parse(args)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errSilentUsage
}

// parse parses args and rejects leftover arguments: the command takes none.
func parse(fs *flag.FlagSet, args []string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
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
		if err := parseFlags(fs, args); err != nil {
			return nil, err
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

// What a command says when the configuration lacks the broker or the session.
const (
	hintNoBroker  = "no broker address: run `peerbus login --url URL` or set " + EnvURL
	hintNoSession = "no session is set: run `peerbus session use NAME`"
	// hintNoSessionPlugin is hintNoSession under the plugin, whose adapter
	// names its own session.
	hintNoSessionPlugin = "the plugin's adapter names its own session: pass --session (or " + EnvSession + ")" +
		" with the session part of `self` from `bus_peers`, or bind one with `peerbus session use NAME`"
)

// Dialed is what a client process has before it talks to the broker: the
// resolved configuration, a client that carries the token, the signer, and
// the verifiers and the key lookup of incoming signatures.
type Dialed struct {
	Resolved
	// Client is the broker client, with the token.
	Client *client.Client
	// Signer signs outgoing messages: the SSH key when one is configured,
	// else the HMAC secret, else nil.
	Signer trust.Signer
	// SSHSource says where the SSH signing key lives; the zero value when
	// there is none. SSHFingerprint is the key's fingerprint.
	SSHSource      client.Source
	SSHFingerprint string
	// Verifiers check incoming signatures: the HMAC secret's when one is
	// configured, and always the SSH one (pins, and GitHub keys when the
	// provider recorded at login is github).
	Verifiers []trust.Verifier
	// Keys is the lookup behind the SSH verifier. FreshKeys is the same
	// lookup that always asks the source (`verify`, `key fetch`).
	Keys, FreshKeys keys.Resolver
	// Accept is what the receivers of this process let through.
	Accept client.Accept
}

// clientMissRefresh is how old a cached entry must be before a key miss asks
// GitHub again on a client. It is longer than the broker's, so a sender that
// signs with fresh keys cannot use up the quota of an unauthenticated client.
const clientMissRefresh = 10 * time.Minute

// Dial resolves the configuration of a client process (the commands of this
// package and the adapters share it) and builds what the process works with.
// It needs a broker address and a token and says how to get them when one is
// missing. Every error it returns is a usage or configuration error: the
// process exits 2 with it. clock is the source of time of the key cache
// (cli.Env.Clock); nil means time.Now.
func Dial(flags Flags, getenv func(string) string, cwd string, clock func() time.Time) (Dialed, error) {
	r, err := Resolve(flags, getenv, cwd)
	if err != nil {
		return Dialed{Resolved: r}, err
	}
	if r.URL == "" {
		return Dialed{Resolved: r}, usagef("%s", hintNoBroker)
	}
	if r.Token == "" {
		return Dialed{Resolved: r}, usagef("%s", r.NoTokenHint())
	}
	d := Dialed{Resolved: r, Client: client.New(r.URL, r.Token), Accept: r.Accept}
	hmacSigner, verifiers, err := hmacKeys(r.HMACSecret)
	if err != nil {
		return d, err
	}
	d.Signer = hmacSigner
	if r.SSHKey != "" {
		s, src, err := client.LoadSSHSigner(r.SSHKey, getenv)
		if err != nil {
			return d, configErrorf(err, "the SSH key (%s)", EnvSSHKey)
		}
		signer, err := trust.NewSSHSigner(s)
		if err != nil {
			return d, configErrorf(err, "the SSH key (%s)", EnvSSHKey)
		}
		d.Signer, d.SSHSource, d.SSHFingerprint = signer, src, signer.Fingerprint()
	}
	if d.Keys, d.FreshKeys, err = keyLookups(r, clock); err != nil {
		return d, err
	}
	// the lookup of one signature is bound by trust.DefaultSSHTimeout, well
	// under the idle watchdog of the stream
	d.Verifiers = append(verifiers, trust.SSHVerifier{Keys: d.Keys})
	return d, nil
}

// keyLookups builds the two lookups of the keys a sender may sign with: the
// receiver's pins for the broker first, then, when the provider recorded at
// login for this broker is github, the cached GitHub keys. Nothing but that
// record turns GitHub on; the broker's own answers never do. The second
// lookup always asks GitHub. clock is the cache's source of time.
func keyLookups(r Resolved, clock func() time.Time) (lookup, fresh keys.Resolver, err error) {
	if _, err := LoadPins(r.ConfigDir); err != nil { // a corrupt file stops the start
		return nil, nil, err
	}
	broker := brokerKey(r.URL)
	pins := func(_ context.Context, login string) ([]ssh.PublicKey, error) {
		p, err := LoadPins(r.ConfigDir)
		if err != nil {
			return nil, err
		}
		return p.Keys(broker, login), nil
	}
	if r.Provider != providerGitHub {
		l := keys.Lookup{Pins: pins}
		return l, l, nil
	}
	cache := keys.NewCache(keys.CacheConfig{
		Source:      &keys.GitHub{APIURL: r.GitHubAPIURL},
		MissRefresh: clientMissRefresh,
		Clock:       clock,
	})
	cache.Load(LoadKeyCache(r.ConfigDir))
	saved := &savingResolver{cache: cache, dir: r.ConfigDir}
	return keys.Lookup{Pins: pins, Next: saved},
		keys.Lookup{Pins: pins, Next: &savingResolver{cache: cache, dir: r.ConfigDir, fresh: true}}, nil
}

// providerGitHub is the provider whose keys a client fetches from GitHub.
const providerGitHub = "github"

// providerOIDC is the provider of a broker that signs users in through an
// OpenID Connect issuer, which publishes no keys of senders.
const providerOIDC = "oidc"

// savingResolver is a keys.Cache that saves itself to keys-cache.json after
// every lookup that asked GitHub, so the next process starts with the answer,
// or, when the request failed, with the failure backoff it started: a short
// process (`pull`, `verify` in a loop) then does not ask GitHub again inside
// that backoff either (a minute, ten for a final failure). A lookup whose
// deadline (the 5 s bound of trust.SSHVerifier) ends before GitHub answers
// leaves the request running in the cache; the save waits for it, up to
// saveTimeout, so a slow answer or failure is not kept in memory only.
type savingResolver struct {
	cache *keys.Cache
	dir   string
	fresh bool
	// waiting, when set, is called before the save waits for a request
	// that outlived the lookup's deadline. Tests only.
	waiting func()
}

// saveTimeout bounds the wait for the config lock after a lookup.
const saveTimeout = 5 * time.Second

// Keys implements keys.Resolver.
func (s *savingResolver) Keys(ctx context.Context, login, want string) (keys.Set, error) {
	asks := s.fresh || s.cache.WouldFetch(login, want)
	var (
		set keys.Set
		err error
	)
	if s.fresh {
		set, err = s.cache.Fresh().Keys(ctx, login, want)
	} else {
		set, err = s.cache.Keys(ctx, login, want)
	}
	if !asks {
		return set, err
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	switch cerr := ctx.Err(); {
	case errors.Is(cerr, context.DeadlineExceeded):
		// The lookup's deadline ended, not GitHub's answer: the request
		// runs on in the cache. Wait for it to be stored, then save it.
		if s.waiting != nil {
			s.waiting()
		}
		select {
		case <-s.cache.Settled(login):
		case <-sctx.Done():
			return set, err
		}
	case cerr != nil:
		// the caller gave up (the process is ending): no answer to save
		return set, err
	}
	snap := s.cache.Snapshot()
	if serr := UpdateKeyCache(sctx, s.dir, func(into keys.Snapshot) { MergeKeyCache(into, snap) }); serr != nil {
		slog.Warn("cannot save the key cache", "err", serr)
	}
	return set, err
}

// hmacKeys returns the HMAC signer and verifiers for a secret, and neither
// for an empty one. A secret that is too short is a configuration error,
// never a silently unsigned message.
func hmacKeys(secret string) (trust.Signer, []trust.Verifier, error) {
	if secret == "" {
		return nil, nil, nil
	}
	s, err := trust.NewHMACSigner([]byte(secret))
	if err != nil {
		return nil, nil, configErrorf(err, "the HMAC secret")
	}
	v, err := trust.NewHMACVerifier([]byte(secret))
	if err != nil {
		return nil, nil, configErrorf(err, "the HMAC secret")
	}
	return s, []trust.Verifier{v}, nil
}

// conn is a command's connection to the broker: what Dial built, the resolved
// configuration, a client carrying the token, the signer, the verifiers and
// what the receivers accept.
type conn struct {
	a         *app
	r         Resolved
	d         Dialed
	client    *client.Client
	signer    trust.Signer
	verifiers []trust.Verifier
	accept    client.Accept
}

// connect resolves the configuration and builds a client. It needs a
// broker address and a token and says how to get them when one is missing.
func (a *app) connect() (*conn, error) {
	return a.connectWith(Flags{})
}

// connectWith is connect with the flags of a command that takes some, such
// as --session.
func (a *app) connectWith(flags Flags) (*conn, error) {
	d, err := Dial(flags, a.getenv, a.env.Cwd, a.env.Clock)
	if err != nil {
		return nil, err
	}
	return &conn{a: a, r: d.Resolved, d: d, client: d.Client, signer: d.Signer, verifiers: d.Verifiers, accept: d.Accept}, nil
}

// session returns the resolved session name, or a usage error with the hint
// that tells how to set one.
func (c *conn) session() (string, error) {
	if c.r.Session == "" {
		return "", usagef("%s", hintNoSession)
	}
	return c.r.Session, nil
}

// peer returns the caller's full peer name "<login>/<session>" for display,
// asking the broker for the login when the credentials file does not hold it.
// A command that sends or receives messages uses messagingPeer.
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

// messagingPeer returns the peer name a command sends and receives as. The
// login in it is always the broker's answer, not the stored one: with a
// stored login that no longer matches the token (a static token that was
// given to another login, an edited file) every send would be refused as a
// sender mismatch, and every direct message would be dropped as addressed to
// somebody else and acked, which loses it. A difference is noted on stderr.
func (c *conn) messagingPeer(ctx context.Context) (string, error) {
	session, err := c.session()
	if err != nil {
		return "", err
	}
	login, differs, err := c.client.BrokerLogin(ctx, c.r.Login)
	if err != nil {
		return "", apiFail(err, "cannot tell who you are")
	}
	if differs {
		_, _ = fmt.Fprintf(c.a.stderr(),
			"%s: note: the stored login is %s, but the broker knows this token as %s; working as %s. Run `peerbus login` to store it.\n",
			programName, wire.NormalizeLogin(c.r.Login), login, login)
	}
	return wire.PeerName(login, session), nil
}

// sender builds a Sender for the resolved session.
func (c *conn) sender(ctx context.Context) (*client.Sender, error) {
	peer, err := c.messagingPeer(ctx)
	if err != nil {
		return nil, err
	}
	return &client.Sender{
		Client:  c.client,
		Session: c.r.Session,
		Peer:    peer,
		Signer:  c.signer,
		Clock:   c.a.now,
	}, nil
}

// receiver builds a Receiver for the resolved session; its Self is the
// caller's peer name and it verifies HMAC signatures when a secret is
// configured.
func (c *conn) receiver(ctx context.Context) (*client.Receiver, error) {
	peer, err := c.messagingPeer(ctx)
	if err != nil {
		return nil, err
	}
	return &client.Receiver{
		Self:      peer,
		Verifiers: c.verifiers,
		Accept:    c.accept,
		Dedupe:    client.NewDedupe(),
		Logger:    slog.New(slog.NewTextHandler(c.a.stderr(), nil)),
	}, nil
}

// login returns the caller's login for display: the one in the credentials
// file, else what the broker says.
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

// jsonLine encodes v as one line of JSON that is safe to print: DEL and the
// C1 controls of any string are written as escapes (framing.JSON), so the
// line stays one line and holds no control character.
func jsonLine(v any) ([]byte, error) {
	raw, err := framing.JSON(v)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// fieldPrinter returns a Printf to w for the human form of a report whose
// values came from outside (a broker's answers and error messages, a key
// server's answer): every string argument goes through framing.Field, so
// none may start a line of its own or act on a terminal. Write errors are
// ignored, as for every other line a command prints.
func fieldPrinter(w io.Writer) func(format string, args ...any) {
	return func(format string, args ...any) {
		for i, arg := range args {
			if s, ok := arg.(string); ok {
				args[i] = framing.Field(s)
			}
		}
		_, _ = fmt.Fprintf(w, format, args...)
	}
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
		Clock:  time.Now,
	}
}
