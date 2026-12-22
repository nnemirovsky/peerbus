package main

// Broker subcommands: `serve` and `audit verify`. Exit codes for audit
// verify: 0 intact, 1 a break was found, 2 operational error.

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// defaultDBPath is the store location used when --db is not given.
const defaultDBPath = broker.DefaultDBPath

// serveUntil implements the `serve` subcommand: it runs the broker until ctx
// is done. ctx is the signal context of main, the same one every other
// command runs under, so the first SIGINT or SIGTERM starts the shutdown and
// a second one, sent while the shutdown hangs, ends the process.
//
// Exit codes: 0 after a clean shutdown, 1 when the broker could not start or
// failed while serving, 2 for a usage or configuration error.
//
// The configuration comes from the PEERBUS_* environment (see
// broker.LoadConfig); --db is the base of the database path and PEERBUS_DB
// overrides it. The broker's log goes to stderr.
func serveUntil(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peerbus serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print version and exit")
	dbPath := fs.String("db", defaultDBPath, "path to the durable SQLite store (PEERBUS_DB overrides it)")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "usage: peerbus serve [--db PATH]\n\n")
		_, _ = fmt.Fprintf(stderr, "The configuration is read from the PEERBUS_* environment. One identity\n")
		_, _ = fmt.Fprintf(stderr, "provider is required: %s (a list of login:token entries) or\n", broker.EnvStaticTokens)
		_, _ = fmt.Fprintf(stderr, "%s (the client id of a GitHub OAuth app).\n\n", broker.EnvGitHubClientID)
		_, _ = fmt.Fprintf(stderr, "flags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return cli.ExitUsage
	}
	if *showVersion {
		_, _ = fmt.Fprintln(stdout, version.String())
		return cli.ExitOK
	}

	cfg, err := broker.LoadConfig(broker.Config{DBPath: *dbPath})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: %v\n", err)
		return cli.ExitUsage
	}
	if w := brokerSecretWarning(os.Getenv); w != "" {
		_, _ = fmt.Fprintln(stderr, w)
	}

	if w := brokerKeyTokenWarning(cfg); w != "" {
		_, _ = fmt.Fprintln(stderr, w)
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	b, err := assembleBroker(cfg, log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: serve: %v\n", err)
		return cli.ExitFailed
	}
	defer b.close()

	// The background work stops with the server and is waited for, so the
	// store is not closed under a sweep.
	background, stopBackground := context.WithCancel(ctx)
	idle := make(chan struct{})
	go func() {
		defer close(idle)
		b.svc.RunBackground(background)
	}()
	err = b.svc.ListenAndServe(ctx, cfg.ListenAddr)
	stopBackground()
	<-idle
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: serve: %v\n", err)
		return cli.ExitFailed
	}
	_, _ = fmt.Fprintln(stdout, "peerbus: shut down cleanly")
	return cli.ExitOK
}

// assembledBroker is a broker that is built and does not serve yet: the open
// store and the service over it.
type assembledBroker struct {
	store *store.Store
	svc   *broker.Service
}

// close closes the store of the broker.
func (b *assembledBroker) close() { _ = b.store.Close() }

// assembleBroker builds the broker `serve` runs, in this order:
//
//   - it converts a v1 database (store.Migrate is the one place that does),
//     which drops the v1 message queue and keeps the audit log;
//   - it opens the store and records the conversion in the audit log, through
//     the single audit writer the service gets afterwards;
//   - it builds the identity provider the configuration selects. For the
//     static provider it makes the token rows match the configuration, which
//     takes a configured login over from a holder another provider admitted;
//   - it builds the service and records the hand-overs in the audit log.
func assembleBroker(cfg broker.Config, log *slog.Logger) (*assembledBroker, error) {
	migration, err := store.Migrate(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("migrate the database %q: %w", cfg.DBPath, err)
	}
	if migration.Migrated() {
		log.Warn("the v1 database was converted: its message queue is gone, its audit log is kept",
			"path", cfg.DBPath, "dropped_messages", migration.DroppedMessages)
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open the database %q: %w", cfg.DBPath, err)
	}
	// The conversion is recorded at once, before anything that can still
	// fail: the next start would find a v2 database and record nothing.
	appender := audit.NewAppender(st)
	if err := broker.AuditMigration(appender, migration); err != nil {
		_ = st.Close()
		return nil, err
	}
	provider, sync, err := buildProvider(cfg, st, log)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	svc, err := broker.NewService(cfg, st, provider, appender, broker.WithLogger(log))
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	svc.AuditStaticSync(sync)
	log.Info("broker ready", "database", cfg.DBPath, "provider", provider.Name())
	if cfg.OAuthEnabled() {
		log.Info("oauth on", "issuer", cfg.PublicURL)
	} else {
		log.Info("oauth off", "reason", cfg.OAuthOffReason())
	}
	return &assembledBroker{store: st, svc: svc}, nil
}

// buildProvider returns the identity provider the configuration selects. For
// the static provider it also syncs the token rows of the store with the
// configuration and returns what that changed (hand-overs, orphaned grants).
func buildProvider(cfg broker.Config, st *store.Store, log *slog.Logger) (identity.Provider, store.StaticSync, error) {
	name, err := cfg.Provider()
	if err != nil {
		return nil, store.StaticSync{}, err
	}
	if name != identity.ProviderStatic {
		github, err := identity.NewGitHub(identity.GitHubConfig{
			ClientID: cfg.GitHubClientID,
			BaseURL:  cfg.GitHubURL,
			APIURL:   cfg.GitHubAPIURL,
			Policy:   cfg.Policy(),
			OrgToken: cfg.GitHubOrgToken,
			Logger:   log,
		})
		if err != nil {
			return nil, store.StaticSync{}, fmt.Errorf("the github provider: %w", err)
		}
		return github, store.StaticSync{}, nil
	}
	// No error of ParseStaticTokens repeats a part of the configuration.
	tokens, err := identity.ParseStaticTokens(cfg.StaticTokens)
	if err != nil {
		return nil, store.StaticSync{}, fmt.Errorf("%s: %w", broker.EnvStaticTokens, err)
	}
	static := identity.NewStatic(tokens)
	sync, err := st.SyncStaticTokens(static.Hashes())
	if err != nil {
		return nil, store.StaticSync{}, fmt.Errorf("sync the static tokens: %w", err)
	}
	return static, sync, nil
}

// brokerAuditVerify implements the `audit verify` subcommand. The first
// positional arg must be the literal verb "verify"; the --db flag is
// accepted EITHER before or after the verb so callers may pass either
// `audit verify --db PATH` or `audit --db PATH verify`. The database is
// only read: a path that holds no database is an error, never a new file.
//
// Exit codes: 0 chain intact, 1 a break was found, 2 usage/operational
// error.
func brokerAuditVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peerbus audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", defaultDBPath, "path to the durable SQLite store")
	fs.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "usage: peerbus audit verify [--db PATH]\n")
	}
	if _, ok := parseVerb(fs, args, "verify"); !ok {
		return cli.ExitUsage
	}

	// OpenAudit reads a database of any schema version and changes nothing: it
	// neither creates a missing file nor migrates a v1 one.
	st, err := store.OpenAudit(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: open store %q: %v\n", *dbPath, err)
		return cli.ExitUsage
	}
	defer func() { _ = st.Close() }()

	brk, err := audit.Verify(st)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: audit verify: %v\n", err)
		return cli.ExitUsage
	}
	if brk != nil {
		_, _ = fmt.Fprintf(stdout, "audit chain BROKEN: %s\n", brk.Error())
		return cli.ExitFailed
	}
	_, _ = fmt.Fprintln(stdout, "audit chain OK")
	return cli.ExitOK
}

// brokerSecretWarning returns a warning when the end-to-end HMAC secret is in
// the broker's environment. The broker never uses it, and a broker host that
// holds it could sign messages as any peer, which is what end-to-end HMAC is
// meant to rule out.
func brokerSecretWarning(getenv func(string) string) string {
	if getenv(cli.EnvHMACSecret) == "" {
		return ""
	}
	return "peerbus: warning: " + cli.EnvHMACSecret + " is set, but the broker does not use it. " +
		"Remove it from the broker's environment so the broker host cannot sign messages; only the adapters need it."
}

// brokerKeyTokenWarning returns a warning when a GitHub broker has no org
// token: its lookups of the SSH keys of a sender are then unauthenticated,
// GitHub allows 60 of them an hour, and one lookup can cost two requests.
func brokerKeyTokenWarning(cfg broker.Config) string {
	if name, err := cfg.Provider(); err != nil || name != identity.ProviderGitHub || cfg.GitHubOrgToken != "" {
		return ""
	}
	return "peerbus: warning: " + broker.EnvGitHubOrgToken + " is not set, so the broker looks up the SSH keys of a sender " +
		"without a token. GitHub allows 60 such requests an hour and a lookup can cost two. " +
		"Set a token to raise the limit."
}
