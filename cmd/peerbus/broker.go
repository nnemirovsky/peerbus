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
	"os/signal"
	"syscall"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// defaultDBPath is the store location used when --db is not given.
const defaultDBPath = broker.DefaultDBPath

// envHMACSecret names the end-to-end signing secret. Only clients hold it.
const envHMACSecret = "PEERBUS_HMAC_SECRET"

// notInThisBuildStep is what `adapter` prints while the v2 adapters are
// being built: the v1 runtime is gone and its replacement is not wired into
// the binary yet.
const notInThisBuildStep = "not available in this build step"

// brokerServe implements the `serve` subcommand: it runs the broker until
// the process is interrupted (Ctrl-C) or told to terminate.
//
// Exit codes: 0 after a clean shutdown, 1 when the broker could not start or
// failed while serving, 2 for a usage or configuration error.
func brokerServe(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveUntil(ctx, args, stdout, stderr)
}

// serveUntil is `serve` without the signal handling: it runs the broker
// until ctx is done.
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
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintln(stdout, version.String())
		return 0
	}

	cfg, err := broker.LoadConfig(broker.Config{DBPath: *dbPath})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: %v\n", err)
		return 2
	}
	if w := brokerSecretWarning(os.Getenv); w != "" {
		_, _ = fmt.Fprintln(stderr, w)
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	b, err := assembleBroker(cfg, log)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: serve: %v\n", err)
		return 1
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
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "peerbus: shut down cleanly")
	return 0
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
//   - it opens the store;
//   - it builds the identity provider the configuration selects. For the
//     static provider it makes the token rows match the configuration, which
//     takes a configured login over from a holder another provider admitted;
//   - it builds the service with the single audit writer, and records the
//     conversion and the hand-overs in the audit log.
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
	provider, handovers, err := buildProvider(cfg, st, log)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	svc, err := broker.NewService(cfg, st, provider, audit.NewAppender(st), broker.WithLogger(log))
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	svc.AuditMigration(migration)
	svc.AuditHandovers(handovers)
	log.Info("broker ready", "database", cfg.DBPath, "provider", provider.Name())
	return &assembledBroker{store: st, svc: svc}, nil
}

// buildProvider returns the identity provider the configuration selects. For
// the static provider it also syncs the token rows of the store with the
// configuration and returns the hand-overs that caused.
func buildProvider(cfg broker.Config, st *store.Store, log *slog.Logger) (identity.Provider, []store.Handover, error) {
	name, err := cfg.Provider()
	if err != nil {
		return nil, nil, err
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
			return nil, nil, fmt.Errorf("the github provider: %w", err)
		}
		return github, nil, nil
	}
	// No error of ParseStaticTokens repeats a part of the configuration.
	tokens, err := identity.ParseStaticTokens(cfg.StaticTokens)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", broker.EnvStaticTokens, err)
	}
	static := identity.NewStatic(tokens)
	handovers, err := st.SyncStaticTokens(static.Hashes())
	if err != nil {
		return nil, nil, fmt.Errorf("sync the static tokens: %w", err)
	}
	return static, handovers, nil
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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 || rest[0] != "verify" {
		fs.Usage()
		return 2
	}
	// The flag package stops at the first positional argument, so the flags
	// written after the verb need a second pass.
	if err := fs.Parse(rest[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}

	// OpenAudit reads a database of any schema version and changes nothing: it
	// neither creates a missing file nor migrates a v1 one.
	st, err := store.OpenAudit(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: open store %q: %v\n", *dbPath, err)
		return 2
	}
	defer func() { _ = st.Close() }()

	brk, err := audit.Verify(st)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: audit verify: %v\n", err)
		return 2
	}
	if brk != nil {
		_, _ = fmt.Fprintf(stdout, "audit chain BROKEN: %s\n", brk.Error())
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "audit chain OK")
	return 0
}

// brokerSecretWarning returns a warning when the end-to-end HMAC secret is in
// the broker's environment. The broker never uses it, and a broker host that
// holds it could sign messages as any peer, which is what end-to-end HMAC is
// meant to rule out.
func brokerSecretWarning(getenv func(string) string) string {
	if getenv(envHMACSecret) == "" {
		return ""
	}
	return "peerbus: warning: " + envHMACSecret + " is set, but the broker does not use it. " +
		"Remove it from the broker's environment so the broker host cannot sign messages; only the adapters need it."
}
