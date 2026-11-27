package main

// Broker subcommands: `serve` and `audit verify`. Exit codes for audit
// verify: 0 intact, 1 a break was found, 2 operational error.

import (
	"flag"
	"fmt"
	"io"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// defaultDBPath is the store location used when --db is not given.
const defaultDBPath = "peerbus.db"

// envHMACSecret names the end-to-end signing secret. Only clients hold it.
const envHMACSecret = "PEERBUS_HMAC_SECRET"

// notInThisBuildStep is what `serve` and `adapter` print while the v2 broker
// and the v2 adapters are being built: the v1 runtime is gone and their
// replacements are not wired into the binary yet.
const notInThisBuildStep = "not available in this build step"

// brokerServe is a stub until the v2 broker is wired in. It exits 2.
func brokerServe(_ []string, _, stderr io.Writer) int {
	_, _ = fmt.Fprintf(stderr, "peerbus: serve: %s\n", notInThisBuildStep)
	return 2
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
