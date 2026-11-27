package main

// Operator subcommands `token list` and `token revoke`. They work on the
// database file of a broker, on the broker's host, next to a broker that may
// be running: SQLite in WAL mode takes a second process.
//
// Neither command writes to the audit log. Its hash chain is only well
// defined under one writer, and that writer is the broker process, so an
// operator's revocation is reported on stdout and nowhere else.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/nnemirovsky/peerbus/internal/broker"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// tokenHashShown is how many characters of a token hash `token list` prints.
// A hash is never printed in full: it is what the broker looks a token up
// by.
const tokenHashShown = 12

const tokenUsage = "usage: peerbus token list|revoke --login LOGIN [--db PATH]\n"

// tokenRun implements `token list` and `token revoke`. The flags are taken
// on either side of the verb.
//
// Exit codes: 0 success, 1 the operation failed (no such database, a v1
// database, an unknown login, only static tokens to revoke), 2 usage error.
func tokenRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peerbus token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	loginFlag := fs.String("login", "", "the login whose tokens are listed or revoked")
	dbPath := fs.String("db", defaultDBPath, "path to the broker's SQLite store")
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, tokenUsage) }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 || (rest[0] != "list" && rest[0] != "revoke") {
		fs.Usage()
		return 2
	}
	verb := rest[0]
	// The flag package stops at the first positional argument, so the flags
	// written after the verb need a second pass.
	if err := fs.Parse(rest[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	if *loginFlag == "" {
		_, _ = fmt.Fprintln(stderr, "peerbus: token: --login is required")
		fs.Usage()
		return 2
	}
	if err := wire.ValidateLogin(*loginFlag); err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: --login: %v\n", err)
		return 2
	}
	login := wire.NormalizeLogin(*loginFlag)

	st, err := openBrokerStore(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	id, err := st.GetIdentity(login)
	if errors.Is(err, store.ErrUnknownIdentity) {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: the login %q has never logged in to this broker\n", login)
		return 1
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: %v\n", err)
		return 1
	}
	if verb == "list" {
		return tokenList(st, id, stdout, stderr)
	}
	return tokenRevoke(st, id, stdout, stderr)
}

// openBrokerStore opens the database of a broker that exists already. A
// path without a database is an error, never a new file, and a v1 database
// is left as it is: only `peerbus serve` converts one.
func openBrokerStore(path string) (*store.Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("open the database %q: %w", path, err)
	}
	st, err := store.Open(path)
	if errors.Is(err, store.ErrNeedsMigration) {
		return nil, fmt.Errorf("%q is a v1 database, which holds no login tokens: "+
			"start the broker once (peerbus serve) to convert it, then run this command again", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open the database %q: %w", path, err)
	}
	return st, nil
}

// tokenList prints the token rows of a login, oldest first, each with the
// start of its hash.
func tokenList(st *store.Store, id store.Identity, stdout, stderr io.Writer) int {
	tokens, err := st.ListTokens(id.Login)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "login %s, provider %s, admitted via %s\n", id.Login, id.Provider, id.Via)
	if len(tokens) == 0 {
		_, _ = fmt.Fprintln(stdout, "no tokens")
		return 0
	}
	now := time.Now()
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "HASH\tLABEL\tCREATED\tEXPIRES\tSTATE")
	for _, token := range tokens {
		expires := "never"
		if !token.Expires.IsZero() {
			expires = token.Expires.Format(time.RFC3339)
		}
		state := "active"
		switch {
		case token.Revoked():
			state = "revoked " + token.RevokedAt.Format(time.RFC3339)
		case token.Expired(now):
			state = "expired"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			shortHash(token.Hash), token.Label, token.Created.Format(time.RFC3339), expires, state)
	}
	if err := tw.Flush(); err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: %v\n", err)
		return 1
	}
	return 0
}

// shortHash returns the start of a token hash, enough to tell two rows
// apart and too little to look a token up by.
func shortHash(hash string) string {
	if len(hash) > tokenHashShown {
		return hash[:tokenHashShown] + "…"
	}
	return hash
}

// tokenRevoke revokes the tokens the broker issued to a login. The tokens of
// the static configuration are left alone: the configuration is
// authoritative and the next start of the broker would bring a revoked one
// back. When they are all the login has, the command revokes nothing and
// exits 1.
func tokenRevoke(st *store.Store, id store.Identity, stdout, stderr io.Writer) int {
	revoked, static, err := st.RevokeTokensFor(id.Login)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "peerbus: token: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "revoked %d token(s) of %s\n", revoked, id.Login)
	if revoked > 0 {
		_, _ = fmt.Fprintln(stdout, "a running broker refuses them from the next request on "+
			"and ends their event streams within one keep-alive interval")
	}
	if static == 0 {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "peerbus: token: %d static token(s) of %s were not revoked: "+
		"they are controlled by %s. Remove the login from that list and restart the broker.\n",
		static, id.Login, broker.EnvStaticTokens)
	if revoked == 0 {
		return 1
	}
	return 0
}
