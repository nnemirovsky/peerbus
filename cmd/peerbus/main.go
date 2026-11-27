// Command peerbus is the single multi-command binary for the peerbus
// project: one git/kubectl-style dispatcher for the broker and adapter
// subcommands.
//
// Subcommands:
//
//	serve [--db PATH]           run the broker until it is interrupted. The
//	                            configuration is read from the PEERBUS_*
//	                            environment.
//	token list|revoke --login LOGIN [--db PATH]
//	                            operator commands on the broker's host: show
//	                            or revoke the login tokens of a login.
//	audit verify [--db PATH]    walk the blake3 hash-chain audit log and
//	                            report any break.
//	adapter --adapter=<mode>    run an adapter: a stdio MCP server for an
//	                            agent runtime, configured by the PEERBUS_*
//	                            environment and the stored login.
//	login, logout, status, hmac the client commands of internal/cli; every
//	                            command that is not a server command goes
//	                            there.
//
// Top-level flags:
//
//	--version    print version and exit 0 (handled BEFORE subcommand parsing
//	             so `peerbus --version` works without a subcommand).
//	help, -h, --help  print the usage block listing the above subcommands.
//
// Unknown subcommand → "peerbus: unknown command %q" on stderr, usage block,
// exit 2. Per-subcommand exit codes are preserved (e.g. audit verify still
// exits 0 intact / 1 break / 2 operational).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"

	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/version"
)

func main() {
	// The first SIGINT or SIGTERM cancels ctx, and every command ends in an
	// orderly way: a follow stops, a login stops polling, a command that
	// waits for stdin stops waiting. From then on the signals have their
	// default effect again, so a second one ends a process that is stuck in
	// something no context reaches (a write to a pipe nobody reads).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	code := dispatchContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// dispatchContext routes the top-level args to the matching subcommand
// handler. It is split out of main so the routing is testable; each handler
// (serveUntil, tokenRun, brokerAuditVerify, adapterRun) is testable on its
// own as well. ctx is the context a signal cancels: every command that runs
// until it is interrupted, the broker included, ends with it.
func dispatchContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Top-level --version MUST work BEFORE subcommand parsing so
	// `peerbus --version` is answerable without a subcommand.
	if len(args) > 0 {
		switch args[0] {
		case "--version", "-version":
			_, _ = fmt.Fprintln(stdout, version.String())
			return cli.ExitOK
		case "help", "-h", "--help":
			printUsage(stdout)
			return cli.ExitOK
		}
	}

	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "peerbus: a subcommand is required")
		printUsage(stderr)
		return cli.ExitUsage
	}

	switch args[0] {
	case "serve":
		return serveUntil(ctx, args[1:], stdout, stderr)
	case "token":
		return tokenRun(args[1:], stdout, stderr)
	case "audit":
		return brokerAuditVerify(args[1:], stdout, stderr)
	case "adapter":
		env := cli.DefaultEnv()
		env.Stdout, env.Stderr = stdout, stderr
		return adapterRun(ctx, args[1:], env)
	default:
		if cli.Handles(args[0]) {
			env := cli.DefaultEnv()
			env.Stdout, env.Stderr = stdout, stderr
			return cli.RunContext(ctx, args, env)
		}
		_, _ = fmt.Fprintf(stderr, "peerbus: unknown command %q\n", args[0])
		printUsage(stderr)
		return cli.ExitUsage
	}
}

// parseVerb parses the arguments of a command that takes one verb and its
// flags on either side of it, so `audit verify --db PATH` and
// `audit --db PATH verify` are the same. It returns the verb, which is one of
// verbs. ok is false when the arguments are not that: an unknown flag, a
// missing or unknown verb, an argument too many. The flag set has said so on
// its output by then.
func parseVerb(fs *flag.FlagSet, args []string, verbs ...string) (verb string, ok bool) {
	if err := fs.Parse(args); err != nil {
		return "", false
	}
	rest := fs.Args()
	if len(rest) == 0 || !slices.Contains(verbs, rest[0]) {
		fs.Usage()
		return "", false
	}
	// The flag package stops at the first positional argument, so the flags
	// written after the verb need a second pass.
	if err := fs.Parse(rest[1:]); err != nil {
		return "", false
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return "", false
	}
	return rest[0], true
}

// printUsage emits the top-level usage block listing every subcommand. Kept
// in one place so `help`, no-args, and unknown-command all show the same
// surface.
func printUsage(w io.Writer) {
	_, _ = fmt.Fprintf(w, "usage: peerbus <command> [flags]\n\n")
	_, _ = fmt.Fprintf(w, "commands:\n")
	cli.Usage(w)
	_, _ = fmt.Fprintf(w, "  serve [--db PATH]            run the broker (configured by PEERBUS_* variables)\n")
	_, _ = fmt.Fprintf(w, "  token list --login LOGIN [--db PATH]\n")
	_, _ = fmt.Fprintf(w, "                               list the login tokens of a login (on the broker host)\n")
	_, _ = fmt.Fprintf(w, "  token revoke --login LOGIN [--db PATH]\n")
	_, _ = fmt.Fprintf(w, "                               revoke the login tokens of a login (on the broker host)\n")
	_, _ = fmt.Fprintf(w, "  audit verify [--db PATH]     walk the blake3 audit hash-chain\n")
	_, _ = fmt.Fprintf(w, "  adapter --adapter=<mode>     run an adapter (cc or generic)\n\n")
	_, _ = fmt.Fprintf(w, "flags:\n")
	_, _ = fmt.Fprintf(w, "  --version                    print version and exit\n")
	_, _ = fmt.Fprintf(w, "  -h, --help                   print this help and exit\n")
}
