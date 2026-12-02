package main

// `adapter` subcommand: a stdio MCP server for an agent runtime. The mode
// (--adapter=<mode>) is looked up in the registry of internal/adapter; this
// file resolves the configuration every mode needs and fails fast, with exit
// code 2, on anything that would make the adapter useless.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/adapter"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/version"
)

// envName is the variable of peerbus v1 that named the adapter. v2 names a
// session instead.
const envName = "PEERBUS_NAME"

// adapterRun implements `peerbus adapter`. ctx is the signal context of main:
// when it ends, the mode closes its stream and returns, without waiting for a
// read of stdin. Exit codes: 0 after a clean end, 1 when the adapter fails
// while running (the broker refuses the token, for one), 2 for a usage or
// configuration error.
//
// Nothing here talks to the broker. The mode does, next to serving MCP, and
// keeps trying while the broker cannot be reached: an MCP host starts its
// servers once, so an adapter that gave up at start would leave the session
// without the bus.
func adapterRun(ctx context.Context, args []string, env cli.Env) int {
	stderr := env.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	getenv := env.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	usage := func(format string, a ...any) int {
		_, _ = fmt.Fprintf(stderr, "peerbus: adapter: "+format+"\n", a...)
		return cli.ExitUsage
	}

	fs := flag.NewFlagSet("adapter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("adapter", "", "adapter mode: "+fmt.Sprint(adapter.Modes()))
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cli.ExitOK
		}
		return cli.ExitUsage
	}
	if fs.NArg() > 0 {
		return usage("unexpected argument %q", fs.Arg(0))
	}
	if *mode == "" {
		return usage("--adapter is required (known: %v)", adapter.Modes())
	}
	ctor, err := adapter.Resolve(*mode)
	if err != nil {
		return usage("%v", err)
	}
	if getenv(envName) != "" {
		return usage("%s is not used any more: name the session with %s", envName, cli.EnvSession)
	}

	// the configuration every client process needs, resolved as the CLI
	// commands resolve it
	d, err := cli.Dial(cli.Flags{}, getenv, env.Cwd, env.Clock)
	if err != nil {
		return usage("%v", err)
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	logKeys(logger, d)
	var push adapter.PushDecision
	if *mode == adapter.ModeCC {
		// decided once, here: the mode never looks at the process tree
		if push, err = adapter.DecidePush(getenv); err != nil {
			return usage("%v", err)
		}
		state := "off"
		if push.On {
			state = "on"
		}
		attrs := []any{"because", push.Reason}
		if v := strings.TrimSpace(getenv(version.EnvPluginVersion)); v != "" {
			attrs = append(attrs, "plugin_version", v)
			if id := strings.TrimSpace(getenv(version.EnvPluginID)); id != "" {
				attrs = append(attrs, "plugin_id", id)
			}
		}
		logger.Info("push is "+state+" for this session", attrs...)
	}
	m, err := ctor(adapter.Config{
		Client:    d.Client,
		Session:   d.Session,
		Login:     d.Login,
		Signer:    d.Signer,
		Verifiers: d.Verifiers,
		Accept:    d.Accept,
		Stdin:     env.Stdin,
		Stdout:    env.Stdout,
		Push:      push.On,
		Logger:    logger,
	})
	if errors.Is(err, adapter.ErrNoSession) {
		// whichever mode says so: how a session is named is this binary's
		// knowledge, not the mode's
		return usage("the %s adapter needs a session: set %s or run `peerbus session use NAME` in this directory",
			*mode, cli.EnvSession)
	}
	if err != nil {
		return usage("%v", err)
	}
	if err := m.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "peerbus: adapter: %v\n", err)
		return cli.ExitFailed
	}
	return cli.ExitOK
}

// logKeys says at start where the adapter signs from and where it takes the
// keys of its senders from, so a receiver that checks nothing against GitHub
// is not a surprise. The words are the ones of `peerbus status`.
func logKeys(logger *slog.Logger, d cli.Dialed) {
	desc := cli.DescribeKeys(d.Resolved, d.SSHFingerprint, d.SSHSource.String())
	logger.Info("signing and verification", "signing", desc.Signing, "sender_keys", desc.SenderKeys, "accept", desc.Accept)
	if desc.Warning != "" {
		logger.Warn(desc.Warning)
	}
}
