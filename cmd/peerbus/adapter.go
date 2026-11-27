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
	"time"

	"github.com/nnemirovsky/peerbus/internal/adapter"
	"github.com/nnemirovsky/peerbus/internal/cli"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// envName is the variable of peerbus v1 that named the adapter. v2 names a
// session instead.
const envName = "PEERBUS_NAME"

// whoAmITimeout bounds the call that asks the broker for the login when the
// credentials file holds none.
const whoAmITimeout = 30 * time.Second

// adapterRun implements `peerbus adapter`. ctx is the signal context of main:
// when it ends, the mode flushes what it has to, closes its stream and
// returns, without waiting for a read of stdin. Exit codes: 0 after a clean
// end, 1 when the adapter fails while running, 2 for a usage or
// configuration error.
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

	r, err := cli.Resolve(cli.Flags{}, getenv, env.Cwd)
	if err != nil {
		return usage("%v", err)
	}
	if r.URL == "" {
		return usage("no broker address: set %s or run `peerbus login --url URL`", cli.EnvURL)
	}
	if r.Token == "" {
		return usage("%s", r.NoTokenHint())
	}
	if r.Session == "" && *mode == adapter.ModeGeneric {
		return usage("the %s adapter needs a session: set %s or run `peerbus session use NAME` in this directory",
			*mode, cli.EnvSession)
	}
	if r.Session != "" {
		if err := wire.ValidateSessionName(r.Session); err != nil {
			return usage("%v", err)
		}
	}

	cfg := adapter.Config{
		Client:  client.New(r.URL, r.Token),
		Session: r.Session,
		Login:   r.Login,
		Stdin:   env.Stdin,
		Stdout:  env.Stdout,
		Log:     slog.New(slog.NewTextHandler(stderr, nil)),
	}
	if r.HMACSecret != "" {
		signer, err := trust.NewHMACSigner([]byte(r.HMACSecret))
		if err != nil {
			return usage("the HMAC secret: %v", err)
		}
		verifier, err := trust.NewHMACVerifier([]byte(r.HMACSecret))
		if err != nil {
			return usage("the HMAC secret: %v", err)
		}
		cfg.Signer, cfg.Verifiers = signer, []trust.Verifier{verifier}
	}
	if cfg.Login == "" {
		wctx, cancel := context.WithTimeout(ctx, whoAmITimeout)
		who, err := cfg.Client.WhoAmI(wctx)
		cancel()
		if err != nil && ctx.Err() != nil {
			return cli.ExitOK // interrupted before the adapter started
		}
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "peerbus: adapter: cannot tell who you are: %v\n", err)
			return cli.ExitFailed
		}
		cfg.Login = who.Login
	}

	m, err := ctor(cfg)
	if err != nil {
		return usage("%v", err)
	}
	if err := m.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(stderr, "peerbus: adapter: %v\n", err)
		return cli.ExitFailed
	}
	return cli.ExitOK
}
