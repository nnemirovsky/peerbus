package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

// dispatch runs a command that needs no signal: one that ends by itself.
func dispatch(args []string, stdout, stderr io.Writer) int {
	return dispatchContext(context.Background(), args, stdout, stderr)
}

// TestTopLevelVersion: `peerbus --version` prints the version and exits 0,
// WITHOUT requiring a subcommand.
func TestTopLevelVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := dispatch([]string{"--version"}, &out, &errb); code != 0 {
		t.Fatalf("--version exit %d, want 0 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(out.String(), "peerbus ") {
		t.Fatalf("stdout = %q, want version string", out.String())
	}
}

// TestNoArgsExits2: `peerbus` with no args prints usage to stderr and exits
// 2 (unknown-subcommand class of failure).
func TestNoArgsExits2(t *testing.T) {
	var out, errb bytes.Buffer
	if code := dispatch(nil, &out, &errb); code != 2 {
		t.Fatalf("no args exit %d, want 2 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(errb.String(), "a subcommand is required") {
		t.Fatalf("stderr = %q, want it to mention a required subcommand", errb.String())
	}
	if !strings.Contains(errb.String(), "usage: peerbus") {
		t.Fatalf("stderr = %q, want a usage block", errb.String())
	}
}

// TestHelpExits0: `peerbus help` prints usage to stdout and exits 0. Same
// for `-h` and `--help`.
func TestHelpExits0(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		var out, errb bytes.Buffer
		if code := dispatch([]string{arg}, &out, &errb); code != 0 {
			t.Fatalf("%s exit %d, want 0 (stderr=%q)", arg, code, errb.String())
		}
		if !strings.Contains(out.String(), "usage: peerbus") {
			t.Fatalf("%s stdout = %q, want a usage block", arg, out.String())
		}
	}
}

// TestUsageListsEveryCommand: the usage block names every subcommand the
// dispatcher routes.
func TestUsageListsEveryCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := dispatch([]string{"help"}, &out, &errb); code != 0 {
		t.Fatalf("help exit %d, want 0", code)
	}
	for _, want := range []string{
		"serve [--db PATH]",
		"token list --login LOGIN [--db PATH]",
		"token revoke --login LOGIN [--db PATH]",
		"audit verify [--db PATH]",
		"adapter --adapter=<mode>",
		"login [--url URL]",
		"logout",
		"status [--json]",
		"hmac set|clear",
		"--version",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the usage does not list %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "serve                        start the broker (not available") {
		t.Errorf("the usage still calls serve unavailable:\n%s", out.String())
	}
}

// TestUnknownCommandExits2: an unknown top-level subcommand prints the
// "unknown command" line and exits 2.
func TestUnknownCommandExits2(t *testing.T) {
	var out, errb bytes.Buffer
	if code := dispatch([]string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("unknown command exit %d, want 2 (stderr=%q)", code, errb.String())
	}
	if !strings.Contains(errb.String(), "unknown command") {
		t.Fatalf("stderr = %q, want unknown-command message", errb.String())
	}
}

// TestClientCommandsAreDelegated: login, logout, status and hmac run in
// internal/cli, with the exit codes and the one-line errors of that package.
func TestClientCommandsAreDelegated(t *testing.T) {
	t.Setenv("PEERBUS_CONFIG_DIR", t.TempDir())
	t.Setenv("PEERBUS_URL", "")
	t.Setenv("PEERBUS_TOKEN", "")
	t.Setenv("PEERBUS_HMAC_SECRET", "")
	t.Setenv("PEERBUS_SESSION", "")
	tests := []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{[]string{"status"}, 0, "no broker address", ""},
		{[]string{"hmac"}, 2, "", "usage: peerbus hmac set|clear"},
		{[]string{"logout"}, 0, "not logged in", ""},
		{[]string{"login"}, 2, "", "no broker address"},
	}
	for _, tt := range tests {
		var out, errb bytes.Buffer
		if code := dispatch(tt.args, &out, &errb); code != tt.code {
			t.Fatalf("%v exit %d, want %d (stderr=%q)", tt.args, code, tt.code, errb.String())
		}
		if !strings.Contains(out.String(), tt.stdout) || !strings.Contains(errb.String(), tt.stderr) {
			t.Fatalf("%v stdout=%q stderr=%q, want %q and %q", tt.args, out.String(), errb.String(), tt.stdout, tt.stderr)
		}
	}
}
