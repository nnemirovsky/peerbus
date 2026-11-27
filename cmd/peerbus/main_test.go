package main

import (
	"bytes"
	"strings"
	"testing"
)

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
