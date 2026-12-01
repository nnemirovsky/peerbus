//go:build e2e

// Package e2e drives the real peerbus binary: a broker and the clients are
// separate processes that talk over a loopback port, as they do in a
// deployment. Nothing here imports a broker or a client into the test
// process to stand in for one; the in-process suites live in
// internal/integration.
//
// Run it with `make e2e`. The tests need POSIX signals to stop a broker
// the way an operator does, so they run on Linux and macOS only.
package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// buildTimeout bounds the build of the binary under test.
const buildTimeout = 5 * time.Minute

// peerbusBin is the binary every test runs; TestMain builds it once.
// claudeBin is the stand-in for Claude Code (testdata/chainhelper) that a test
// puts between itself and an adapter. It is built under the name claude,
// which is how the adapter recognises Claude Code. wrapperBin is the same
// program under another name: a launcher the adapter looks through.
var peerbusBin, claudeBin, wrapperBin string

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	if runtime.GOOS == "windows" {
		fmt.Fprintln(os.Stderr, "e2e: skipped, the suite stops processes with POSIX signals")
		return 0
	}
	dir, err := os.MkdirTemp("", "peerbus-e2e-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: create the build directory: %v\n", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()

	bin := filepath.Join(dir, "peerbus")
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	// With the race detector on for the tests the binary is built with it as
	// well, so that `make e2e` checks the broker, the CLI and the adapters
	// for data races and not only the harness: a process that finds one
	// exits 66, which no test takes for a clean exit.
	args := []string{"build"}
	if raceEnabled {
		args = append(args, "-race")
	}
	build := exec.CommandContext(ctx, "go", append(args, "-o", bin, "./cmd/peerbus")...)
	build.Dir = ".." // go test runs in e2e/, the module root is one up
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build ./cmd/peerbus: %v\n", err)
		return 1
	}
	helper := filepath.Join(dir, "claude")
	build = exec.CommandContext(ctx, "go", "build", "-o", helper, "./e2e/testdata/chainhelper")
	build.Dir = ".."
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: build ./e2e/testdata/chainhelper: %v\n", err)
		return 1
	}
	wrapper := filepath.Join(dir, "launcher")
	if err := os.Link(helper, wrapper); err != nil {
		fmt.Fprintf(os.Stderr, "e2e: link the launcher: %v\n", err)
		return 1
	}
	peerbusBin, claudeBin, wrapperBin = bin, helper, wrapper
	return m.Run()
}
