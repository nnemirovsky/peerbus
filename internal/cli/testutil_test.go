package cli

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
)

// cliEnv is the environment a test runs commands in: an isolated config
// directory, a working directory, a clock that a Sleep moves instead of
// waiting, and the stdin of the next run.
type cliEnv struct {
	t     *testing.T
	vars  map[string]string
	stdin string
	cwd   string
	clock *brokertest.Clock
	// onSleep runs at every Sleep of a polling loop, before the clock moves,
	// with what the running command wrote to stderr so far.
	onSleep func(stderr string)
	// lookupIP replaces the resolver of `login --paste` when set.
	lookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// pasteTimeout replaces the bound of a `login --paste` delivery when set.
	pasteTimeout time.Duration
	stderr       *bytes.Buffer
}

func newCLIEnv(t *testing.T) *cliEnv {
	t.Helper()
	return &cliEnv{
		t:     t,
		vars:  map[string]string{EnvConfigDir: filepath.Join(t.TempDir(), "config")},
		cwd:   t.TempDir(),
		clock: brokertest.NewClock(),
	}
}

func (e *cliEnv) configDir() string { return e.vars[EnvConfigDir] }

// set sets an environment variable of the next runs.
func (e *cliEnv) set(key, value string) { e.vars[key] = value }

// result is what a command run produced.
type result struct {
	stdout, stderr string
	code           int
}

// runCLI runs one command in env and captures its output and exit code.
// The stdin of the run is env.stdin, which is consumed.
func runCLI(t *testing.T, env *cliEnv, args ...string) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env.stderr = &stderr
	code := RunContext(context.Background(), args, Env{
		Stdin:    strings.NewReader(env.stdin),
		Stdout:   &stdout,
		Stderr:   &stderr,
		Getenv:   func(k string) string { return env.vars[k] },
		Cwd:      env.cwd,
		Clock:    env.clock.Now,
		LookupIP: env.lookupIP,

		pasteTimeout: env.pasteTimeout,
		Sleep: func(ctx context.Context, d time.Duration) error {
			if env.onSleep != nil {
				env.onSleep(stderr.String())
			}
			env.clock.Advance(d)
			return ctx.Err()
		},
	})
	env.stdin = ""
	return result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

var userCodePattern = regexp.MustCompile(`enter the code (\S+)`)

// userCode extracts the device code a login printed.
func userCode(t *testing.T, text string) string {
	t.Helper()
	m := userCodePattern.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no device code in %q", text)
	}
	return m[1]
}

// wantCode fails the test unless the run exited with code.
func (r result) wantCode(t *testing.T, code int) result {
	t.Helper()
	if r.code != code {
		t.Fatalf("exit code %d, want %d\nstdout: %s\nstderr: %s", r.code, code, r.stdout, r.stderr)
	}
	return r
}

// writeFile writes a file into dir, creating the directory.
func writeFile(dir, name, content string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
}
