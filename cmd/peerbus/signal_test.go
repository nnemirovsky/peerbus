package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// runMainEnv makes the test binary run main instead of the tests.
const runMainEnv = "PEERBUS_TEST_RUN_MAIN"

// TestMain lets the test binary stand in for the peerbus binary: with
// PEERBUS_TEST_RUN_MAIN=1 it runs main on the arguments it was started with,
// so a test can start the real program as a process of its own and send it a
// signal.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// errTooEarly says a signal reached the command before it was reading stdin.
var errTooEarly = errors.New("the signal came before the read of stdin")

// signalWhileReadingStdin starts `peerbus login` against a static broker,
// waits until the command has asked the broker what it is, waits pause on top
// and sends sig. It returns errTooEarly when the signal ended the request
// instead of the read that follows it, and fails the test for any other
// outcome than the one wanted: exit code 1 with the "interrupted" message.
func signalWhileReadingStdin(t *testing.T, exe string, sig os.Signal, pause time.Duration) error {
	t.Helper()
	asked := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.InfoReply{
			ProtocolVersion: wire.ProtocolVersion,
			Auth:            wire.InfoAuth{Provider: "static"},
		})
		select {
		case asked <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	cmd := exec.Command(exe, "login", "--url", srv.URL)
	cmd.Env = []string{runMainEnv + "=1", "PEERBUS_CONFIG_DIR=" + t.TempDir(), "PATH=" + os.Getenv("PATH")}
	stdin, err := cmd.StdinPipe() // stays open and silent
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	kill := func() {
		_ = cmd.Process.Kill()
		<-done
	}

	// The command asks the broker what it is and then reads the token from
	// stdin. The signal handler was installed long before the first request.
	select {
	case <-asked:
	case err := <-done:
		t.Fatalf("the command ended before it asked the broker: %v\n%s", err, stderr.String())
	case <-time.After(30 * time.Second):
		kill()
		t.Fatal("the command never asked the broker")
	}
	select {
	case err := <-done:
		t.Fatalf("the command ended by itself with stdin open: %v\n%s", err, stderr.String())
	case <-time.After(pause):
	}
	if err := cmd.Process.Signal(sig); err != nil {
		kill()
		t.Fatal(err)
	}
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			t.Fatalf("the command ended with %v, want exit code 1\n%s", err, stderr.String())
		}
		if !strings.HasPrefix(stderr.String(), "peerbus: ") {
			t.Fatalf("stderr = %q", stderr.String())
		}
		if !strings.Contains(stderr.String(), "interrupted while waiting for input") {
			return errTooEarly
		}
		return nil
	case <-time.After(15 * time.Second):
		kill()
		t.Fatalf("the command is still alive 15 s after %v, with stdin open", sig)
		return nil
	}
}

// TestSignalEndsACommandThatWaitsForStdin: `peerbus login` on a static
// broker reads the token from stdin. With stdin open and silent, as under an
// agent harness or at a terminal, SIGINT and SIGTERM must end the process.
// Both only cancel the context of the command, so a read of stdin that
// ignores the context kept the process alive until it was killed.
//
// Nothing tells the test from outside that the command has reached the read,
// so the test goes by what the command says when it ends: only the read
// reports "interrupted while waiting for input". A signal that was too early
// ended the request before it, which proves nothing about the read; the test
// then tries again with a longer pause instead of passing on the wrong path.
func TestSignalEndsACommandThatWaitsForStdin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test sends POSIX signals to a child process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			for _, pause := range []time.Duration{20 * time.Millisecond, 200 * time.Millisecond, time.Second, 5 * time.Second} {
				if err := signalWhileReadingStdin(t, exe, sig, pause); err == nil {
					return
				}
			}
			t.Fatal("the signal ended the request to the broker every time, 5 s after it was answered included: the read of stdin was never reached")
		})
	}
}

// freePort returns a loopback address nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// TestSignalShutsTheBrokerDown: `peerbus serve` runs under the signal context
// of main, like every other command: SIGINT or SIGTERM shuts it down in good
// order, with exit code 0. (That context is also what gives a second signal
// its default effect back, so that it ends a shutdown that hangs.)
func TestSignalShutsTheBrokerDown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test sends POSIX signals to a child process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			addr := freePort(t)
			cmd := exec.Command(exe, "serve", "--db", filepath.Join(t.TempDir(), "peerbus.db"))
			cmd.Env = []string{
				runMainEnv + "=1", "PATH=" + os.Getenv("PATH"),
				"PEERBUS_LISTEN=" + addr,
				"PEERBUS_STATIC_TOKENS=alice:" + strings.Repeat("t", 40),
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			kill := func() {
				_ = cmd.Process.Kill()
				<-done
			}

			// the broker answers: it is serving, and its handler is installed
			deadline := time.After(30 * time.Second)
			for up := false; !up; {
				resp, err := http.Get("http://" + addr + wire.PathInfo)
				if err == nil {
					_ = resp.Body.Close()
					up = resp.StatusCode == http.StatusOK
					continue
				}
				select {
				case err := <-done:
					t.Fatalf("the broker ended before it served: %v\n%s", err, stderr.String())
				case <-deadline:
					kill()
					t.Fatalf("the broker never answered\n%s", stderr.String())
				case <-time.After(10 * time.Millisecond):
				}
			}

			if err := cmd.Process.Signal(sig); err != nil {
				kill()
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("the broker ended with %v, want exit code 0\n%s", err, stderr.String())
				}
				if !strings.Contains(stdout.String(), "shut down cleanly") {
					t.Errorf("stdout = %q, want the clean shutdown line", stdout.String())
				}
			case <-time.After(15 * time.Second):
				kill()
				t.Fatalf("the broker is still alive 15 s after %v\n%s", sig, stderr.String())
			}
		})
	}
}
