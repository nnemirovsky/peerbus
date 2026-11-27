package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

// TestSignalEndsACommandThatWaitsForStdin: `peerbus login` on a static
// broker reads the token from stdin. With stdin open and silent, as under an
// agent harness or at a terminal, SIGINT and SIGTERM must end the process.
// Both only cancel the context of the command, so a read of stdin that
// ignores the context kept the process alive until it was killed.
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

			// The command asks the broker what it is and then reads the
			// token from stdin. The signal handler was installed long
			// before the first request.
			select {
			case <-asked:
			case err := <-done:
				t.Fatalf("the command ended before it asked the broker: %v\n%s", err, stderr.String())
			case <-time.After(30 * time.Second):
				kill()
				t.Fatal("the command never asked the broker")
			}
			// Give it a moment to get from the reply to the read. If it
			// is slower than that the signal ends the request instead,
			// with the same exit code.
			time.Sleep(300 * time.Millisecond)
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
					t.Errorf("stderr = %q", stderr.String())
				}
			case <-time.After(15 * time.Second):
				kill()
				t.Fatalf("the command is still alive 15 s after %v, with stdin open", sig)
			}
		})
	}
}
