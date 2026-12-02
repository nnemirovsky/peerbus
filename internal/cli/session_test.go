package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
)

// user logs login in to b in a fresh environment and returns it.
func user(t *testing.T, b *brokertest.Broker, login string) *cliEnv {
	t.Helper()
	env := newCLIEnv(t)
	env.stdin = b.Token(login)
	runCLI(t, env, "login", "--url", b.URL(), "--token-stdin").wantCode(t, 0)
	return env
}

// userWithSession is user plus a session bound to the working directory.
func userWithSession(t *testing.T, b *brokertest.Broker, login, session string) *cliEnv {
	t.Helper()
	env := user(t, b, login)
	runCLI(t, env, "session", "use", session).wantCode(t, 0)
	return env
}

func TestSessionUseBindsTheDirectory(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")

	r := runCLI(t, env, "session", "use", "laptop").wantCode(t, 0)
	if !strings.Contains(r.stdout, "session laptop is ready") || !strings.Contains(r.stdout, env.cwd) {
		t.Fatalf("stdout = %q", r.stdout)
	}
	bindings, err := LoadBindings(env.configDir())
	if err != nil {
		t.Fatal(err)
	}
	if bindings[env.cwd] != "laptop" {
		t.Fatalf("bindings = %v", bindings)
	}
	show := runCLI(t, env, "session", "show").wantCode(t, 0)
	for _, want := range []string{"session: laptop", "peer:    alice/laptop", "from:    directory binding", "bound:   " + env.cwd} {
		if !strings.Contains(show.stdout, want) {
			t.Errorf("session show lacks %q:\n%s", want, show.stdout)
		}
	}
	// the session exists on the broker: a subscription list works
	runCLI(t, env, "subscribe", "alpha").wantCode(t, 0)
}

func TestSessionUseDirFlagBeforeOrAfterTheName(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")
	one, two := filepath.Join(env.cwd, "one"), filepath.Join(env.cwd, "two")

	runCLI(t, env, "session", "use", "--dir", one, "s1").wantCode(t, 0)
	runCLI(t, env, "session", "use", "s2", "--dir", "two").wantCode(t, 0)
	bindings, err := LoadBindings(env.configDir())
	if err != nil {
		t.Fatal(err)
	}
	if bindings[one] != "s1" || bindings[two] != "s2" {
		t.Fatalf("bindings = %v", bindings)
	}
}

func TestSessionUseBindsTheGitTopLevel(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	b := brokertest.New(t)
	env := user(t, b, "alice")
	repo := t.TempDir()
	if out, err := exec.Command("git", "-C", repo, "init", "-q").CombinedOutput(); err != nil {
		t.Skipf("git init failed: %v: %s", err, out)
	}
	env.cwd = filepath.Join(repo, "pkg", "deep")
	if err := os.MkdirAll(env.cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	runCLI(t, env, "session", "use", "laptop").wantCode(t, 0)
	bindings, err := LoadBindings(env.configDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 1 || bindings[repo] != "laptop" {
		t.Fatalf("bindings = %v, want only %s", bindings, repo)
	}
	// a directory below the repository finds the binding
	if got := runCLI(t, env, "session", "show").wantCode(t, 0); !strings.Contains(got.stdout, "bound:   "+repo) {
		t.Fatalf("session show:\n%s", got.stdout)
	}
}

func TestSessionUseFallsBackToTheDirectoryOutsideGit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the temp directory of a windows runner can sit inside a repository")
	}
	b := brokertest.New(t)
	env := user(t, b, "alice")
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(env.cwd))
	runCLI(t, env, "session", "use", "laptop").wantCode(t, 0)
	bindings, _ := LoadBindings(env.configDir())
	if bindings[env.cwd] != "laptop" {
		t.Fatalf("bindings = %v", bindings)
	}
}

func TestSessionUseRejections(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no name", []string{"session", "use"}, 2, "usage: peerbus session use"},
		{"two names", []string{"session", "use", "a", "b"}, 2, "usage: peerbus session use"},
		{"bad name", []string{"session", "use", "Bad Name"}, 2, "session"},
		{"no subcommand", []string{"session"}, 2, "usage:"},
		{"unknown subcommand", []string{"session", "frob"}, 2, `unknown session command "frob"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := runCLI(t, env, tt.args...).wantCode(t, tt.code)
			if !strings.Contains(r.stderr, tt.want) {
				t.Fatalf("stderr = %q, want %q", r.stderr, tt.want)
			}
		})
	}
}

func TestSessionUseNotLoggedIn(t *testing.T) {
	env := newCLIEnv(t)
	r := runCLI(t, env, "session", "use", "laptop").wantCode(t, 2)
	if !strings.Contains(r.stderr, "no broker address") {
		t.Fatalf("stderr = %q", r.stderr)
	}
}

// TestCommandsNeedASession: a command that works as a session fails with
// exit 2 and the one-line hint when none is set.
func TestCommandsNeedASession(t *testing.T) {
	b := brokertest.New(t)
	env := user(t, b, "alice")
	for _, args := range [][]string{
		{"session", "show"},
		{"peers"},
		{"subscribe", "alpha"},
		{"unsubscribe", "alpha"},
		{"send", "--topic", "alpha", "hello"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			r := runCLI(t, env, args...).wantCode(t, 2)
			if got := strings.TrimSpace(r.stderr); got != "peerbus: no session is set: run `peerbus session use NAME`" {
				t.Fatalf("stderr = %q", got)
			}
		})
	}
}

func TestSessionListShowsOwnSessionsAndMarksTheCurrentOne(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	runCLI(t, env, "session", "use", "--dir", filepath.Join(env.cwd, "x"), "desk").wantCode(t, 0)
	userWithSession(t, b, "bob", "bobs")

	r := runCLI(t, env, "session", "list").wantCode(t, 0)
	if !strings.Contains(r.stdout, "alice/laptop") || !strings.Contains(r.stdout, "alice/desk") {
		t.Fatalf("list lacks own sessions:\n%s", r.stdout)
	}
	if strings.Contains(r.stdout, "bob") {
		t.Fatalf("list shows another login's session:\n%s", r.stdout)
	}
	for _, line := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		if strings.Contains(line, "alice/laptop") != strings.Contains(line, "(current)") {
			t.Errorf("only the session of this directory is current: %q", line)
		}
	}
}

func TestSessionRmRemovesTheSessionAndItsBindings(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	other := filepath.Join(env.cwd, "other")
	runCLI(t, env, "session", "use", "--dir", other, "laptop").wantCode(t, 0)
	runCLI(t, env, "session", "use", "--dir", filepath.Join(env.cwd, "keep"), "desk").wantCode(t, 0)

	r := runCLI(t, env, "session", "rm", "laptop").wantCode(t, 0)
	if !strings.Contains(r.stdout, "removed session laptop and 2 directory binding(s)") {
		t.Fatalf("stdout = %q", r.stdout)
	}
	bindings, _ := LoadBindings(env.configDir())
	if len(bindings) != 1 {
		t.Fatalf("bindings = %v, want only desk's", bindings)
	}
	list := runCLI(t, env, "session", "list").wantCode(t, 0)
	if strings.Contains(list.stdout, "alice/laptop") || !strings.Contains(list.stdout, "alice/desk") {
		t.Fatalf("list:\n%s", list.stdout)
	}

	r = runCLI(t, env, "session", "rm", "laptop").wantCode(t, 1)
	if !strings.Contains(r.stderr, "unknown_session") {
		t.Fatalf("stderr = %q", r.stderr)
	}
}

func TestPeersDefaultsToActiveSessions(t *testing.T) {
	b := brokertest.New(t)
	userWithSession(t, b, "bob", "bobs")
	b.Advance(25 * time.Hour)
	env := newCLIEnv(t)
	env.clock.Advance(25 * time.Hour)
	env.stdin = b.Token("alice")
	runCLI(t, env, "login", "--url", b.URL(), "--token-stdin").wantCode(t, 0)
	runCLI(t, env, "session", "use", "laptop").wantCode(t, 0)

	r := runCLI(t, env, "peers").wantCode(t, 0)
	if !strings.Contains(r.stdout, "alice/laptop") || !strings.Contains(r.stdout, "(you)") || strings.Contains(r.stdout, "bob/bobs") {
		t.Fatalf("peers:\n%s", r.stdout)
	}
	all := runCLI(t, env, "peers", "--all").wantCode(t, 0)
	if !strings.Contains(all.stdout, "bob/bobs") || !strings.Contains(all.stdout, "alice/laptop") {
		t.Fatalf("peers --all:\n%s", all.stdout)
	}
	for _, line := range strings.Split(strings.TrimSpace(all.stdout), "\n") {
		if strings.Contains(line, "(you)") != strings.Contains(line, "alice/laptop") {
			t.Errorf("only the caller's own session is marked: %q", line)
		}
	}
}

// TestPeersSessionFlag: --session names the session marked as you, ahead of
// PEERBUS_SESSION and the directory binding.
func TestPeersSessionFlag(t *testing.T) {
	b := brokertest.New(t)
	env := userWithSession(t, b, "alice", "laptop")
	runCLI(t, env, "session", "use", "desk", "--dir", t.TempDir()).wantCode(t, 0)
	env.set(EnvSession, "laptop")

	r := runCLI(t, env, "peers", "--all", "--session", "desk").wantCode(t, 0)
	for _, line := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		if strings.Contains(line, "(you)") != strings.Contains(line, "alice/desk") {
			t.Errorf("only alice/desk is marked: %q", line)
		}
	}
	if !strings.Contains(r.stdout, "alice/laptop") {
		t.Fatalf("peers:\n%s", r.stdout)
	}
}
