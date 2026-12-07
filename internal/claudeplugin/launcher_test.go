package claudeplugin

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// launcherTimeout bounds one run of the launcher.
const launcherTimeout = 30 * time.Second

// Everything here runs the real scripts/peerbus under sh, with a fake binary
// that answers --version with a chosen line and otherwise records what it
// was started with.

func skipWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the plugin's scripts are POSIX sh and run on linux and macos")
	}
}

// resolved returns a directory of the test with its symlinks resolved, so a
// path the test names equals the one `pwd -P` prints.
func resolved(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// pluginRoot makes a plugin root at path: a copy of the launcher and a
// plugin.json with the given version and, when name is not empty, name.
func pluginRoot(t *testing.T, path, name, version string) string {
	t.Helper()
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "peerbus"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(path, "scripts", "peerbus"), string(script), 0o755)
	doc := "{\n"
	if name != "" {
		doc += "  \"name\": \"" + name + "\",\n"
	}
	if version != "" {
		doc += "  \"version\": \"" + version + "\",\n"
	}
	doc += "  \"license\": \"MIT\"\n}\n"
	write(t, filepath.Join(path, ".claude-plugin", "plugin.json"), doc, 0o644)
	return path
}

// fakeBinary writes a script at path that prints versionOut for --version and
// otherwise writes its arguments, each in brackets so that their boundaries
// show, and the plugin variables to record.
func fakeBinary(t *testing.T, path, versionOut, record string) {
	t.Helper()
	body := "#!/bin/sh\n" +
		"if [ \"$1\" = \"--version\" ]; then printf '%s' '" + versionOut + "'; exit 0; fi\n" +
		"{\n" +
		"printf 'args='; for a in \"$@\"; do printf '[%s]' \"$a\"; done; printf '\\n'\n" +
		"printf 'version=%s\\n' \"${PEERBUS_PLUGIN_VERSION-<unset>}\"\n" +
		"if [ -n \"${PEERBUS_PLUGIN_ID+x}\" ]; then printf 'id=%s\\n' \"$PEERBUS_PLUGIN_ID\"; else printf 'id=<unset>\\n'; fi\n" +
		"} > '" + record + "'\n"
	write(t, path, body, 0o755)
}

// tools is a directory with the two programs the launcher needs from PATH, so
// that a binary installed on the machine running the test is never found.
func tools(t *testing.T) string {
	t.Helper()
	dir := resolved(t)
	linkTools(t, dir, "sed", "dirname")
	return dir
}

// linkTools links each named program of the test's PATH into dir, and skips
// the test when one is missing.
func linkTools(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not on PATH", name)
		}
		if err := os.Symlink(p, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

type run struct {
	stdout, stderr string
	code           int
}

// launch runs the launcher of root with exactly the environment env.
func launch(t *testing.T, root string, env []string, args ...string) run {
	t.Helper()
	return launchIn(t, "", filepath.Join(root, "scripts", "peerbus"), env, args...)
}

// launchIn runs the launcher at script in the working directory dir (the
// test's own when empty) with exactly the environment env.
func launchIn(t *testing.T, dir, script string, env []string, args ...string) run {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH")
	}
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(launcherTimeout):
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("the launcher did not end in %v", launcherTimeout)
	}
	r := run{stdout: out.String(), stderr: errb.String()}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatal(err)
		}
		r.code = ee.ExitCode()
	}
	return r
}

// recorded parses the record a fake binary wrote; nil when it did not run.
func recorded(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(line, "=")
		m[k] = v
	}
	return m
}

// failed checks a refusal: exit 1, nothing on stdout, one line on stderr that
// starts with the launcher's prefix and holds every want.
func failed(t *testing.T, r run, want ...string) {
	t.Helper()
	if r.code != 1 {
		t.Errorf("exit %d, want 1\nstderr: %s", r.code, r.stderr)
	}
	if r.stdout != "" {
		t.Errorf("stdout = %q, want nothing", r.stdout)
	}
	line := strings.TrimSuffix(r.stderr, "\n")
	if strings.Contains(line, "\n") || !strings.HasPrefix(line, "peerbus plugin: ") {
		t.Errorf("stderr = %q, want one line starting with the prefix", r.stderr)
	}
	for _, w := range want {
		if !strings.Contains(line, w) {
			t.Errorf("stderr = %q, missing %q", r.stderr, w)
		}
	}
}

// env builds a launcher environment: PATH holds the tools and the given
// directories, HOME is home.
func env(tl, home string, pathDirs []string, extra ...string) []string {
	path := strings.Join(append(append([]string(nil), pathDirs...), tl), string(os.PathListSeparator))
	return append([]string{"PATH=" + path, "HOME=" + home}, extra...)
}

func TestLauncherIsPOSIXShAndExecutable(t *testing.T) {
	skipWindows(t)
	path := filepath.Join(repoRoot, "scripts", "peerbus")
	if out, err := exec.Command("sh", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&0o111 == 0 {
		t.Errorf("mode %v is not executable", fi.Mode())
	}
}

func TestLauncherRunsMatchingBinary(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	root := pluginRoot(t, filepath.Join(resolved(t), "plugin"), "peerbus", "0.4.0")
	rec := filepath.Join(resolved(t), "rec")
	bin := filepath.Join(resolved(t), "peerbus")
	fakeBinary(t, bin, "peerbus 0.4.0\n", rec)

	// an inherited PEERBUS_PLUGIN_VERSION never survives; an argument with a
	// space, an empty one and a glob reach the binary as they were given
	r := launch(t, root, env(tl, "", nil, "PEERBUS_BIN="+bin, "PEERBUS_PLUGIN_VERSION=9.9.9"), "adapter", "--adapter=cc", "a b", "", "*")
	if r.code != 0 || r.stderr != "" || r.stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	got := recorded(t, rec)
	if got["args"] != "[adapter][--adapter=cc][a b][][*]" || got["version"] != "0.4.0" {
		t.Errorf("record = %v", got)
	}
}

func TestLauncherPassesTheBinarysExit(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	root := pluginRoot(t, filepath.Join(resolved(t), "plugin"), "peerbus", "0.4.0")
	bin := filepath.Join(resolved(t), "peerbus")
	write(t, bin, "#!/bin/sh\n[ \"$1\" = --version ] && { printf 'peerbus 0.4.0'; exit 0; }\nexit 7\n", 0o755)
	if r := launch(t, root, env(tl, "", nil, "PEERBUS_BIN="+bin), "x"); r.code != 7 {
		t.Errorf("exit %d, want 7", r.code)
	}
}

func TestLauncherVersions(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	tests := []struct {
		name    string
		version string
		runs    bool
		code    int
		stderr  []string
	}{
		{"other version", "peerbus 0.3.0\n", false, 1, []string{"0.3.0", "0.4.0", "/peerbus:peerbus-setup"}},
		{"development build", "peerbus 0.0.0-dev\n", true, 0, []string{"note:", "0.0.0-dev", "0.4.0"}},
		{"garbage", "hello\n", false, 1, []string{"does not report a peerbus version", "/peerbus:peerbus-setup", "0.4.0"}},
		{"trailing words", "peerbus 0.4.0 extra\n", false, 1, []string{"does not report a peerbus version"}},
		{"no version", "peerbus \n", false, 1, []string{"does not report a peerbus version"}},
		{"nothing printed", "", false, 1, []string{"does not report a peerbus version"}},
		{"two lines", "peerbus 0.4.0\npeerbus 0.4.0\n", false, 1, []string{"does not report a peerbus version"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := pluginRoot(t, filepath.Join(resolved(t), "plugin"), "peerbus", "0.4.0")
			rec := filepath.Join(resolved(t), "rec")
			bin := filepath.Join(resolved(t), "peerbus")
			fakeBinary(t, bin, tc.version, rec)
			r := launch(t, root, env(tl, "", nil, "PEERBUS_BIN="+bin), "adapter")
			if r.stdout != "" {
				t.Errorf("stdout = %q", r.stdout)
			}
			if (recorded(t, rec) != nil) != tc.runs {
				t.Errorf("binary ran = %v, want %v", recorded(t, rec) != nil, tc.runs)
			}
			if tc.code == 1 {
				failed(t, r, tc.stderr...)
				return
			}
			if r.code != 0 || strings.Count(r.stderr, "\n") != 1 {
				t.Errorf("exit %d, stderr %q", r.code, r.stderr)
			}
			for _, w := range tc.stderr {
				if !strings.Contains(r.stderr, w) {
					t.Errorf("stderr = %q, missing %q", r.stderr, w)
				}
			}
		})
	}
}

func TestLauncherWithoutVersionLine(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	root := pluginRoot(t, filepath.Join(resolved(t), "plugin"), "peerbus", "")
	r := launch(t, root, env(tl, "", nil), "adapter")
	failed(t, r, "cannot tell the plugin version", "plugin.json")
}

func TestLauncherFindsTheBinary(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	root := pluginRoot(t, filepath.Join(resolved(t), "plugin"), "peerbus", "0.4.0")
	good := "peerbus 0.4.0\n"

	t.Run("none", func(t *testing.T) {
		r := launch(t, root, env(tl, "", nil), "adapter")
		failed(t, r, "not installed (looked in ~/.local/bin and PATH)", "/peerbus:peerbus-setup", "0.4.0")
		r = launch(t, root, env(tl, resolved(t), nil), "adapter")
		failed(t, r, "not installed")
		empty := resolved(t)
		r = launch(t, root, env(tl, resolved(t), nil, "PEERBUS_INSTALL_DIR="+empty), "adapter")
		failed(t, r, "not installed (looked in "+empty+", ~/.local/bin and PATH)")
	})
	t.Run("the install dir comes before the local bin of home", func(t *testing.T) {
		home, dir := resolved(t), resolved(t)
		recHome, recDir := filepath.Join(resolved(t), "home"), filepath.Join(resolved(t), "dir")
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, recHome)
		fakeBinary(t, filepath.Join(dir, "peerbus"), good, recDir)
		if r := launch(t, root, env(tl, home, nil, "PEERBUS_INSTALL_DIR="+dir), "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, recDir) == nil || recorded(t, recHome) != nil {
			t.Errorf("install dir ran %v, home ran %v", recorded(t, recDir) != nil, recorded(t, recHome) != nil)
		}
	})
	t.Run("a relative PATH entry is ignored", func(t *testing.T) {
		cwd, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(cwd, "rel", "peerbus"), good, rec)
		r := launchIn(t, cwd, filepath.Join(root, "scripts", "peerbus"), env(tl, resolved(t), []string{"rel"}), "adapter")
		failed(t, r, "not installed")
		if recorded(t, rec) != nil {
			t.Error("the binary of a relative PATH entry ran")
		}
	})
	// a relative PEERBUS_BIN or PEERBUS_INSTALL_DIR would name a file of the
	// directory the launcher is started in, an untrusted checkout among them
	t.Run("a relative PEERBUS_BIN is refused", func(t *testing.T) {
		cwd, home := resolved(t), resolved(t)
		rec, recHome := filepath.Join(resolved(t), "rec"), filepath.Join(resolved(t), "home")
		fakeBinary(t, filepath.Join(cwd, "rel", "peerbus"), good, rec)
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, recHome)
		for _, v := range []string{filepath.Join("rel", "peerbus"), "./" + filepath.Join("rel", "peerbus")} {
			r := launchIn(t, cwd, filepath.Join(root, "scripts", "peerbus"), env(tl, home, nil, "PEERBUS_BIN="+v), "adapter")
			failed(t, r, "PEERBUS_BIN="+v+" is not an absolute path", "/peerbus:peerbus-setup")
		}
		if recorded(t, rec) != nil || recorded(t, recHome) != nil {
			t.Errorf("relative ran %v, home ran %v", recorded(t, rec) != nil, recorded(t, recHome) != nil)
		}
	})
	t.Run("a relative PEERBUS_INSTALL_DIR is refused", func(t *testing.T) {
		cwd, home := resolved(t), resolved(t)
		rec, recHome := filepath.Join(resolved(t), "rec"), filepath.Join(resolved(t), "home")
		fakeBinary(t, filepath.Join(cwd, "rel", "peerbus"), good, rec)
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, recHome)
		for _, v := range []string{"rel", "./rel", "~/rel"} {
			r := launchIn(t, cwd, filepath.Join(root, "scripts", "peerbus"), env(tl, home, nil, "PEERBUS_INSTALL_DIR="+v), "adapter")
			failed(t, r, "PEERBUS_INSTALL_DIR="+v+" is not an absolute path", "/peerbus:peerbus-setup")
		}
		if recorded(t, rec) != nil || recorded(t, recHome) != nil {
			t.Errorf("relative ran %v, home ran %v", recorded(t, rec) != nil, recorded(t, recHome) != nil)
		}
	})
	// under the sh of Git for Windows a drive-letter or UNC path is absolute
	// and taken as written; anywhere else it names a file of the current
	// directory and is refused like any relative path
	t.Run("a windows path is absolute only under a windows sh", func(t *testing.T) {
		cwd, empty, home := resolved(t), resolved(t), resolved(t)
		win := tools(t)
		write(t, filepath.Join(win, "uname"), "#!/bin/sh\necho MINGW64_NT-10.0-19045\n", 0o755)
		rec := filepath.Join(resolved(t), "rec")
		// on this OS C:\x\peerbus.exe is one file name in the current directory
		fakeBinary(t, filepath.Join(cwd, `C:\x\peerbus.exe`), good, rec)
		script := filepath.Join(root, "scripts", "peerbus")
		for _, tc := range []struct{ name, setting, value, onWindows string }{
			{"PEERBUS_BIN drive letter", "PEERBUS_BIN", `C:\x\peerbus.exe`, "is not an executable file"},
			{"PEERBUS_BIN UNC", "PEERBUS_BIN", `\\server\share\peerbus.exe`, "is not an executable file"},
			{"PEERBUS_INSTALL_DIR drive letter", "PEERBUS_INSTALL_DIR", `C:\x`, `not installed (looked in C:\x, `},
			{"PEERBUS_INSTALL_DIR forward slashes", "PEERBUS_INSTALL_DIR", `c:/x`, `not installed (looked in c:/x, `},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setting := tc.setting + "=" + tc.value
				r := launchIn(t, empty, script, env(win, home, nil, setting), "adapter")
				failed(t, r, tc.onWindows)
				if strings.Contains(r.stderr, "not an absolute path") {
					t.Errorf("refused as relative under a windows sh: %q", r.stderr)
				}
				r = launchIn(t, cwd, script, env(tl, home, nil, setting), "adapter")
				failed(t, r, setting+" is not an absolute path")
			})
		}
		if recorded(t, rec) != nil {
			t.Error("a file of the current directory ran")
		}
	})
	t.Run("the probe gets no stdin", func(t *testing.T) {
		bin := filepath.Join(resolved(t), "peerbus")
		// a probe that read its stdin would take the MCP stream's first bytes
		write(t, bin, "#!/bin/sh\nif [ \"$1\" = --version ]; then while read -r _; do :; done; printf 'peerbus 0.4.0'; exit 0; fi\n"+
			"IFS= read -r line; printf '%s\\n' \"$line\"\n", 0o755)
		sh, err := exec.LookPath("sh")
		if err != nil {
			t.Skip("sh is not on PATH")
		}
		cmd := exec.Command(sh, filepath.Join(root, "scripts", "peerbus"), "adapter")
		cmd.Env = env(tl, "", nil, "PEERBUS_BIN="+bin)
		cmd.Stdin = strings.NewReader("initialize\n")
		out, err := cmd.Output()
		if err != nil || string(out) != "initialize\n" {
			t.Fatalf("the binary read %q (%v), want the whole stdin", out, err)
		}
	})
	t.Run("local bin of home", func(t *testing.T) {
		home, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, rec)
		if r := launch(t, root, env(tl, home, nil), "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, rec) == nil {
			t.Error("the binary did not run")
		}
	})
	t.Run("install dir", func(t *testing.T) {
		dir, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(dir, "peerbus"), good, rec)
		if r := launch(t, root, env(tl, "", nil, "PEERBUS_INSTALL_DIR="+dir), "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, rec) == nil {
			t.Error("the binary did not run")
		}
	})
	t.Run("exe name", func(t *testing.T) {
		dir, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(dir, "peerbus.exe"), good, rec)
		if r := launch(t, root, env(tl, "", nil, "PEERBUS_INSTALL_DIR="+dir), "adapter"); r.code != 0 {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, rec) == nil {
			t.Error("the binary did not run")
		}
	})
	t.Run("path", func(t *testing.T) {
		dir, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(dir, "peerbus"), good, rec)
		if r := launch(t, root, env(tl, "", []string{dir}), "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, rec) == nil {
			t.Error("the binary did not run")
		}
	})
	t.Run("install dirs come before a stale binary on PATH", func(t *testing.T) {
		home, stale := resolved(t), resolved(t)
		recGood, recStale := filepath.Join(resolved(t), "good"), filepath.Join(resolved(t), "stale")
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, recGood)
		fakeBinary(t, filepath.Join(stale, "peerbus"), "peerbus 0.1.0\n", recStale)
		if r := launch(t, root, env(tl, home, []string{stale}), "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, recGood) == nil || recorded(t, recStale) != nil {
			t.Errorf("good ran %v, stale ran %v", recorded(t, recGood) != nil, recorded(t, recStale) != nil)
		}
	})
	t.Run("PEERBUS_BIN beats the install dirs", func(t *testing.T) {
		home, dir := resolved(t), resolved(t)
		recHome, recBin := filepath.Join(resolved(t), "home"), filepath.Join(resolved(t), "bin")
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, recHome)
		bin := filepath.Join(dir, "mine")
		fakeBinary(t, bin, good, recBin)
		if r := launch(t, root, env(tl, home, nil, "PEERBUS_BIN="+bin), "adapter"); r.code != 0 {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if recorded(t, recBin) == nil || recorded(t, recHome) != nil {
			t.Errorf("PEERBUS_BIN ran %v, home ran %v", recorded(t, recBin) != nil, recorded(t, recHome) != nil)
		}
	})
	t.Run("PEERBUS_BIN is the only candidate", func(t *testing.T) {
		home, rec := resolved(t), filepath.Join(resolved(t), "rec")
		fakeBinary(t, filepath.Join(home, ".local", "bin", "peerbus"), good, rec)
		plain := filepath.Join(resolved(t), "plain")
		write(t, plain, "#!/bin/sh\n", 0o644)
		r := launch(t, root, env(tl, home, nil, "PEERBUS_BIN="+plain), "adapter")
		failed(t, r, "PEERBUS_BIN="+plain, "is not an executable file", "/peerbus:peerbus-setup")
		if recorded(t, rec) != nil {
			t.Error("a fallback ran")
		}
		missing := filepath.Join(resolved(t), "missing")
		failed(t, launch(t, root, env(tl, home, nil, "PEERBUS_BIN="+missing), "adapter"), "PEERBUS_BIN="+missing)
	})
}

func TestLauncherPluginID(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	cacheRoot := func(base, market, plugin, ver string) string {
		return filepath.Join(base, ".claude", "plugins", "cache", market, plugin, ver)
	}
	tests := []struct {
		name string
		// root is where the plugin root is placed, under a fresh temp dir
		root func(base string) string
		// env is the Claude Code part of the environment
		env  func(t *testing.T, base, root string) []string
		want string // "" means no id
	}{
		{
			"installed", func(b string) string { return cacheRoot(b, "peerbus", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "peerbus@peerbus",
		},
		{
			"installed, trailing slash", func(b string) string { return cacheRoot(b, "peerbus", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r + "/"} }, "peerbus@peerbus",
		},
		{
			"a fork's marketplace", func(b string) string { return cacheRoot(b, "example-org", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "peerbus@example-org",
		},
		{
			"a commit hash as the version", func(b string) string { return cacheRoot(b, "peerbus", "peerbus", "3d0086a3c491") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "peerbus@peerbus",
		},
		{
			"another config dir", func(b string) string {
				return filepath.Join(b, "cc", "plugins", "cache", "peerbus", "peerbus", "0.4.0")
			},
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "peerbus@peerbus",
		},
		{
			"plugin dir", func(b string) string { return filepath.Join(b, "checkout") },
			func(_ *testing.T, b, r string) []string {
				return []string{"CLAUDE_PLUGIN_ROOT=" + r, "CLAUDE_PLUGIN_DATA=" + filepath.Join(b, "plugins", "data", "peerbus-inline")}
			}, "peerbus@inline",
		},
		{
			"plugin dir, trailing slash", func(b string) string { return filepath.Join(b, "checkout") },
			func(_ *testing.T, b, r string) []string {
				return []string{"CLAUDE_PLUGIN_ROOT=" + r, "CLAUDE_PLUGIN_DATA=" + filepath.Join(b, "plugins", "data", "peerbus-inline") + "/"}
			}, "peerbus@inline",
		},

		{
			"no CLAUDE_PLUGIN_ROOT", func(b string) string { return cacheRoot(b, "peerbus", "peerbus", "0.4.0") },
			func(_ *testing.T, _, _ string) []string { return nil }, "",
		},
		{
			"CLAUDE_PLUGIN_ROOT names another directory", func(b string) string { return filepath.Join(b, "checkout") },
			func(_ *testing.T, b, _ string) []string {
				return []string{"CLAUDE_PLUGIN_ROOT=" + b, "CLAUDE_PLUGIN_DATA=" + filepath.Join(b, "plugins", "data", "peerbus-inline")}
			}, "",
		},
		{
			"CLAUDE_PLUGIN_ROOT names another cache-shaped directory", func(b string) string { return filepath.Join(b, "checkout") },
			func(t *testing.T, b, _ string) []string {
				other := cacheRoot(b, "peerbus", "peerbus", "0.4.0")
				write(t, filepath.Join(other, "x"), "", 0o644)
				return []string{"CLAUDE_PLUGIN_ROOT=" + other}
			}, "",
		},
		{
			"a working tree with a fork's data dir", func(b string) string { return filepath.Join(b, "checkout") },
			func(_ *testing.T, b, r string) []string {
				return []string{"CLAUDE_PLUGIN_ROOT=" + r, "CLAUDE_PLUGIN_DATA=" + filepath.Join(b, "plugins", "data", "peerbus-example-org")}
			}, "",
		},
		{
			"a working tree without a data dir", func(b string) string { return filepath.Join(b, "checkout") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
		{
			"the plugin segment is not the plugin's name", func(b string) string { return cacheRoot(b, "peerbus", "other", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
		{
			"too few segments", func(b string) string { return filepath.Join(b, "plugins", "cache", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
		{
			"@ in the marketplace", func(b string) string { return cacheRoot(b, "a@b", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
		{
			"a space in the marketplace", func(b string) string { return cacheRoot(b, "my market", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
		{
			"a colon in the marketplace", func(b string) string { return cacheRoot(b, "a:b", "peerbus", "0.4.0") },
			func(_ *testing.T, _, r string) []string { return []string{"CLAUDE_PLUGIN_ROOT=" + r} }, "",
		},
	}
	for _, tc := range tests {
		for _, inherited := range []bool{false, true} {
			name := tc.name
			if inherited {
				name += ", inherited id"
			}
			t.Run(name, func(t *testing.T) {
				base := resolved(t)
				root := pluginRoot(t, tc.root(base), "peerbus", "0.4.0")
				rec := filepath.Join(resolved(t), "rec")
				bin := filepath.Join(resolved(t), "peerbus")
				fakeBinary(t, bin, "peerbus 0.4.0\n", rec)
				e := env(tl, "", nil, append(tc.env(t, base, root), "PEERBUS_BIN="+bin)...)
				if inherited {
					e = append(e, "PEERBUS_PLUGIN_ID=stale@stale")
				}
				if r := launch(t, root, e, "adapter"); r.code != 0 || r.stderr != "" || r.stdout != "" {
					t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
				}
				want := tc.want
				if want == "" {
					want = "<unset>"
				}
				if got := recorded(t, rec)["id"]; got != want {
					t.Errorf("PEERBUS_PLUGIN_ID = %q, want %q", got, want)
				}
			})
		}
	}

	t.Run("a plugin.json without a name line", func(t *testing.T) {
		base := resolved(t)
		root := pluginRoot(t, cacheRoot(base, "peerbus", "peerbus", "0.4.0"), "", "0.4.0")
		rec := filepath.Join(resolved(t), "rec")
		bin := filepath.Join(resolved(t), "peerbus")
		fakeBinary(t, bin, "peerbus 0.4.0\n", rec)
		e := env(tl, "", nil, "CLAUDE_PLUGIN_ROOT="+root, "PEERBUS_BIN="+bin)
		if r := launch(t, root, e, "adapter"); r.code != 0 || r.stderr != "" {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if got := recorded(t, rec)["id"]; got != "<unset>" {
			t.Errorf("PEERBUS_PLUGIN_ID = %q, want unset", got)
		}
	})
}

// TestLauncherRootForms: the plugin id is derived whatever form the paths
// take: a temp dir that is not resolved (macOS /var is /private/var), a
// CLAUDE_PLUGIN_ROOT or a launcher path through a symlink, a symlinked config
// directory, and a root with a space in it.
func TestLauncherRootForms(t *testing.T) {
	skipWindows(t)
	tl := tools(t)
	cache := func(base string) string {
		return filepath.Join(base, "plugins", "cache", "peerbus", "peerbus", "0.4.0")
	}
	symlink := func(t *testing.T, target, link string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		return link
	}
	tests := []struct {
		name string
		// place makes the plugin root under base and returns the
		// CLAUDE_PLUGIN_ROOT Claude Code passes and the path the launcher is
		// run by
		place func(t *testing.T, base string) (given, script string)
	}{
		{"unresolved temp dir", func(t *testing.T, base string) (string, string) {
			root := pluginRoot(t, cache(filepath.Join(base, ".claude")), "peerbus", "0.4.0")
			return root, filepath.Join(root, "scripts", "peerbus")
		}},
		{"CLAUDE_PLUGIN_ROOT through a symlink", func(t *testing.T, base string) (string, string) {
			root := pluginRoot(t, cache(filepath.Join(base, ".claude")), "peerbus", "0.4.0")
			return symlink(t, root, filepath.Join(base, "link")), filepath.Join(root, "scripts", "peerbus")
		}},
		{"the launcher run through a symlink", func(t *testing.T, base string) (string, string) {
			root := pluginRoot(t, cache(filepath.Join(base, ".claude")), "peerbus", "0.4.0")
			link := symlink(t, root, filepath.Join(base, "link"))
			return link, filepath.Join(link, "scripts", "peerbus")
		}},
		{"a symlinked config dir", func(t *testing.T, base string) (string, string) {
			pluginRoot(t, cache(filepath.Join(base, "dotfiles", "claude")), "peerbus", "0.4.0")
			home := symlink(t, filepath.Join(base, "dotfiles", "claude"), filepath.Join(base, "home", ".claude"))
			return cache(home), filepath.Join(cache(home), "scripts", "peerbus")
		}},
		{"a space in the root", func(t *testing.T, base string) (string, string) {
			root := pluginRoot(t, cache(filepath.Join(base, "Application Support", "claude")), "peerbus", "0.4.0")
			return root, filepath.Join(root, "scripts", "peerbus")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			given, script := tc.place(t, t.TempDir())
			rec := filepath.Join(resolved(t), "rec")
			bin := filepath.Join(resolved(t), "peerbus")
			fakeBinary(t, bin, "peerbus 0.4.0\n", rec)
			r := launchIn(t, "", script, env(tl, "", nil, "CLAUDE_PLUGIN_ROOT="+given, "PEERBUS_BIN="+bin), "adapter")
			if r.code != 0 || r.stderr != "" || r.stdout != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
			}
			if got := recorded(t, rec)["id"]; got != "peerbus@peerbus" {
				t.Errorf("PEERBUS_PLUGIN_ID = %q, want peerbus@peerbus", got)
			}
		})
	}
}

// shellFunc extracts the function called name, with the comment right above
// it, from the script at path.
func shellFunc(t *testing.T, path, name string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("%s has no %s function", path, name)
	}
	end := strings.Index(s[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("%s: %s has no end", path, name)
	}
	// the comment lines above it
	from := start
	for from > 0 {
		prev := strings.LastIndex(s[:from], "\n")
		if !strings.HasPrefix(s[prev+1:from], "#") {
			break
		}
		from = prev
	}
	return s[from+1 : start+end+3]
}

// TestScriptsShareFunctions: install.sh carries hand copies of the launcher's
// path check, version line reader and install directory search, so that its
// notes say what the launcher does; each copy must be the launcher's text, or
// a change to the launcher would leave the notes stale without a word.
func TestScriptsShareFunctions(t *testing.T) {
	for _, name := range []string{"is_abs", "manifest_version", "installed", "on_path"} {
		fn := shellFunc(t, filepath.Join(repoRoot, "scripts", "peerbus"), name)
		if other := shellFunc(t, filepath.Join(repoRoot, "scripts", "install.sh"), name); other != fn {
			t.Errorf("install.sh has another %s:\n%s\nthe launcher's:\n%s", name, other, fn)
		}
	}
}

// TestIsAbs runs the path check of the launcher alone, on every OS with an
// sh, under a stand-in uname: a drive-letter or UNC path counts as absolute
// only under the sh of Git for Windows, MSYS2 or Cygwin, which takes it as
// written. install.sh carries the same function (TestScriptsShareFunctions).
func TestIsAbs(t *testing.T) {
	fn := shellFunc(t, filepath.Join(repoRoot, "scripts", "peerbus"), "is_abs")
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH")
	}
	// the stand-in uname is a function, so no program of PATH answers
	// The script goes in a file, as the launcher does: passed with -c, the
	// command line of an MSYS or Cygwin sh would turn the pattern's "\\" into
	// one backslash before the shell read it.
	script := filepath.Join(t.TempDir(), "is_abs.sh")
	write(t, script, "uname() { printf '%s\\n' \"$PB_UNAME\"; }\n"+fn+"is_abs \"$PB_PATH\"\n", 0o644)
	unames := []string{"Linux", "Darwin", "MINGW64_NT-10.0-19045", "MSYS_NT-10.0-19045", "CYGWIN_NT-10.0-19045"}
	for _, tc := range []struct {
		path           string
		posix, windows bool
	}{
		{"/x", true, true},
		{"//server/share/x", true, true},
		{`C:\x`, false, true},
		{"c:/x", false, true},
		{`\\server\share\x`, false, true},
		{"rel", false, false},
		{"./rel", false, false},
		{"~/rel", false, false},
		{"C:x", false, false},
		{`\x`, false, false},
		{"", false, false},
	} {
		for _, u := range unames {
			want := tc.posix
			if u != "Linux" && u != "Darwin" {
				want = tc.windows
			}
			cmd := exec.Command(sh, script)
			cmd.Env = append(os.Environ(), "PB_UNAME="+u, "PB_PATH="+tc.path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if len(out) != 0 {
				t.Errorf("%q under %s printed %q", tc.path, u, out)
			}
			if got := err == nil; got != want {
				t.Errorf("is_abs %q under %s = %v, want %v", tc.path, u, got, want)
			}
		}
	}
}
