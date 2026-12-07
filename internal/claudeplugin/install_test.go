package claudeplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// release is a stand-in for a release download server: it serves the files
// of its map and records every request path.
type release struct {
	srv   *httptest.Server
	mu    sync.Mutex
	files map[string]string
	seen  []string
}

func newRelease(t *testing.T, files map[string]string) *release {
	t.Helper()
	r := &release{files: files}
	r.srv = httptest.NewServer(r.handler())
	t.Cleanup(r.srv.Close)
	return r
}

// handler serves the files of r and records every request path.
func (r *release) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, req.URL.Path)
		body, ok := r.files[req.URL.Path]
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write([]byte(body))
	})
}

func (r *release) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// fakeAsset is a release binary: a script that reports version.
func fakeAsset(version string) string {
	return "#!/bin/sh\nprintf 'peerbus " + version + "\\n'\n"
}

// installEnv is one run of the install script.
type installEnv struct {
	t      *testing.T
	dir    string // the install directory
	home   string
	bin    string // the only PATH entry: a fake uname and links to the tools
	path   string
	cwd    string   // the working directory of the run; the test's when empty
	stdin  *os.File // the stdin of the run; none when nil
	script string
}

// installTools are the programs install.sh runs besides uname and the sum
// tool, all of them linked into the fake bin directory.
var installTools = []string{"sed", "dirname", "curl", "mkdir", "mktemp", "awk", "wc", "tr", "chmod", "mv", "rm"}

// newInstallEnv sets up a temp HOME, an install dir and a bin directory, the
// only PATH entry, with a fake uname that answers -s with osName and -m with
// machine, links to the tools the script needs and to sumTools. The test
// skips when one of them is not on its own PATH.
func newInstallEnv(t *testing.T, osName, machine string) *installEnv {
	t.Helper()
	return newInstallEnvWith(t, osName, machine, []string{"sha256sum"})
}

// newInstallEnvWith is newInstallEnv with the given sum tools on PATH.
func newInstallEnvWith(t *testing.T, osName, machine string, sumTools []string) *installEnv {
	t.Helper()
	skipWindows(t)
	home := resolved(t)
	bin := resolved(t)
	write(t, filepath.Join(bin, "uname"),
		"#!/bin/sh\ncase \"$1\" in -s) echo '"+osName+"';; -m) echo '"+machine+"';; esac\n", 0o755)
	linkTools(t, bin, append(slices.Clone(installTools), sumTools...)...)
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return &installEnv{
		t: t, home: home, bin: bin,
		dir:    filepath.Join(home, "inst"),
		path:   bin,
		script: string(script),
	}
}

// root makes a plugin root with the given version next to the script copy and
// returns the script path.
func (e *installEnv) root(version string) string {
	root := pluginRoot(e.t, filepath.Join(e.home, "plugin"), "peerbus", version)
	path := filepath.Join(root, "scripts", "install.sh")
	write(e.t, path, e.script, 0o755)
	return path
}

func (e *installEnv) run(script string, extraEnv []string, args ...string) run {
	e.t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		e.t.Skip("sh is not on PATH")
	}
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Dir = e.cwd
	if e.stdin != nil {
		cmd.Stdin = e.stdin
	}
	cmd.Env = []string{"PATH=" + e.path}
	if e.home != "" {
		cmd.Env = append(cmd.Env, "HOME="+e.home)
	}
	cmd.Env = append(cmd.Env, extraEnv...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-time.After(launcherTimeout):
		_ = cmd.Process.Kill()
		<-done
		e.t.Fatalf("the install script did not end in %v", launcherTimeout)
	}
	r := run{stdout: out.String(), stderr: errb.String()}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			e.t.Fatal(err)
		}
		r.code = ee.ExitCode()
	}
	return r
}

// noScratch fails when an install scratch directory is left in dir.
func noScratch(t *testing.T, dir string) {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, ".peerbus-install.*"))
	if len(m) != 0 {
		t.Errorf("scratch directory left behind: %v", m)
	}
}

func installed(t *testing.T, dir string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "peerbus"))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// goodRelease serves version's asset for the platform and a checksums.txt
// that lists every platform.
func goodRelease(t *testing.T, version, asset string) *release {
	t.Helper()
	body := fakeAsset(version)
	sums := sum(body) + "  " + asset + "\n" + sum("other") + "  peerbus_other\n"
	return newRelease(t, map[string]string{
		"/v" + version + "/checksums.txt": sums,
		"/v" + version + "/" + asset:      body,
	})
}

func TestInstallSyntax(t *testing.T) {
	skipWindows(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not on PATH")
	}
	if out, err := exec.Command(sh, "-n", filepath.Join(repoRoot, "scripts", "install.sh")).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
}

func TestInstallPicksTheAsset(t *testing.T) {
	for _, tc := range []struct{ os, machine, asset string }{
		{"Linux", "x86_64", "peerbus_linux_amd64"},
		{"Linux", "aarch64", "peerbus_linux_arm64"},
		{"Darwin", "arm64", "peerbus_darwin_arm64"},
		{"Darwin", "x86_64", "peerbus_darwin_amd64"},
	} {
		t.Run(tc.asset, func(t *testing.T) {
			e := newInstallEnv(t, tc.os, tc.machine)
			rel := goodRelease(t, "1.2.3", tc.asset)
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if got, ok := installed(t, e.dir); !ok || got != fakeAsset("1.2.3") {
				t.Errorf("installed binary = %q, %v", got, ok)
			}
			if !strings.Contains(r.stdout, "installed peerbus 1.2.3 to "+e.dir+"/peerbus") {
				t.Errorf("stdout = %q", r.stdout)
			}
			want := []string{"/v1.2.3/checksums.txt", "/v1.2.3/" + tc.asset}
			if got := rel.requests(); strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("requests = %v, want %v", got, want)
			}
			noScratch(t, e.dir)
		})
	}
}

// TestInstallProbeGetsNoStdin: the downloaded binary's --version runs with no
// stdin, as the launcher's probe does, so a binary that reads its stdin
// cannot hang the install on a terminal or a pipe that stays open.
func TestInstallProbeGetsNoStdin(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	body := "#!/bin/sh\nwhile read -r _; do :; done\nprintf 'peerbus 1.2.3\\n'\n"
	rel := newRelease(t, map[string]string{
		"/v1.2.3/checksums.txt":       sum(body) + "  peerbus_linux_amd64\n",
		"/v1.2.3/peerbus_linux_amd64": body,
	})
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// the write end stays open for the whole run: a probe that read stdin
	// would wait for it until the run's timeout
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	e.stdin = r
	res := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.stderr)
	}
	if got, ok := installed(t, e.dir); !ok || got != body {
		t.Errorf("installed binary = %q, %v", got, ok)
	}
}

func TestInstallRefusesPlatform(t *testing.T) {
	for _, tc := range []struct {
		os, machine string
		env         []string
	}{
		{"MINGW64_NT-10.0", "x86_64", nil},
		// a drive-letter PEERBUS_INSTALL_DIR is absolute there, so the
		// refusal is the platform's, not a relative path's
		{"MINGW64_NT-10.0", "x86_64", []string{`PEERBUS_INSTALL_DIR=C:\tools`}},
		{"Linux", "armv7l", nil},
	} {
		t.Run(tc.os+"/"+tc.machine+"/"+strings.Join(tc.env, ","), func(t *testing.T) {
			e := newInstallEnv(t, tc.os, tc.machine)
			rel := newRelease(t, nil)
			r := e.run(e.root("0.4.0"), tc.env, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 1 || !strings.Contains(r.stderr, "no release binary") {
				t.Fatalf("exit %d, want 1 and no release binary: %s", r.code, r.stderr)
			}
			if n := len(rel.requests()); n != 0 {
				t.Errorf("%d requests made", n)
			}
			if _, ok := installed(t, e.dir); ok {
				t.Error("a binary was installed")
			}
		})
	}
}

func TestInstallFailuresLeaveNothing(t *testing.T) {
	const asset = "peerbus_linux_amd64"
	body := fakeAsset("1.2.3")
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"checksum mismatch", map[string]string{
			"/v1.2.3/checksums.txt": sum("tampered") + "  " + asset + "\n",
			"/v1.2.3/" + asset:      body,
		}, "checksum mismatch for " + asset},
		{"no entry", map[string]string{
			"/v1.2.3/checksums.txt": sum(body) + "  peerbus_darwin_arm64\n",
			"/v1.2.3/" + asset:      body,
		}, "no entry for " + asset},
		{"two entries", map[string]string{
			"/v1.2.3/checksums.txt": sum(body) + "  " + asset + "\n" + sum(body) + "  " + asset + "\n",
			"/v1.2.3/" + asset:      body,
		}, "more than one entry"},
		{"no checksums.txt", map[string]string{
			"/v1.2.3/" + asset: body,
		}, "no checksums.txt"},
		{"no asset", map[string]string{
			"/v1.2.3/checksums.txt": sum(body) + "  " + asset + "\n",
		}, "cannot download " + asset},
		{"another version", map[string]string{
			"/v1.2.3/checksums.txt": sum(fakeAsset("1.2.4")) + "  " + asset + "\n",
			"/v1.2.3/" + asset:      fakeAsset("1.2.4"),
		}, "does not report peerbus 1.2.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := newRelease(t, tc.files)
			write(t, filepath.Join(e.dir, "peerbus"), "old", 0o755)
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 1 {
				t.Fatalf("exit %d, want 1: %s", r.code, r.stderr)
			}
			if !strings.Contains(r.stderr, tc.want) {
				t.Errorf("stderr = %q, want %q", r.stderr, tc.want)
			}
			if got, _ := installed(t, e.dir); got != "old" {
				t.Errorf("the existing binary was touched: %q", got)
			}
			noScratch(t, e.dir)
		})
	}
}

func TestInstallUsageErrorsMakeNoRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"dev", []string{"--version", "0.0.0-dev"}},
		{"two parts", []string{"--version", "1.2"}},
		{"four parts", []string{"--version", "1.2.3.4"}},
		{"a leading dot", []string{"--version", ".1.2"}},
		{"path", []string{"--version", "1.2.3/../x"}},
		{"trailing dot", []string{"--version", "1.2.3."}},
		{"empty part", []string{"--version", "1..3"}},
		{"unknown flag", []string{"--nope"}},
		{"missing value", []string{"--dir"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			args := append(append([]string{}, tc.args...), "--base-url", rel.srv.URL)
			if tc.name == "missing value" {
				args = tc.args
			}
			r := e.run(e.root("0.4.0"), nil, args...)
			if r.code != 2 {
				t.Fatalf("exit %d, want 2: %s", r.code, r.stderr)
			}
			if n := len(rel.requests()); n != 0 {
				t.Errorf("%d requests made", n)
			}
		})
	}
}

func TestInstallDevPluginVersionPointsAtMake(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	r := e.run(e.root("0.0.0-dev"), nil, "--dir", e.dir)
	if r.code != 2 || !strings.Contains(r.stderr, "make build") {
		t.Errorf("exit %d, stderr %q", r.code, r.stderr)
	}
}

func TestInstallRefusesRemoteHTTP(t *testing.T) {
	for _, base := range []string{
		"http://broker.example/releases",
		"http://127.0.0.1.example/releases",
		"http://127.0.0.1:80@broker.example/releases",
		"ftp://127.0.0.1/releases",
	} {
		t.Run(base, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", base)
			if r.code != 2 {
				t.Fatalf("exit %d, want 2: %s", r.code, r.stderr)
			}
			if _, err := os.Stat(e.dir); err == nil {
				t.Error("the install dir was created before the URL was refused")
			}
		})
	}
}

func TestInstallEnvironmentDirAndReplace(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	write(t, filepath.Join(e.dir, "peerbus"), "old", 0o755)
	r := e.run(e.root("0.4.0"), []string{"PEERBUS_INSTALL_DIR=" + e.dir}, "--version", "1.2.3", "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if got, _ := installed(t, e.dir); got != fakeAsset("1.2.3") {
		t.Errorf("binary = %q, want the new one", got)
	}
	noScratch(t, e.dir)
}

// TestInstallRefusesANonRegularDestination: mv puts the download inside a
// directory named peerbus, or inside the directory a symlink of that name
// points to, and succeeds, so either is refused before the move, with nothing
// moved into it and no scratch left.
func TestInstallRefusesANonRegularDestination(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, dest, elsewhere string)
	}{
		{"directory", func(t *testing.T, dest, _ string) {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"symlink to a directory", func(t *testing.T, dest, elsewhere string) {
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, dest); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			dest := filepath.Join(e.dir, "peerbus")
			elsewhere := filepath.Join(e.home, "elsewhere")
			if err := os.MkdirAll(elsewhere, 0o755); err != nil {
				t.Fatal(err)
			}
			tc.make(t, dest, elsewhere)
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 1 || !strings.Contains(r.stderr, dest+" exists and is not a regular file") {
				t.Fatalf("exit %d, want 1 and the refusal: %s", r.code, r.stderr)
			}
			if strings.Contains(r.stdout, "installed peerbus") {
				t.Errorf("stdout claims an install: %q", r.stdout)
			}
			for _, d := range []string{dest, elsewhere} {
				if entries, err := os.ReadDir(d); err != nil || len(entries) != 0 {
					t.Errorf("%s holds %v (%v), want it empty", d, entries, err)
				}
			}
			noScratch(t, e.dir)
		})
	}
}

// TestInstallReplacesASymlink: a symlink named peerbus, to a regular file or
// to nothing, is replaced by the binary itself, and what it pointed to is
// left alone.
func TestInstallReplacesASymlink(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target bool
	}{
		{"to a regular file", true},
		{"dangling", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			dest := filepath.Join(e.dir, "peerbus")
			target := filepath.Join(e.home, "other-peerbus")
			if tc.target {
				write(t, target, "other", 0o755)
			}
			if err := os.MkdirAll(e.dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, dest); err != nil {
				t.Fatal(err)
			}
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if fi, err := os.Lstat(dest); err != nil || !fi.Mode().IsRegular() {
				t.Fatalf("%s after the install: %v, %v", dest, fi, err)
			}
			if got, _ := installed(t, e.dir); got != fakeAsset("1.2.3") {
				t.Errorf("binary = %q, want the new one", got)
			}
			if tc.target {
				if b, err := os.ReadFile(target); err != nil || string(b) != "other" {
					t.Errorf("the symlink's target changed: %q, %v", b, err)
				}
			}
		})
	}
}

// TestInstallChecksTheDestinationAfterTheMove: a move that succeeds without
// putting the binary at the name (a stand-in mv) is a loud failure, not a
// report of an install.
func TestInstallChecksTheDestinationAfterTheMove(t *testing.T) {
	realMV, err := exec.LookPath("mv")
	if err != nil {
		t.Skip("mv is not on PATH")
	}
	for _, tc := range []struct {
		name, mv, old, want string
	}{
		// mv -f SRC DEST: the file goes to another name
		{
			"nothing at the name", "#!/bin/sh\nexec '" + realMV + "' -f \"$2\" \"$3.misplaced\"\n", "",
			"is not an executable regular file after the move",
		},
		// the old binary stays
		{
			"the old binary at the name", "#!/bin/sh\nexit 0\n", fakeAsset("1.2.2"),
			"does not report peerbus 1.2.3 after the move",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			if err := os.Remove(filepath.Join(e.bin, "mv")); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(e.bin, "mv"), tc.mv, 0o755)
			if tc.old != "" {
				write(t, filepath.Join(e.dir, "peerbus"), tc.old, 0o755)
			}
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 1 || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("exit %d, want 1 and %q: %s", r.code, tc.want, r.stderr)
			}
			if strings.Contains(r.stdout, "installed peerbus") {
				t.Errorf("stdout claims an install: %q", r.stdout)
			}
			noScratch(t, e.dir)
		})
	}
}

// TestInstallRefusesARelativeEnvironmentDir: the launcher refuses a relative
// PEERBUS_INSTALL_DIR, so the script refuses it too, with or without --dir,
// before any request and with nothing installed.
func TestInstallRefusesARelativeEnvironmentDir(t *testing.T) {
	for _, withDir := range []bool{false, true} {
		t.Run(fmt.Sprintf("with --dir %v", withDir), func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			// inst, relative to the home, is e.dir
			e.cwd = e.home
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			var args []string
			if withDir {
				args = []string{"--dir", e.dir}
			}
			r := e.run(e.root("0.4.0"), []string{"PEERBUS_INSTALL_DIR=inst"}, append(args, "--version", "1.2.3", "--base-url", rel.srv.URL)...)
			if r.code != 2 || !strings.Contains(r.stderr, "PEERBUS_INSTALL_DIR=inst is not an absolute path") {
				t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
			}
			if n := len(rel.requests()); n != 0 {
				t.Errorf("%d requests made", n)
			}
			if _, ok := installed(t, e.dir); ok {
				t.Error("a binary was installed")
			}
		})
	}
}

func TestInstallDefaultDirIsHomeLocalBin(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if _, ok := installed(t, filepath.Join(e.home, ".local", "bin")); !ok {
		t.Error("nothing installed in ~/.local/bin")
	}
}

func TestInstallDefaultVersionFromPluginJSON(t *testing.T) {
	for _, extra := range [][]string{nil, {"--version", ""}} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "0.4.0", "peerbus_linux_amd64")
			r := e.run(e.root("0.4.0"), nil, append(extra, "--dir", e.dir, "--base-url", rel.srv.URL)...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if got, _ := installed(t, e.dir); got != fakeAsset("0.4.0") {
				t.Errorf("binary = %q", got)
			}
			if got := rel.requests(); len(got) == 0 || !strings.HasPrefix(got[0], "/v0.4.0/") {
				t.Errorf("requests = %v", got)
			}
		})
	}
}

// notes returns the lines the script printed after the installed line.
func notes(t *testing.T, r run) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(r.stdout, "\n"), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "installed peerbus ") {
		t.Fatalf("stdout = %q, want the installed line first", r.stdout)
	}
	return lines[1:]
}

// TestInstallNotes: after the install the script says which binary the
// plugin's launcher and a shell run when it is not the one just installed,
// and the launcher agrees.
func TestInstallNotes(t *testing.T) {
	const asset = "peerbus_linux_amd64"
	type setup struct {
		env, args []string
		// launcherFinds: run the launcher with the same environment and
		// expect it to run the installed binary (true) or to find none
		// (false); nil skips it
		launcherFinds *bool
	}
	yes, no := true, false
	tests := []struct {
		name  string
		setup func(e *installEnv) setup
		want  func(e *installEnv) []string
	}{
		{
			"the default dir, first on PATH",
			func(e *installEnv) setup {
				e.path = filepath.Join(e.home, ".local", "bin") + string(os.PathListSeparator) + e.path
				return setup{launcherFinds: &yes}
			},
			func(*installEnv) []string { return nil },
		},
		{
			"a custom dir the launcher does not look in",
			func(e *installEnv) setup { return setup{args: []string{"--dir", e.dir}, launcherFinds: &no} },
			func(e *installEnv) []string {
				return []string{
					"the plugin does not look in " + e.dir + ": set PEERBUS_INSTALL_DIR=" + e.dir +
						" (or PEERBUS_BIN=" + e.dir + "/peerbus) where Claude Code is launched",
					e.dir + " is not on PATH: add it there so a shell finds peerbus",
				}
			},
		},
		{
			"a custom dir named by PEERBUS_INSTALL_DIR",
			func(e *installEnv) setup {
				return setup{env: []string{"PEERBUS_INSTALL_DIR=" + e.dir}, args: []string{"--dir", e.dir}, launcherFinds: &yes}
			},
			func(e *installEnv) []string {
				return []string{e.dir + " is not on PATH: add it there so a shell finds peerbus"}
			},
		},
		{
			"an older binary in PEERBUS_INSTALL_DIR",
			func(e *installEnv) setup {
				write(e.t, filepath.Join(e.dir, "peerbus"), "#!/bin/sh\n", 0o755)
				e.path = filepath.Join(e.home, ".local", "bin") + string(os.PathListSeparator) + e.path
				return setup{env: []string{"PEERBUS_INSTALL_DIR=" + e.dir}, args: []string{"--dir", filepath.Join(e.home, ".local", "bin")}}
			},
			func(e *installEnv) []string {
				local := filepath.Join(e.home, ".local", "bin")
				return []string{"the plugin runs " + e.dir + "/peerbus first, not " + local + "/peerbus: set PEERBUS_INSTALL_DIR=" +
					local + " where Claude Code is launched"}
			},
		},
		{
			"PEERBUS_BIN names another binary",
			func(e *installEnv) setup {
				e.path = filepath.Join(e.home, ".local", "bin") + string(os.PathListSeparator) + e.path
				return setup{env: []string{"PEERBUS_BIN=" + filepath.Join(e.home, "mine")}}
			},
			func(e *installEnv) []string {
				return []string{"PEERBUS_BIN is set: the plugin runs " + filepath.Join(e.home, "mine") + ", not " +
					filepath.Join(e.home, ".local", "bin", "peerbus")}
			},
		},
		{
			"a relative PEERBUS_BIN",
			func(e *installEnv) setup {
				e.path = filepath.Join(e.home, ".local", "bin") + string(os.PathListSeparator) + e.path
				return setup{env: []string{"PEERBUS_BIN=mine"}}
			},
			func(e *installEnv) []string {
				return []string{"PEERBUS_BIN=mine is not an absolute path, which the plugin refuses: set PEERBUS_BIN=" +
					filepath.Join(e.home, ".local", "bin", "peerbus") + " or unset it where Claude Code is launched"}
			},
		},
		{
			"a shell runs another binary first",
			func(e *installEnv) setup {
				other := filepath.Join(e.home, "other")
				write(e.t, filepath.Join(other, "peerbus"), "#!/bin/sh\n", 0o755)
				e.path = other + string(os.PathListSeparator) + filepath.Join(e.home, ".local", "bin") + string(os.PathListSeparator) + e.path
				return setup{launcherFinds: &yes}
			},
			func(e *installEnv) []string {
				return []string{"a shell runs " + filepath.Join(e.home, "other", "peerbus") + " first, not " +
					filepath.Join(e.home, ".local", "bin", "peerbus")}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "1.2.3", asset)
			root := filepath.Dir(filepath.Dir(e.root("1.2.3")))
			st := tc.setup(e)
			r := e.run(filepath.Join(root, "scripts", "install.sh"), st.env, append(st.args, "--base-url", rel.srv.URL)...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if got, want := notes(t, r), tc.want(e); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if st.launcherFinds == nil {
				return
			}
			lr := launch(t, root, append([]string{"PATH=" + e.path, "HOME=" + e.home}, st.env...), "status")
			switch {
			case *st.launcherFinds && (lr.code != 0 || lr.stdout != "peerbus 1.2.3\n"):
				t.Errorf("the launcher did not run the installed binary: exit %d, stdout %q, stderr %q", lr.code, lr.stdout, lr.stderr)
			case !*st.launcherFinds:
				failed(t, lr, "not installed")
			}
		})
	}
}

// TestInstallDirForms: a relative --dir, one with a trailing slash and one
// with a space install to the absolute directory, and the notes compare the
// same absolute paths, so a dir that is first on PATH gets none.
func TestInstallDirForms(t *testing.T) {
	tests := []struct {
		name string
		arg  func(e *installEnv) (arg, abs string)
	}{
		{"relative", func(e *installEnv) (string, string) {
			e.cwd = e.home
			return filepath.Join("rel", "bin"), filepath.Join(e.home, "rel", "bin")
		}},
		{"trailing slash", func(e *installEnv) (string, string) { return e.dir + "/", e.dir }},
		{"a space", func(e *installEnv) (string, string) {
			d := filepath.Join(e.home, "my tools")
			return d, d
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newInstallEnv(t, "Linux", "x86_64")
			rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
			arg, abs := tc.arg(e)
			e.path = abs + string(os.PathListSeparator) + e.path
			r := e.run(e.root("0.4.0"), []string{"PEERBUS_INSTALL_DIR=" + abs}, "--version", "1.2.3", "--dir", arg, "--base-url", rel.srv.URL)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			if want := "installed peerbus 1.2.3 to " + abs + "/peerbus\n"; r.stdout != want {
				t.Errorf("stdout = %q, want only %q", r.stdout, want)
			}
			if got, ok := installed(t, abs); !ok || got != fakeAsset("1.2.3") {
				t.Errorf("installed binary = %q, %v", got, ok)
			}
			noScratch(t, abs)
		})
	}
}

// TestInstallThenLaunch: the default install location and file name are
// what the launcher finds and accepts.
func TestInstallThenLaunch(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	script := e.root("1.2.3")
	if r := e.run(script, nil, "--base-url", rel.srv.URL); r.code != 0 {
		t.Fatalf("install: exit %d: %s", r.code, r.stderr)
	}
	root := filepath.Dir(filepath.Dir(script))
	r := launch(t, root, []string{"PATH=" + e.path, "HOME=" + e.home}, "status")
	if r.code != 0 || r.stdout != "peerbus 1.2.3\n" || r.stderr != "" {
		t.Fatalf("launcher: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
}

// tlsRelease is a release server over https, with the CA bundle a curl run
// needs to trust it.
func tlsRelease(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	write(t, bundle, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), 0o644)
	return srv, bundle
}

// redirector answers every request with a 302 to the same path under target.
func redirector(target string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, http.StatusFound)
	})
}

// TestInstallOverHTTPSWithARedirect: the path of a real install, https and a
// redirect to another host (GitHub sends release assets to its object store).
func TestInstallOverHTTPSWithARedirect(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	body := fakeAsset("1.2.3")
	back := &release{files: map[string]string{
		"/v1.2.3/checksums.txt":       sum(body) + "  peerbus_linux_amd64\n",
		"/v1.2.3/peerbus_linux_amd64": body,
	}}
	backSrv, bundle := tlsRelease(t, back.handler())
	front, _ := tlsRelease(t, redirector(backSrv.URL))
	r := e.run(e.root("0.4.0"), []string{"CURL_CA_BUNDLE=" + bundle, "SSL_CERT_FILE=" + bundle},
		"--version", "1.2.3", "--dir", e.dir, "--base-url", front.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if got, ok := installed(t, e.dir); !ok || got != body {
		t.Errorf("installed binary = %q, %v", got, ok)
	}
	if got := back.requests(); len(got) != 2 {
		t.Errorf("requests after the redirect = %v, want both files", got)
	}
}

// TestInstallRefusesARedirectToHTTP: an https base never follows a redirect
// to plain http.
func TestInstallRefusesARedirectToHTTP(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	plain := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	front, bundle := tlsRelease(t, redirector(plain.srv.URL))
	r := e.run(e.root("0.4.0"), []string{"CURL_CA_BUNDLE=" + bundle, "SSL_CERT_FILE=" + bundle},
		"--version", "1.2.3", "--dir", e.dir, "--base-url", front.URL)
	if r.code != 1 || !strings.Contains(r.stderr, "no checksums.txt") {
		t.Fatalf("exit %d, stderr %q, want the refusal", r.code, r.stderr)
	}
	if n := len(plain.requests()); n != 0 {
		t.Errorf("the http server got %d requests", n)
	}
	if _, ok := installed(t, e.dir); ok {
		t.Error("a binary was installed")
	}
	noScratch(t, e.dir)
}

// TestInstallSumTools: shasum alone does (the macOS path), and with neither
// tool nothing is downloaded.
func TestInstallSumTools(t *testing.T) {
	t.Run("shasum only", func(t *testing.T) {
		e := newInstallEnvWith(t, "Darwin", "arm64", []string{"shasum"})
		rel := goodRelease(t, "1.2.3", "peerbus_darwin_arm64")
		r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		if got, _ := installed(t, e.dir); got != fakeAsset("1.2.3") {
			t.Errorf("binary = %q", got)
		}
	})
	t.Run("neither", func(t *testing.T) {
		e := newInstallEnvWith(t, "Linux", "x86_64", nil)
		rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
		r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
		if r.code != 1 || !strings.Contains(r.stderr, "sha256sum or shasum is required") {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		if n := len(rel.requests()); n != 0 {
			t.Errorf("%d requests made", n)
		}
	})
	t.Run("no curl", func(t *testing.T) {
		e := newInstallEnv(t, "Linux", "x86_64")
		if err := os.Remove(filepath.Join(e.bin, "curl")); err != nil {
			t.Fatal(err)
		}
		r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir)
		if r.code != 1 || !strings.Contains(r.stderr, "curl is required") {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
	})
}

func TestInstallWithoutHomeNeedsADir(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	script := e.root("0.4.0")
	e.home = ""
	r := e.run(script, nil, "--version", "1.2.3", "--base-url", rel.srv.URL)
	if r.code != 1 || !strings.Contains(r.stderr, "HOME is not set: pass --dir") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if n := len(rel.requests()); n != 0 {
		t.Errorf("%d requests made", n)
	}
}

func TestInstallTakesAnUpperCaseSum(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	body := fakeAsset("1.2.3")
	rel := newRelease(t, map[string]string{
		"/v1.2.3/checksums.txt":       strings.ToUpper(sum(body)) + "  peerbus_linux_amd64\n",
		"/v1.2.3/peerbus_linux_amd64": body,
	})
	r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if got, _ := installed(t, e.dir); got != body {
		t.Errorf("binary = %q", got)
	}
}
