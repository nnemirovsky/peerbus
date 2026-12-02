package claudeplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, req.URL.Path)
		body, ok := r.files[req.URL.Path]
		r.mu.Unlock()
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(r.srv.Close)
	return r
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
	bin    string // fake uname first on PATH
	path   string
	script string
}

// newInstallEnv sets up a temp HOME, an install dir and a fake uname that
// answers -s with osName and -m with machine.
func newInstallEnv(t *testing.T, osName, machine string) *installEnv {
	t.Helper()
	skipWindows(t)
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not on PATH")
	}
	home := resolved(t)
	bin := resolved(t)
	write(t, filepath.Join(bin, "uname"),
		"#!/bin/sh\ncase \"$1\" in -s) echo '"+osName+"';; -m) echo '"+machine+"';; esac\n", 0o755)
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return &installEnv{
		t: t, home: home, bin: bin,
		dir:    filepath.Join(home, "inst"),
		path:   bin + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin",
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
	cmd.Env = append([]string{"HOME=" + e.home, "PATH=" + e.path}, extraEnv...)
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

func TestInstallRefusesPlatform(t *testing.T) {
	for _, tc := range []struct{ os, machine string }{
		{"MINGW64_NT-10.0", "x86_64"},
		{"Linux", "armv7l"},
	} {
		t.Run(tc.os+"/"+tc.machine, func(t *testing.T) {
			e := newInstallEnv(t, tc.os, tc.machine)
			rel := newRelease(t, nil)
			r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
			if r.code != 1 {
				t.Fatalf("exit %d, want 1: %s", r.code, r.stderr)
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
		{"empty", []string{"--version", ""}},
		{"two parts", []string{"--version", "1.2"}},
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
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "0.4.0", "peerbus_linux_amd64")
	r := e.run(e.root("0.4.0"), nil, "--dir", e.dir, "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if got, _ := installed(t, e.dir); got != fakeAsset("0.4.0") {
		t.Errorf("binary = %q", got)
	}
	if got := rel.requests(); len(got) == 0 || !strings.HasPrefix(got[0], "/v0.4.0/") {
		t.Errorf("requests = %v", got)
	}
}

func TestInstallNotesAShadowingBinary(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	other := resolved(t)
	write(t, filepath.Join(other, "peerbus"), "#!/bin/sh\n", 0o755)
	e.path = other + string(os.PathListSeparator) + e.path
	r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	want := "a shell runs " + filepath.Join(other, "peerbus") + " first; the plugin uses " + e.dir + "/peerbus"
	if !strings.Contains(r.stdout, want) {
		t.Errorf("stdout = %q, want the line %q", r.stdout, want)
	}
	if !strings.Contains(r.stdout, e.dir+" is not on PATH") {
		t.Errorf("stdout = %q, want the not-on-PATH line", r.stdout)
	}
}

func TestInstallNoNoteWhenItIsFirstOnPath(t *testing.T) {
	e := newInstallEnv(t, "Linux", "x86_64")
	rel := goodRelease(t, "1.2.3", "peerbus_linux_amd64")
	e.path = e.dir + string(os.PathListSeparator) + e.path
	// the directory exists before the run so that command -v can find the binary
	r := e.run(e.root("0.4.0"), nil, "--version", "1.2.3", "--dir", e.dir, "--base-url", rel.srv.URL)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout, "a shell runs") || strings.Contains(r.stdout, "not on PATH") {
		t.Errorf("stdout = %q, want only the installed line", r.stdout)
	}
}
