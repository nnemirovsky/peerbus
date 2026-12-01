package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
)

func getenvFrom(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

var secret32 = strings.Repeat("s", 32)

// TestConfigDir: the variable wins, otherwise the user config directory.
func TestConfigDir(t *testing.T) {
	got, err := ConfigDir(getenvFrom(map[string]string{EnvConfigDir: "/x/y"}))
	if err != nil || got != "/x/y" {
		t.Fatalf("ConfigDir with the variable = %q, %v", got, err)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		t.Skipf("no user config directory here: %v", err)
	}
	got, err = ConfigDir(getenvFrom(nil))
	if err != nil || got != filepath.Join(base, "peerbus") {
		t.Fatalf("ConfigDir default = %q, %v, want %q", got, err, filepath.Join(base, "peerbus"))
	}
}

// TestResolvePrecedence: for each value the first source in the documented
// order wins, and Resolved says which one it was.
func TestResolvePrecedence(t *testing.T) {
	proj := t.TempDir()
	sub := filepath.Join(proj, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		flags Flags
		env   map[string]string
		creds Credentials
		bind  Bindings
		want  Resolved
	}{
		{
			name: "nothing set",
			want: Resolved{},
		},
		{
			name:  "file only",
			creds: Credentials{URL: "http://file", Token: "tfile", Login: "alice", HMACSecret: secret32},
			want: Resolved{
				URL: "http://file", URLFrom: SourceFile, Token: "tfile", TokenFrom: SourceFile, Login: "alice",
				HMACSecret: secret32, HMACFrom: SourceFile,
			},
		},
		{
			name:  "env beats file",
			env:   map[string]string{EnvURL: "http://env", EnvToken: "tenv", EnvHMACSecret: secret32 + "-env"},
			creds: Credentials{URL: "http://file", Token: "tfile", Login: "alice", HMACSecret: secret32},
			want: Resolved{
				URL: "http://env", URLFrom: SourceEnv, Token: "tenv", TokenFrom: SourceEnv,
				HMACSecret: secret32 + "-env", HMACFrom: SourceEnv,
			},
		},
		{
			name:  "flag beats env and file",
			flags: Flags{URL: "http://flag"},
			env:   map[string]string{EnvURL: "http://env", EnvToken: "tenv"},
			creds: Credentials{URL: "http://file", Token: "tfile"},
			want:  Resolved{URL: "http://flag", URLFrom: SourceFlag, Token: "tenv", TokenFrom: SourceEnv},
		},
		{
			name:  "login is only taken with the token of the file",
			env:   map[string]string{EnvToken: "tenv"},
			creds: Credentials{Token: "tfile", Login: "alice"},
			want:  Resolved{Token: "tenv", TokenFrom: SourceEnv},
		},
		{
			name:  "the stored token is not a candidate for another broker (environment)",
			env:   map[string]string{EnvURL: "http://other"},
			creds: Credentials{URL: "http://file", Token: "tfile", Login: "alice", HMACSecret: secret32},
			want: Resolved{
				URL: "http://other", URLFrom: SourceEnv, StoredTokenSkipped: true, StoredTokenURL: "http://file",
				HMACSecret: secret32, HMACFrom: SourceFile,
			},
		},
		{
			name:  "the stored token is not a candidate for another broker (flag)",
			flags: Flags{URL: "http://other"},
			creds: Credentials{URL: "http://file", Token: "tfile", Login: "alice"},
			want:  Resolved{URL: "http://other", URLFrom: SourceFlag, StoredTokenSkipped: true, StoredTokenURL: "http://file"},
		},
		{
			name:  "another scheme, port or path is another broker",
			env:   map[string]string{EnvURL: "https://file:8443/bus"},
			creds: Credentials{URL: "http://file/bus", Token: "tfile", Login: "alice"},
			want:  Resolved{URL: "https://file:8443/bus", URLFrom: SourceEnv, StoredTokenSkipped: true, StoredTokenURL: "http://file/bus"},
		},
		{
			name:  "the environment's token goes to the environment's broker",
			env:   map[string]string{EnvURL: "http://other", EnvToken: "tenv"},
			creds: Credentials{URL: "http://file", Token: "tfile", Login: "alice"},
			want:  Resolved{URL: "http://other", URLFrom: SourceEnv, Token: "tenv", TokenFrom: SourceEnv},
		},
		{
			name:  "the same broker spelled differently keeps the stored token",
			env:   map[string]string{EnvURL: "HTTP://File.Example/bus/"},
			creds: Credentials{URL: "http://file.example/bus", Token: "tfile", Login: "alice"},
			want: Resolved{
				URL: "HTTP://File.Example/bus/", URLFrom: SourceEnv, Token: "tfile", TokenFrom: SourceFile, Login: "alice",
			},
		},
		{
			name:  "a stored token without its broker is not sent anywhere",
			env:   map[string]string{EnvURL: "http://other"},
			creds: Credentials{Token: "tfile", Login: "alice"},
			want:  Resolved{URL: "http://other", URLFrom: SourceEnv, StoredTokenSkipped: true},
		},
		{
			name: "session from the binding",
			bind: Bindings{proj: "laptop"},
			want: Resolved{Session: "laptop", SessionFrom: SourceBinding, BoundDir: proj},
		},
		{
			name: "session from the environment beats the binding",
			env:  map[string]string{EnvSession: "from-env"},
			bind: Bindings{proj: "laptop"},
			want: Resolved{Session: "from-env", SessionFrom: SourceEnv},
		},
		{
			name:  "session flag beats the environment",
			flags: Flags{Session: "from-flag"},
			env:   map[string]string{EnvSession: "from-env"},
			bind:  Bindings{proj: "laptop"},
			want:  Resolved{Session: "from-flag", SessionFrom: SourceFlag},
		},
		{
			name: "the nearest bound ancestor wins",
			bind: Bindings{proj: "outer", filepath.Join(proj, "a"): "inner"},
			want: Resolved{Session: "inner", SessionFrom: SourceBinding, BoundDir: filepath.Join(proj, "a")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config")
			vars := map[string]string{EnvConfigDir: cfg}
			for k, v := range tt.env {
				vars[k] = v
			}
			if tt.creds != (Credentials{}) {
				if err := SaveCredentials(cfg, tt.creds); err != nil {
					t.Fatal(err)
				}
			}
			if tt.bind != nil {
				if err := SaveBindings(cfg, tt.bind); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Resolve(tt.flags, getenvFrom(vars), sub)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			tt.want.ConfigDir = cfg
			if tt.want.GitHubAPIURL == "" {
				tt.want.GitHubAPIURL = keys.DefaultGitHubAPIURL
			}
			if got != tt.want {
				t.Fatalf("Resolve =\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
}

// TestResolveSigningSettings: the provider recorded at login belongs to the
// broker it was recorded for, the ssh key and the GitHub API URL come from the
// client's own settings, and a GitHub API URL alone records no provider.
func TestResolveSigningSettings(t *testing.T) {
	stored := Credentials{URL: "http://file/bus", Token: "tfile", Login: "alice", Provider: "github", SSHKey: "SHA256:file"}
	tests := []struct {
		name         string
		env          map[string]string
		flags        Flags
		creds        Credentials
		wantProvider string
		wantKey      string
		wantFrom     string
		wantAPI      string
		wantAccept   client.Accept
	}{
		{"old credentials have no provider", nil, Flags{}, Credentials{URL: "http://file", Token: "t"}, "", "", "", keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"the recorded provider of the stored broker", nil, Flags{}, stored, "github", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"the same broker spelled differently keeps it", map[string]string{EnvURL: "HTTP://File/bus/"}, Flags{}, stored, "github", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"PEERBUS_URL naming another broker does not inherit it", map[string]string{EnvURL: "http://other"}, Flags{}, stored, "", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"a flag naming another broker does not inherit it", nil, Flags{URL: "http://other"}, stored, "", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"an environment-only configuration has none", map[string]string{EnvURL: "http://env", EnvToken: "t"}, Flags{}, Credentials{}, "", "", "", keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"the API URL alone is no provider", map[string]string{EnvGitHubAPIURL: "http://gh.example"}, Flags{}, Credentials{URL: "http://file", Token: "t"}, "", "", "", "http://gh.example", client.AcceptAny},
		{"the API URL recorded at login", nil, Flags{}, withAPI(stored, "https://ghe.example/api/v3"), "github", "SHA256:file", SourceFile, "https://ghe.example/api/v3", client.AcceptAny},
		{"the environment API URL beats the recorded one", map[string]string{EnvGitHubAPIURL: "https://env.example"}, Flags{}, withAPI(stored, "https://ghe.example/api/v3"), "github", "SHA256:file", SourceFile, "https://env.example", client.AcceptAny},
		{"the recorded API URL of another broker is not used", map[string]string{EnvURL: "http://other"}, Flags{}, withAPI(stored, "https://ghe.example/api/v3"), "", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"the environment key beats the file", map[string]string{EnvSSHKey: "/keys/id"}, Flags{}, stored, "github", "/keys/id", SourceEnv, keys.DefaultGitHubAPIURL, client.AcceptAny},
		{"accept signed", map[string]string{EnvAccept: "Signed"}, Flags{}, stored, "github", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptSigned},
		{"accept any", map[string]string{EnvAccept: "any"}, Flags{}, stored, "github", "SHA256:file", SourceFile, keys.DefaultGitHubAPIURL, client.AcceptAny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config")
			vars := map[string]string{EnvConfigDir: cfg}
			for k, v := range tt.env {
				vars[k] = v
			}
			if tt.creds != (Credentials{}) {
				if err := SaveCredentials(cfg, tt.creds); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Resolve(tt.flags, getenvFrom(vars), t.TempDir())
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got.Provider != tt.wantProvider || got.SSHKey != tt.wantKey || got.SSHKeyFrom != tt.wantFrom ||
				got.GitHubAPIURL != tt.wantAPI || got.Accept != tt.wantAccept {
				t.Fatalf("Resolve = provider %q key %q from %q api %q accept %v, want %q %q %q %q %v",
					got.Provider, got.SSHKey, got.SSHKeyFrom, got.GitHubAPIURL, got.Accept,
					tt.wantProvider, tt.wantKey, tt.wantFrom, tt.wantAPI, tt.wantAccept)
			}
		})
	}
}

// TestResolveUnknownAccept: PEERBUS_ACCEPT other than any or signed is a
// configuration error, which every command reports with exit code 2.
func TestResolveUnknownAccept(t *testing.T) {
	vars := map[string]string{EnvConfigDir: filepath.Join(t.TempDir(), "config"), EnvAccept: "everything"}
	_, err := Resolve(Flags{}, getenvFrom(vars), t.TempDir())
	var ce *ConfigError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), EnvAccept) {
		t.Fatalf("Resolve error = %v, want a *ConfigError naming %s", err, EnvAccept)
	}
	env := newCLIEnv(t)
	env.set(EnvAccept, "everything")
	env.set(EnvURL, "http://127.0.0.1:1")
	runCLI(t, env, "peers").wantCode(t, ExitUsage)
}

// TestResolveRefusesABadGitHubAPIURL: a GitHub API address that is no http
// or https URL with a host, from the environment or the credentials file, is
// a configuration error, as it is for `login`: every key lookup at it would
// fail in a way that can change and hold every signed message back. Every
// command reports it with exit code 2.
func TestResolveRefusesABadGitHubAPIURL(t *testing.T) {
	for _, tt := range []struct {
		name  string
		env   string
		creds string
		from  string
	}{
		{"no scheme in the environment", "github.example/api/v3", "", SourceEnv},
		{"another scheme in the environment", "ftp://github.example/api/v3", "", SourceEnv},
		{"no host in the environment", "https:///api/v3", "", SourceEnv},
		{"no scheme in the credentials file", "", "github.example/api/v3", SourceFile},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "config")
			vars := map[string]string{EnvConfigDir: cfg, EnvGitHubAPIURL: tt.env}
			if tt.creds != "" {
				c := Credentials{URL: "http://broker.example", Token: "t", Login: "alice", Provider: "github", GitHubAPIURL: tt.creds}
				if err := SaveCredentials(cfg, c); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Resolve(Flags{}, getenvFrom(vars), t.TempDir())
			var ce *ConfigError
			if !errors.As(err, &ce) || !strings.Contains(err.Error(), "GitHub API address") || !strings.Contains(err.Error(), tt.from) {
				t.Fatalf("Resolve error = %v, want a *ConfigError about the GitHub API address from the %s", err, tt.from)
			}
		})
	}
	for _, good := range []string{"https://github.example/api/v3", "http://127.0.0.1:41000/", ""} {
		vars := map[string]string{EnvConfigDir: filepath.Join(t.TempDir(), "config"), EnvGitHubAPIURL: good}
		if _, err := Resolve(Flags{}, getenvFrom(vars), t.TempDir()); err != nil {
			t.Fatalf("%q: Resolve error = %v, want none", good, err)
		}
	}
	env := newCLIEnv(t)
	env.set(EnvGitHubAPIURL, "github.example/api/v3")
	env.set(EnvURL, "http://127.0.0.1:1")
	runCLI(t, env, "peers").wantCode(t, ExitUsage)
}

// TestBindingsLookup: a binding applies to its directory and everything
// below it, and only to those.
func TestBindingsLookup(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	b := Bindings{root: "work", filepath.Join(root, "docs"): "docs-session"}
	tests := []struct {
		dir     string
		session string
		bound   string
		ok      bool
	}{
		{root, "work", root, true},
		{filepath.Join(root, "cmd", "x"), "work", root, true},
		{filepath.Join(root, "docs"), "docs-session", filepath.Join(root, "docs"), true},
		{filepath.Join(root, "docs", "deep"), "docs-session", filepath.Join(root, "docs"), true},
		{filepath.Join(filepath.Dir(root), "other"), "", "", false},
		{filepath.Dir(root), "", "", false},
	}
	for _, tt := range tests {
		session, bound, ok := b.Lookup(tt.dir)
		if session != tt.session || bound != tt.bound || ok != tt.ok {
			t.Errorf("Lookup(%q) = %q, %q, %v, want %q, %q, %v", tt.dir, session, bound, ok, tt.session, tt.bound, tt.ok)
		}
	}
}

// TestFileModes: the config directory is private and so are its files.
func TestFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not exist on windows")
	}
	cfg := filepath.Join(t.TempDir(), "nested", "config")
	if err := SaveCredentials(cfg, Credentials{URL: "http://x", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := SaveBindings(cfg, Bindings{"/a": "s"}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		cfg:                                 0o700,
		filepath.Join(cfg, credentialsFile): 0o600,
		filepath.Join(cfg, bindingsFile):    0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
}

// TestSaveReplacesAtomically: a save leaves exactly the target file, no
// temporary file, and a second save replaces the first.
func TestSaveReplacesAtomically(t *testing.T) {
	cfg := t.TempDir()
	for _, token := range []string{"first", "second"} {
		if err := SaveCredentials(cfg, Credentials{Token: token}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != credentialsFile {
		t.Fatalf("config directory holds %v, want only %s", entries, credentialsFile)
	}
	got, err := LoadCredentials(cfg)
	if err != nil || got.Token != "second" {
		t.Fatalf("LoadCredentials = %+v, %v", got, err)
	}
}

// TestMissingFiles: no file is no configuration, not an error.
func TestMissingFiles(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "absent")
	creds, err := LoadCredentials(cfg)
	if err != nil || creds != (Credentials{}) {
		t.Fatalf("LoadCredentials = %+v, %v", creds, err)
	}
	b, err := LoadBindings(cfg)
	if err != nil || len(b) != 0 {
		t.Fatalf("LoadBindings = %v, %v", b, err)
	}
}

// TestCorruptFiles: a file that is not valid JSON is reported with its path
// and as a configuration error.
func TestCorruptFiles(t *testing.T) {
	for _, name := range []string{credentialsFile, bindingsFile} {
		t.Run(name, func(t *testing.T) {
			cfg := t.TempDir()
			path := filepath.Join(cfg, name)
			if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			vars := map[string]string{EnvConfigDir: cfg}
			_, err := Resolve(Flags{}, getenvFrom(vars), t.TempDir())
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("Resolve error = %v, want a *ConfigError", err)
			}
			if !strings.Contains(err.Error(), path) {
				t.Fatalf("the error %q does not name %s", err, path)
			}
		})
	}
}

// TestShortHMACSecret: a secret shorter than the minimum is a configuration
// error, from either source, and is not used.
func TestShortHMACSecret(t *testing.T) {
	cfg := t.TempDir()
	if err := SaveCredentials(cfg, Credentials{HMACSecret: "short"}); err != nil {
		t.Fatal(err)
	}
	r, err := Resolve(Flags{}, getenvFrom(map[string]string{EnvConfigDir: cfg}), "")
	var ce *ConfigError
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "credentials file") {
		t.Fatalf("Resolve error = %v, want a *ConfigError naming the credentials file", err)
	}
	if r.HMACSecret != "" || r.HMACFrom != "" {
		t.Fatalf("the short secret was kept: %+v", r)
	}

	_, err = Resolve(Flags{}, getenvFrom(map[string]string{EnvConfigDir: t.TempDir(), EnvHMACSecret: "short"}), "")
	if !errors.As(err, &ce) || !strings.Contains(err.Error(), "environment") {
		t.Fatalf("Resolve error = %v, want a *ConfigError naming the environment", err)
	}
}

// TestSameBroker: what counts as the address of the broker a token was
// issued by.
func TestSameBroker(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"http://broker.example", "http://broker.example", true},
		{"http://broker.example", "http://broker.example/", true},
		{"http://Broker.Example:47821", "HTTP://broker.example:47821", true},
		{"http://broker.example/bus/", "http://broker.example/bus", true},
		{" http://broker.example ", "http://broker.example", true},
		{"http://broker.example?x=1#y", "http://broker.example", true},
		{"http://broker.example", "https://broker.example", false},
		{"http://broker.example", "http://broker.example:8080", false},
		{"http://broker.example", "http://broker.example/bus", false},
		{"http://broker.example", "http://evil.example", false},
		{"http://broker.example", "http://broker.example.evil.example", false},
		{"http://broker.example@evil.example", "http://broker.example", false},
		{"", "http://broker.example", false},
		{"http://broker.example", "", false},
		{"", "", false},
		{"not a url", "not a url", true},
		{"not a url", "another", false},
	} {
		if got := sameBroker(tc.a, tc.b); got != tc.want {
			t.Errorf("sameBroker(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestRenameOverRetries: with retry a rename that fails a few times (a
// reader holding the file on windows) succeeds, the number of tries is
// bounded, and without retry there is exactly one try.
func TestRenameOverRetries(t *testing.T) {
	busy := errors.New("file in use")
	failing := func(n int, calls *int) func(string, string) error {
		return func(string, string) error {
			*calls++
			if *calls <= n {
				return busy
			}
			return nil
		}
	}
	var calls int
	if err := renameOver(failing(3, &calls), true, "a", "b"); err != nil || calls != 4 {
		t.Fatalf("retry after 3 failures = %v after %d calls, want nil after 4", err, calls)
	}
	calls = 0
	if err := renameOver(failing(1000, &calls), true, "a", "b"); !errors.Is(err, busy) || calls != renameAttempts {
		t.Fatalf("permanent failure = %v after %d calls, want the error after %d", err, calls, renameAttempts)
	}
	calls = 0
	if err := renameOver(failing(1, &calls), false, "a", "b"); !errors.Is(err, busy) || calls != 1 {
		t.Fatalf("no retry = %v after %d calls, want the error after 1", err, calls)
	}
}

// withAPI returns c with a GitHub API address recorded.
func withAPI(c Credentials, api string) Credentials {
	c.GitHubAPIURL = api
	return c
}
