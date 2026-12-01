// Package cli implements the client commands of the peerbus binary: login,
// logout, status and the rest of the everyday surface. Every command is a
// thin layer over internal/client, so it behaves like the adapters do.
//
// The server-side commands (serve, token, audit) and the adapters live in
// cmd/peerbus; this package never starts a broker.
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/hmac"
	"github.com/nnemirovsky/peerbus/internal/keys"
)

// File names inside the config directory.
const (
	credentialsFile  = "credentials.json"
	bindingsFile     = "sessions.json"
	pendingLoginFile = "pending-login.json"
)

// Environment variables the client reads.
const (
	EnvConfigDir  = "PEERBUS_CONFIG_DIR"
	EnvURL        = "PEERBUS_URL"
	EnvToken      = "PEERBUS_TOKEN"
	EnvHMACSecret = "PEERBUS_HMAC_SECRET"
	EnvSession    = "PEERBUS_SESSION"
	// EnvSSHKey names the signing key: a path to a private key, a path to a
	// public key, or a fingerprint.
	EnvSSHKey = "PEERBUS_SSH_KEY"
	// EnvAccept is "any" (the default) or "signed".
	EnvAccept = "PEERBUS_ACCEPT"
	// EnvGitHubAPIURL is the GitHub API address the client asks for keys when
	// a github provider is recorded for the broker.
	EnvGitHubAPIURL = "PEERBUS_GITHUB_API_URL"
)

// Where a resolved value came from, for `peerbus status`.
const (
	SourceFlag    = "flag"
	SourceEnv     = "environment"
	SourceFile    = "credentials file"
	SourceBinding = "directory binding"
)

// configDirMode is the permission of the config directory; the files in it
// hold a login token and are created 0600 by os.CreateTemp.
const configDirMode os.FileMode = 0o700

// ConfigError is a problem with the client's configuration: a corrupt file,
// a secret that is too short. The commands report it with exit code 2.
type ConfigError struct {
	Msg string
	Err error
}

func (e *ConfigError) Error() string {
	if e.Err != nil {
		return e.Msg + ": " + e.Err.Error()
	}
	return e.Msg
}

// Unwrap returns the cause, if any.
func (e *ConfigError) Unwrap() error { return e.Err }

func configErrorf(cause error, format string, args ...any) *ConfigError {
	return &ConfigError{Msg: fmt.Sprintf(format, args...), Err: cause}
}

// ConfigDir returns the directory that holds the client's files:
// $PEERBUS_CONFIG_DIR, else peerbus inside os.UserConfigDir.
func ConfigDir(getenv func(string) string) (string, error) {
	if dir := getenv(EnvConfigDir); dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", configErrorf(err, "cannot find the config directory: set %s", EnvConfigDir)
	}
	return filepath.Join(base, "peerbus"), nil
}

// Credentials is the content of credentials.json.
type Credentials struct {
	URL        string `json:"url,omitempty"`
	Token      string `json:"token,omitempty"`
	Login      string `json:"login,omitempty"`
	HMACSecret string `json:"hmac_secret,omitempty"`
	// Provider is the identity provider the broker named at `peerbus login`.
	// It belongs to URL, not to the token: logout leaves it.
	Provider string `json:"provider,omitempty"`
	// SSHKey is the signing key (see EnvSSHKey).
	SSHKey string `json:"ssh_key,omitempty"`
	// GitHubAPIURL is the GitHub API address recorded at `peerbus login`
	// from the user's own --github-api-url or PEERBUS_GITHUB_API_URL, never
	// from the broker: the address a receiver asks for the keys of the
	// broker's GitHub accounts (a GitHub Enterprise instance). Like Provider
	// it belongs to URL and logout leaves it. Empty means github.com.
	GitHubAPIURL string `json:"github_api_url,omitempty"`
}

// LoadCredentials reads credentials.json from dir. A missing file is the
// zero value; a file that is not valid JSON is a *ConfigError naming it.
func LoadCredentials(dir string) (Credentials, error) {
	var c Credentials
	if err := readJSON(filepath.Join(dir, credentialsFile), &c); err != nil {
		return Credentials{}, err
	}
	return c, nil
}

// SaveCredentials writes credentials.json atomically with mode 0600 into a
// directory of mode 0700. It replaces the whole file: a command that changes
// what is stored uses UpdateCredentials, which reads and writes under the lock
// of the config directory.
func SaveCredentials(dir string, c Credentials) error {
	return writeJSON(dir, credentialsFile, c)
}

// Bindings maps absolute directories to session names.
type Bindings map[string]string

// LoadBindings reads sessions.json from dir. A missing file is an empty
// map; a corrupt one is a *ConfigError naming it.
func LoadBindings(dir string) (Bindings, error) {
	b := Bindings{}
	if err := readJSON(filepath.Join(dir, bindingsFile), &b); err != nil {
		return nil, err
	}
	if b == nil {
		b = Bindings{}
	}
	return b, nil
}

// SaveBindings writes sessions.json like SaveCredentials writes its file. A
// command that adds or removes a binding uses UpdateBindings.
func SaveBindings(dir string, b Bindings) error {
	return writeJSON(dir, bindingsFile, b)
}

// Lookup returns the session bound to dir or to its nearest bound ancestor,
// and the directory the binding was found at.
func (b Bindings) Lookup(dir string) (session, boundDir string, ok bool) {
	for d := filepath.Clean(dir); ; {
		if name, found := b[d]; found && name != "" {
			return name, d, true
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", "", false
		}
		d = parent
	}
}

// Flags holds the values given on the command line. An empty field means
// the flag was not given. No command takes a token as a flag: it would sit in
// the process list and in the shell history.
type Flags struct {
	URL     string
	Session string
}

// Resolved is the configuration a command works with, and where each value
// came from.
type Resolved struct {
	ConfigDir  string
	URL        string
	Token      string
	HMACSecret string
	Session    string
	// Provider is the provider recorded at login for URL: empty when none
	// was recorded or when URL is not the broker the credentials file names.
	Provider string
	// SSHKey is the configured signing key, empty for none.
	SSHKey string
	// Accept is what PEERBUS_ACCEPT asks for.
	Accept client.Accept
	// GitHubAPIURL is the GitHub API address for key lookups: the client's
	// own, never the broker's (PEERBUS_GITHUB_API_URL, then the address
	// recorded at login for URL, then github.com). GitHubAPIURLFrom says
	// which; it is empty for the default. It does not turn lookups on;
	// Provider does.
	GitHubAPIURL     string
	GitHubAPIURLFrom string
	// Login is the login recorded in the credentials file next to the
	// token; it is empty when the token came from elsewhere.
	Login string
	// StoredTokenSkipped says that credentials.json holds a token that was
	// not used, because it was issued by another broker than URL, and that
	// no other source gave one. StoredTokenURL is the broker it belongs to
	// (empty when the file names none).
	StoredTokenSkipped bool
	StoredTokenURL     string
	// BoundDir is the directory whose binding gave the session.
	BoundDir string

	URLFrom     string
	TokenFrom   string
	HMACFrom    string
	SessionFrom string
	SSHKeyFrom  string
}

// Resolve works out the configuration. URL: flag, then PEERBUS_URL, then
// credentials.json. Token: PEERBUS_TOKEN, then credentials.json. HMAC secret:
// PEERBUS_HMAC_SECRET, then credentials.json. GitHub API address:
// PEERBUS_GITHUB_API_URL, then the one recorded at login for the resolved
// broker, then github.com. Session: flag, then
// PEERBUS_SESSION, then the binding of the nearest bound ancestor of cwd.
//
// The token of credentials.json belongs to the broker whose address is stored
// next to it, and it is a candidate only when the resolved URL is that
// broker (sameBroker). When a flag or PEERBUS_URL names another address, the
// stored token is left out, so it is never sent to a host that did not issue
// it; the token then has to come from PEERBUS_TOKEN or from a login to that
// address. The HMAC secret is not bound to a broker: it is never sent.
//
// A problem (a corrupt file, a secret shorter than hmac.MinSecretLen) is
// returned as a *ConfigError together with everything that could still be
// resolved, so `status` can report the rest.
func Resolve(flags Flags, getenv func(string) string, cwd string) (Resolved, error) {
	var r Resolved
	var first error
	note := func(err error) {
		if first == nil {
			first = err
		}
	}

	dir, err := ConfigDir(getenv)
	if err != nil {
		note(err)
	}
	r.ConfigDir = dir

	var creds Credentials
	if dir != "" {
		if creds, err = LoadCredentials(dir); err != nil {
			note(err)
		}
	}

	r.URL, r.URLFrom = pick(candidate{flags.URL, SourceFlag}, candidate{getenv(EnvURL), SourceEnv}, candidate{creds.URL, SourceFile})
	stored := candidate{creds.Token, SourceFile}
	if !sameBroker(r.URL, creds.URL) {
		stored.value = "" // issued by another broker: not a candidate here
	}
	r.Token, r.TokenFrom = pick(candidate{getenv(EnvToken), SourceEnv}, stored)
	r.HMACSecret, r.HMACFrom = pick(candidate{getenv(EnvHMACSecret), SourceEnv}, candidate{creds.HMACSecret, SourceFile})
	if sameBroker(r.URL, creds.URL) {
		r.Provider = creds.Provider
	}
	r.SSHKey, r.SSHKeyFrom = pick(candidate{getenv(EnvSSHKey), SourceEnv}, candidate{creds.SSHKey, SourceFile})
	recordedAPI := candidate{creds.GitHubAPIURL, SourceFile}
	if !sameBroker(r.URL, creds.URL) {
		recordedAPI.value = "" // recorded for another broker
	}
	r.GitHubAPIURL, r.GitHubAPIURLFrom = pick(candidate{getenv(EnvGitHubAPIURL), SourceEnv}, recordedAPI)
	switch {
	case r.GitHubAPIURL == "":
		r.GitHubAPIURL = keys.DefaultGitHubAPIURL
	case !validGitHubAPIURL(r.GitHubAPIURL):
		// every key lookup at it would fail in a way that can change, and
		// hold every signed message back under PEERBUS_ACCEPT=signed
		note(configErrorf(nil, "%s (from the %s)", errGitHubAPIURL, r.GitHubAPIURLFrom))
	}
	switch strings.ToLower(strings.TrimSpace(getenv(EnvAccept))) {
	case "", "any":
		r.Accept = client.AcceptAny
	case "signed":
		r.Accept = client.AcceptSigned
	default:
		note(configErrorf(nil, "%s must be any or signed", EnvAccept))
	}
	switch {
	case r.TokenFrom == SourceFile:
		r.Login = creds.Login
	case r.Token == "" && r.URL != "" && creds.Token != "":
		r.StoredTokenSkipped, r.StoredTokenURL = true, creds.URL
	}
	if r.HMACSecret != "" && len(r.HMACSecret) < hmac.MinSecretLen {
		note(configErrorf(nil, "the HMAC secret from the %s is shorter than %d bytes", r.HMACFrom, hmac.MinSecretLen))
		r.HMACSecret, r.HMACFrom = "", ""
	}

	r.Session, r.SessionFrom = pick(candidate{flags.Session, SourceFlag}, candidate{getenv(EnvSession), SourceEnv})
	if r.Session == "" && dir != "" && cwd != "" {
		bindings, err := LoadBindings(dir)
		if err != nil {
			note(err)
		} else if name, bound, ok := bindings.Lookup(cwd); ok {
			r.Session, r.SessionFrom, r.BoundDir = name, SourceBinding, bound
		}
	}
	return r, first
}

// brokerKey reduces a broker address to what tells one broker from another:
// the scheme and the host in lower case and the path without a trailing
// slash. A query and a fragment are not part of it; the client drops them
// too.
func brokerKey(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimRight(raw, "/")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/")
}

// sameBroker reports whether two addresses name the same broker. An empty
// address names none.
func sameBroker(a, b string) bool {
	return a != "" && b != "" && brokerKey(a) == brokerKey(b)
}

// NoTokenHint says what to do when no token was resolved: log in, or, when
// the stored login belongs to another broker, why it was not used.
func (r Resolved) NoTokenHint() string {
	if !r.StoredTokenSkipped {
		return "not logged in: run `peerbus login`"
	}
	owner := "no broker (the file names none)"
	if r.StoredTokenURL != "" {
		owner = r.StoredTokenURL
	}
	return fmt.Sprintf("not logged in to %s: the stored login is for %s and is not sent anywhere else. "+
		"Run `peerbus login --url %s`, or set %s", r.URL, owner, r.URL, EnvToken)
}

// candidate is a value and the source it would come from.
type candidate struct{ value, source string }

// pick returns the first non-empty candidate: its value and its source.
func pick(candidates ...candidate) (value, source string) {
	for _, c := range candidates {
		if c.value != "" {
			return c.value, c.source
		}
	}
	return "", ""
}

// readJSON decodes the file at path into v. A missing file leaves v alone.
func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return configErrorf(err, "cannot read %s", path)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return configErrorf(err, "%s is not valid: delete it or fix it (it is a JSON file)", path)
	}
	return nil
}

// writeJSON writes v as indented JSON to dir/name: the directory is created
// with mode 0700, the data goes to a temporary file in the same directory
// (os.CreateTemp makes it 0600) that is renamed over the target.
func writeJSON(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	data = append(data, '\n')
	if err := os.MkdirAll(dir, configDirMode); err != nil {
		return fmt.Errorf("create the config directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Join(dir, name), err)
	}
	tmpName := tmp.Name()
	if err := writeAndClose(tmp, data); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write %s: %w", name, err)
	}
	target := filepath.Join(dir, name)
	if err := renameOver(os.Rename, runtime.GOOS == "windows", tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write %s: %w", target, err)
	}
	return nil
}

// writeAndClose writes data to f, flushes it to disk and closes f. It closes
// f whatever fails and returns the first failure.
func writeAndClose(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Windows refuses to rename over a file that another process has open at that
// instant (a command reading the config). The reader closes it within
// milliseconds, so the rename is retried a bounded number of times.
const (
	renameAttempts = 10
	renamePause    = 20 * time.Millisecond
)

// renameOver renames from to to with rename. With retry it tries up to
// renameAttempts times, pausing renamePause between tries, and returns the
// last error; without it, it tries once.
func renameOver(rename func(from, to string) error, retry bool, from, to string) error {
	attempts := 1
	if retry {
		attempts = renameAttempts
	}
	var err error
	for i := range attempts {
		if err = rename(from, to); err == nil {
			return nil
		}
		if i < attempts-1 {
			time.Sleep(renamePause)
		}
	}
	return err
}

// removeFile deletes dir/name and ignores a file that is already gone.
func removeFile(dir, name string) error {
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", name, err)
	}
	return nil
}

// errGitHubAPIURL says what a GitHub API address must be.
const errGitHubAPIURL = "the GitHub API address must be an http or https URL, like https://github.example/api/v3"

// validGitHubAPIURL reports whether s can be a GitHub API address: an http or
// https URL with a host. `login` refuses another value of --github-api-url
// and PEERBUS_GITHUB_API_URL, and Resolve one from either source.
func validGitHubAPIURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
