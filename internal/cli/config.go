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
	"os"
	"path/filepath"

	"github.com/nnemirovsky/peerbus/internal/hmac"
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
// the flag was not given.
type Flags struct {
	URL     string
	Token   string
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
	// Login is the login recorded in the credentials file next to the
	// token; it is empty when the token came from elsewhere.
	Login string
	// BoundDir is the directory whose binding gave the session.
	BoundDir string

	URLFrom     string
	TokenFrom   string
	HMACFrom    string
	SessionFrom string
}

// Resolve works out the configuration. URL and token: flag, then
// PEERBUS_URL / PEERBUS_TOKEN, then credentials.json. HMAC secret:
// PEERBUS_HMAC_SECRET, then credentials.json. Session: flag, then
// PEERBUS_SESSION, then the binding of the nearest bound ancestor of cwd.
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
	r.Token, r.TokenFrom = pick(candidate{flags.Token, SourceFlag}, candidate{getenv(EnvToken), SourceEnv}, candidate{creds.Token, SourceFile})
	r.HMACSecret, r.HMACFrom = pick(candidate{getenv(EnvHMACSecret), SourceEnv}, candidate{creds.HMACSecret, SourceFile})
	if r.TokenFrom == SourceFile {
		r.Login = creds.Login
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
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("write %s: %w", name, err)
	}
	target := filepath.Join(dir, name)
	if err := os.Rename(tmpName, target); err != nil {
		cleanup()
		return fmt.Errorf("write %s: %w", target, err)
	}
	return nil
}

// removeFile deletes dir/name and ignores a file that is already gone.
func removeFile(dir, name string) error {
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", name, err)
	}
	return nil
}
