package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// defaultKeyFile is the name of the key `key init` makes inside the config
// directory.
const defaultKeyFile = "id_ed25519_peerbus"

// maxPinFile bounds the file `key pin LOGIN @FILE` reads.
const maxPinFile = 1 << 20

// githubKeysURL is where a signing key is added on GitHub.
const githubKeysURL = "https://github.com/settings/ssh/new"

// key implements `peerbus key init|show|fetch|pin|unpin|pins`.
func (a *app) key(ctx context.Context, args []string) error {
	usage := usageOf("key")
	if len(args) == 0 {
		return usagef("usage: %s %s", programName, usage)
	}
	switch args[0] {
	case "init":
		return a.keyInit(ctx, args[1:])
	case "show":
		return a.keyShow(ctx, args[1:])
	case "fetch":
		return a.keyFetch(ctx, args[1:])
	case "pin":
		return a.keyPin(ctx, args[1:])
	case "unpin":
		return a.keyUnpin(ctx, args[1:])
	case "pins":
		return a.keyPins(args[1:])
	}
	return usagef("unknown key command %q: usage: %s %s", args[0], programName, usage)
}

// keyInit implements `peerbus key init`: it makes a dedicated ed25519 key,
// stores its path as the signing key and says how to publish it.
func (a *app) keyInit(ctx context.Context, args []string) error {
	fs := a.flagSet("key init", "key init [--file PATH] [--comment TEXT]")
	file := fs.String("file", "", "private key file to create (default: "+defaultKeyFile+" in the config directory)")
	comment := fs.String("comment", "peerbus", "comment of the key")
	if err := parse(fs, args); err != nil {
		return err
	}
	dir, err := ConfigDir(a.getenv)
	if err != nil {
		return err
	}
	if _, err := LoadCredentials(dir); err != nil {
		return err
	}
	path := *file
	if path == "" {
		path = filepath.Join(dir, defaultKeyFile)
	}
	if path, err = filepath.Abs(path); err != nil {
		return usagef("cannot resolve %s: %v", *file, err)
	}
	pub, err := writeKeyPair(path, *comment)
	if err != nil {
		return err
	}
	err = UpdateCredentials(ctx, dir, func(c *Credentials) error {
		c.SSHKey = path
		return nil
	})
	if err != nil {
		return updateFailure(err, "the key was written but the credentials file could not be updated")
	}

	w := a.stdout()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if *comment != "" {
		line += " " + *comment
	}
	_, _ = fmt.Fprintf(w, "created the signing key %s\nfingerprint: %s\npublic key:  %s\n\n", path, sshsig.Fingerprint(pub), line)
	_, _ = fmt.Fprintf(w, "Add it to your GitHub account as a signing key so receivers can check it:\n  gh ssh-key add --type signing %s.pub\nor paste the public key at %s and choose the key type \"Signing Key\".\n", path, githubKeysURL)
	_, _ = fmt.Fprintf(w, "On a broker that does not use GitHub (an oidc broker, for one), receivers need a pin: peerbus key pin YOUR-LOGIN @%s.pub\n", path)
	if v := a.getenv(EnvSSHKey); v != "" && v != path {
		_, _ = fmt.Fprintf(w, "note: %s is set and takes precedence over the stored key\n", EnvSSHKey)
	}
	return nil
}

// writeKeyPair creates the private key at path (0600) and the public key next
// to it, and refuses to replace either. It returns the public key.
func writeKeyPair(path, comment string) (ssh.PublicKey, error) {
	pubPath := path + ".pub"
	for _, p := range []string{path, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return nil, failf("%s already exists: not overwriting it (pick another --file)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, failWrap(err, "cannot check %s", p)
		}
	}
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, failWrap(err, "cannot generate a key")
	}
	pub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, failWrap(err, "cannot encode the public key")
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, failWrap(err, "cannot encode the private key")
	}
	if err := os.MkdirAll(filepath.Dir(path), configDirMode); err != nil {
		return nil, failWrap(err, "cannot create the directory of %s", path)
	}
	if err := createExclusive(path, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, err
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		pubLine += " " + comment
	}
	if err := createExclusive(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return pub, nil
}

// createExclusive creates path with mode and data and fails when it exists.
func createExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return failf("%s already exists: not overwriting it", path)
	}
	if err != nil {
		return failWrap(err, "cannot create %s", path)
	}
	if err := writeAndClose(f, data); err != nil {
		_ = os.Remove(path)
		return failWrap(err, "cannot write %s", path)
	}
	return nil
}

// keyShow implements `peerbus key show`.
func (a *app) keyShow(ctx context.Context, args []string) error {
	fs := a.flagSet("key show", "key show")
	if err := parse(fs, args); err != nil {
		return err
	}
	r, err := a.resolve(Flags{})
	if err != nil {
		return err
	}
	w := a.stdout()
	if r.SSHKey == "" {
		_, _ = fmt.Fprintf(w, "no signing key is configured: run `peerbus key init`, or set %s\n", EnvSSHKey)
		return nil
	}
	signer, src, err := client.LoadSSHSigner(r.SSHKey, a.getenv)
	if err != nil {
		return configErrorf(err, "the SSH key (%s)", EnvSSHKey)
	}
	pub := signer.PublicKey()
	fp := sshsig.Fingerprint(pub)
	_, _ = fmt.Fprintf(w, "signing key: %s (from the %s)\nsource:      %s\nfingerprint: %s\ntype:        %s\n",
		client.ShownSSHKeySelector(r.SSHKey), r.SSHKeyFrom, src, fp, pub.Type())
	_, _ = fmt.Fprintf(w, "published:   %s\n", framing.Field(a.keyPublished(ctx, r, fp)))
	return nil
}

// keyPublished says whether the key is published for the logged-in login of a
// GitHub broker, and where.
func (a *app) keyPublished(ctx context.Context, r Resolved, fp string) string {
	if r.Provider != providerGitHub {
		hint := "a recorded github provider is needed to look the key up on GitHub (run `peerbus login`)"
		if r.Provider == providerOIDC {
			hint = "the broker uses the oidc provider, which has no key server: receivers need a pin " +
				"(`peerbus key pin LOGIN @FILE.pub`), and the operator may list the key for the broker's own check"
		} else if r.Provider != "" {
			hint = "the broker uses the " + r.Provider + " provider, so receivers need a pin: `peerbus key pin LOGIN @FILE.pub`"
		}
		return "not checked: " + hint
	}
	login := r.Login
	if login == "" && r.Token != "" && r.URL != "" {
		who, err := client.New(r.URL, r.Token).WhoAmI(ctx)
		if err == nil {
			login = who.Login
		}
	}
	if login == "" {
		return "not checked: cannot tell which login you are (run `peerbus login`)"
	}
	if wire.ValidateLogin(login) != nil {
		// the broker's answer, and not a login: it is neither asked for
		// nor printed
		return "not checked: the broker named a login that is not valid"
	}
	set, err := (&keys.GitHub{APIURL: r.GitHubAPIURL}).Keys(ctx, login, fp)
	if err != nil {
		return fmt.Sprintf("not checked: cannot fetch the keys of %s from GitHub: %v", login, err)
	}
	_, source, ok := set.Find(fp)
	switch {
	case !ok:
		return fmt.Sprintf("no: GitHub does not list this key for %s; add it with `gh ssh-key add --type signing KEY.pub`", login)
	case source == keys.SourceGitHubSigning:
		return fmt.Sprintf("yes, as an SSH signing key of %s on GitHub", login)
	}
	return fmt.Sprintf("yes, as an SSH authentication key of %s on GitHub (counts only while the account has no signing key)", login)
}

// pinBroker resolves the broker the pins of a command belong to.
func (a *app) pinBroker() (Resolved, string, error) {
	r, err := a.resolve(Flags{})
	if err != nil {
		return r, "", err
	}
	if r.URL == "" {
		return r, "", usagef("%s", hintNoBroker)
	}
	if r.ConfigDir == "" {
		return r, "", usagef("no config directory: set %s", EnvConfigDir)
	}
	return r, brokerKey(r.URL), nil
}

// keyLogin validates the login argument of a key command.
func keyLogin(arg string) (string, error) {
	login := wire.NormalizeLogin(arg)
	if err := wire.ValidateLogin(login); err != nil {
		return "", usagef("%v", err)
	}
	return login, nil
}

// keyFetch implements `peerbus key fetch LOGIN [--fresh]`.
func (a *app) keyFetch(ctx context.Context, args []string) error {
	fs := a.flagSet("key fetch", "key fetch LOGIN [--fresh]")
	fresh := fs.Bool("fresh", false, "ask the key source even when an answer is cached")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	login, err := keyLogin(pos[0])
	if err != nil {
		return err
	}
	r, _, err := a.pinBroker()
	if err != nil {
		return err
	}
	lookup, freshLookup, err := keyLookups(r, a.env.Clock)
	if err != nil {
		return err
	}
	if *fresh {
		lookup = freshLookup
	}
	set, err := lookup.Keys(ctx, login, "")
	switch {
	case errors.Is(err, keys.ErrNoSource):
		return failf("no key source for %s on %s: pin a key with `peerbus key pin`, or log in to a broker that uses GitHub", login, r.URL)
	case err != nil:
		return apiFail(err, "cannot fetch the keys of %s", login)
	}
	if len(set.Keys) == 0 {
		_, _ = fmt.Fprintf(a.stdout(), "%s has no keys on %s\n", login, r.URL)
		return nil
	}
	for _, k := range set.Keys {
		fp := sshsig.Fingerprint(k)
		_, _ = fmt.Fprintf(a.stdout(), "%s  %s  %s\n", fp, k.Type(), set.Source[fp])
	}
	return nil
}

// keyPin implements `peerbus key pin LOGIN KEY|@FILE`.
func (a *app) keyPin(ctx context.Context, args []string) error {
	fs := a.flagSet("key pin", "key pin LOGIN KEY|@FILE")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		fs.Usage()
		return errSilentUsage
	}
	login, err := keyLogin(fs.Arg(0))
	if err != nil {
		return err
	}
	lines, err := pinLines(fs.Args()[1:])
	if err != nil {
		return err
	}
	_, broker, err := a.pinBroker()
	if err != nil {
		return err
	}
	var added, known []string
	var refused error
	err = UpdatePins(ctx, a.configDir(), func(p *keys.Pins) (bool, error) {
		added, known, refused = nil, nil, nil
		for _, line := range lines {
			before := len(p.Lines(broker, login))
			key, err := p.Add(broker, login, line)
			if err != nil {
				refused = usagef("cannot pin the key %q: %v", clip(line), err)
				return false, nil
			}
			if len(p.Lines(broker, login)) == before {
				known = append(known, sshsig.Fingerprint(key))
			} else {
				added = append(added, sshsig.Fingerprint(key))
			}
		}
		return len(added) > 0, nil
	})
	if err != nil {
		return updateFailure(err, "cannot update the pins file")
	}
	if refused != nil {
		return refused
	}
	for _, fp := range added {
		_, _ = fmt.Fprintf(a.stdout(), "pinned %s for %s on %s\n", fp, login, broker)
	}
	for _, fp := range known {
		_, _ = fmt.Fprintf(a.stdout(), "%s was already pinned for %s on %s\n", fp, login, broker)
	}
	return nil
}

// configDir returns the config directory; commands call it after resolve
// succeeded, so an error cannot happen here.
func (a *app) configDir() string {
	dir, _ := ConfigDir(a.getenv)
	return dir
}

// clip shortens a user-supplied string for an error message.
func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// pinLines returns the key lines the arguments of `key pin` name: the
// arguments joined as one authorized_keys line, or the lines of the file
// after an "@".
func pinLines(args []string) ([]string, error) {
	if len(args) == 1 && strings.HasPrefix(args[0], "@") {
		path := strings.TrimPrefix(args[0], "@")
		f, err := os.Open(path)
		if err != nil {
			return nil, usagef("cannot read the key file: %v", err)
		}
		defer func() { _ = f.Close() }()
		data, err := io.ReadAll(io.LimitReader(f, maxPinFile+1))
		if err != nil {
			return nil, usagef("cannot read %s: %v", path, err)
		}
		if len(data) > maxPinFile {
			return nil, usagef("%s is longer than %d bytes", path, maxPinFile)
		}
		var lines []string
		for _, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(l)
			if l != "" && !strings.HasPrefix(l, "#") {
				lines = append(lines, l)
			}
		}
		if len(lines) == 0 {
			return nil, usagef("%s holds no key", path)
		}
		return lines, nil
	}
	return []string{strings.Join(args, " ")}, nil
}

// keyUnpin implements `peerbus key unpin LOGIN [FINGERPRINT]`.
func (a *app) keyUnpin(ctx context.Context, args []string) error {
	fs := a.flagSet("key unpin", "key unpin LOGIN [FINGERPRINT]")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return errSilentUsage
	}
	login, err := keyLogin(fs.Arg(0))
	if err != nil {
		return err
	}
	fp := fs.Arg(1)
	_, broker, err := a.pinBroker()
	if err != nil {
		return err
	}
	removed := 0
	err = UpdatePins(ctx, a.configDir(), func(p *keys.Pins) (bool, error) {
		removed = p.Remove(broker, login, fp)
		return removed > 0, nil
	})
	if err != nil {
		return updateFailure(err, "cannot update the pins file")
	}
	if removed == 0 {
		return failf("no pin of %s on %s matches", login, broker)
	}
	_, _ = fmt.Fprintf(a.stdout(), "unpinned %d key(s) of %s on %s\n", removed, login, broker)
	return nil
}

// keyPins implements `peerbus key pins`.
func (a *app) keyPins(args []string) error {
	fs := a.flagSet("key pins", "key pins")
	if err := parse(fs, args); err != nil {
		return err
	}
	r, broker, err := a.pinBroker()
	if err != nil {
		return err
	}
	p, err := LoadPins(r.ConfigDir)
	if err != nil {
		return err
	}
	logins := p.Logins(broker)
	if len(logins) == 0 {
		_, _ = fmt.Fprintf(a.stdout(), "no pins for %s\n", broker)
		return nil
	}
	for _, login := range logins {
		for _, k := range p.Keys(broker, login) {
			_, _ = fmt.Fprintf(a.stdout(), "%s  %s  %s\n", login, sshsig.Fingerprint(k), k.Type())
		}
	}
	return nil
}
