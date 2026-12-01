package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"golang.org/x/crypto/ssh"
)

func authLine(key ssh.PublicKey, comment string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment
}

func TestKeyInit(t *testing.T) {
	env := newCLIEnv(t)
	env.set("SSH_AUTH_SOCK", "")
	r := runCLI(t, env, "key", "init").wantCode(t, ExitOK)
	path := filepath.Join(env.configDir(), defaultKeyFile)
	for _, want := range []string{path, "SHA256:", "ssh-ed25519 ", "gh ssh-key add --type signing " + path + ".pub", "peerbus key pin"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, r.stdout)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("private key: %v, %v; want a 0600 file", info, err)
		}
	}
	creds, err := LoadCredentials(env.configDir())
	if err != nil || creds.SSHKey != path {
		t.Fatalf("credentials = %+v, %v; want ssh_key %s", creds, err, path)
	}
	signer, src, err := client.LoadSSHSigner(creds.SSHKey, func(string) string { return "" })
	if err != nil || src.Kind != client.SourceFile {
		t.Fatalf("the new key does not load: %v, %+v", err, src)
	}
	pubData, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil || comment != "peerbus" || sshsig.Fingerprint(pub) != sshsig.Fingerprint(signer.PublicKey()) {
		t.Fatalf("public key file: %v, comment %q", err, comment)
	}

	before, _ := os.ReadFile(path)
	r = runCLI(t, env, "key", "init").wantCode(t, ExitFailed)
	if !strings.Contains(r.stderr, "already exists") {
		t.Fatalf("second init: %+v", r)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a refused init changed the key")
	}
}

func TestKeyInitFileAndComment(t *testing.T) {
	env := newCLIEnv(t)
	path := filepath.Join(t.TempDir(), "nested", "k")
	runCLI(t, env, "key", "init", "--file", path, "--comment", "alice@laptop").wantCode(t, ExitOK)
	data, err := os.ReadFile(path + ".pub")
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(data)), " alice@laptop") {
		t.Fatalf("public key = %q, %v", data, err)
	}
	creds, _ := LoadCredentials(env.configDir())
	if creds.SSHKey != path {
		t.Fatalf("ssh_key = %q, want %q", creds.SSHKey, path)
	}
	// An existing public key alone also blocks the init.
	other := filepath.Join(t.TempDir(), "k2")
	if err := os.WriteFile(other+".pub", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runCLI(t, env, "key", "init", "--file", other).wantCode(t, ExitFailed)
	if !strings.Contains(r.stderr, other+".pub already exists") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if _, err := os.Stat(other); err == nil {
		t.Fatal("a private key was written next to an existing public key")
	}
}

func TestKeyInitKeepsOtherCredentials(t *testing.T) {
	env := newCLIEnv(t)
	if err := SaveCredentials(env.configDir(), Credentials{URL: "http://broker.example", Token: "t", Login: "alice", Provider: "github"}); err != nil {
		t.Fatal(err)
	}
	runCLI(t, env, "key", "init").wantCode(t, ExitOK)
	c, _ := LoadCredentials(env.configDir())
	if c.Token != "t" || c.Provider != "github" || c.SSHKey == "" {
		t.Fatalf("credentials = %+v", c)
	}
}

func TestKeyShow(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "no signing key") {
			t.Fatalf("stdout = %q", r.stdout)
		}
	})
	setup := func(t *testing.T, provider string) (*keyEnv, string) {
		k := newKeyEnv(t, provider)
		k.gh.AddUser("alice", 1)
		k.env.set("SSH_AUTH_SOCK", "")
		runCLI(t, k.env, "key", "init").wantCode(t, ExitOK)
		pub, err := os.ReadFile(filepath.Join(k.env.configDir(), defaultKeyFile+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		return k, string(pub)
	}
	pubKey := func(t *testing.T, line string) ssh.PublicKey {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	t.Run("published as a signing key", func(t *testing.T) {
		k, pub := setup(t, "github")
		key := pubKey(t, pub)
		k.gh.AddSigningKey("alice", key)
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		for _, want := range []string{sshsig.Fingerprint(key), "key file", "yes, as an SSH signing key of alice"} {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("output lacks %q:\n%s", want, r.stdout)
			}
		}
	})
	t.Run("published as an authentication key", func(t *testing.T) {
		k, pub := setup(t, "github")
		k.gh.AddAuthKey("alice", pubKey(t, pub))
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "authentication key of alice") {
			t.Fatalf("stdout = %s", r.stdout)
		}
	})
	t.Run("not published", func(t *testing.T) {
		k, _ := setup(t, "github")
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "no: GitHub does not list this key for alice") {
			t.Fatalf("stdout = %s", r.stdout)
		}
	})
	t.Run("GitHub down", func(t *testing.T) {
		k, _ := setup(t, "github")
		k.gh.FailNext(http.StatusServiceUnavailable)
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "not checked: cannot fetch the keys of alice") {
			t.Fatalf("stdout = %s", r.stdout)
		}
	})
	t.Run("static provider needs a pin", func(t *testing.T) {
		k, _ := setup(t, "static")
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "receivers need a pin") || k.githubRequests() != 0 {
			t.Fatalf("stdout = %s, %d GitHub requests", r.stdout, k.githubRequests())
		}
	})
	t.Run("no recorded provider", func(t *testing.T) {
		k, _ := setup(t, "")
		r := runCLI(t, k.env, "key", "show").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "peerbus login") || k.githubRequests() != 0 {
			t.Fatalf("stdout = %s, %d GitHub requests", r.stdout, k.githubRequests())
		}
	})
	t.Run("an unusable key is a usage error", func(t *testing.T) {
		k, _ := setup(t, "github")
		k.env.set(EnvSSHKey, filepath.Join(t.TempDir(), "missing"))
		runCLI(t, k.env, "key", "show").wantCode(t, ExitUsage)
	})
}

func TestKeyFetch(t *testing.T) {
	t.Run("GitHub keys, cached, and fresh", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		_, pub := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", pub)
		r := runCLI(t, k.env, "key", "fetch", "Bob").wantCode(t, ExitOK)
		want := sshsig.Fingerprint(pub) + "  ssh-ed25519  github-signing"
		if strings.TrimSpace(r.stdout) != want {
			t.Fatalf("stdout = %q, want %q", r.stdout, want)
		}
		asked := k.githubRequests()
		runCLI(t, k.env, "key", "fetch", "bob").wantCode(t, ExitOK)
		if k.githubRequests() != asked {
			t.Fatalf("a cached fetch asked GitHub again (%d, was %d)", k.githubRequests(), asked)
		}
		runCLI(t, k.env, "key", "fetch", "bob", "--fresh").wantCode(t, ExitOK)
		if k.githubRequests() == asked {
			t.Fatal("--fresh did not ask GitHub")
		}
	})
	t.Run("pins win and are labelled", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		_, onGitHub := newTestSSHSigner(t)
		_, pinned := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", onGitHub)
		runCLI(t, k.env, "key", "pin", "bob", authLine(pinned, "bob@desk")).wantCode(t, ExitOK)
		r := runCLI(t, k.env, "key", "fetch", "bob").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "pinned") || strings.Contains(r.stdout, sshsig.Fingerprint(onGitHub)) || k.githubRequests() != 0 {
			t.Fatalf("stdout = %q, %d GitHub requests", r.stdout, k.githubRequests())
		}
	})
	t.Run("a login without keys", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		r := runCLI(t, k.env, "key", "fetch", "bob").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "bob has no keys") {
			t.Fatalf("stdout = %q", r.stdout)
		}
	})
	t.Run("no key source", func(t *testing.T) {
		k := newKeyEnv(t, "static")
		r := runCLI(t, k.env, "key", "fetch", "bob").wantCode(t, ExitFailed)
		if !strings.Contains(r.stderr, "no key source for bob") || k.githubRequests() != 0 {
			t.Fatalf("stderr = %q, %d GitHub requests", r.stderr, k.githubRequests())
		}
	})
	t.Run("GitHub down", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		k.gh.FailNext(http.StatusServiceUnavailable)
		r := runCLI(t, k.env, "key", "fetch", "bob").wantCode(t, ExitFailed)
		if !strings.Contains(r.stderr, "cannot fetch the keys of bob") {
			t.Fatalf("stderr = %q", r.stderr)
		}
	})
	t.Run("usage", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		runCLI(t, k.env, "key", "fetch").wantCode(t, ExitUsage)
		runCLI(t, k.env, "key", "fetch", "bad login").wantCode(t, ExitUsage)
		env := newCLIEnv(t)
		r := runCLI(t, env, "key", "fetch", "bob").wantCode(t, ExitUsage)
		if !strings.Contains(r.stderr, "no broker address") {
			t.Fatalf("stderr = %q", r.stderr)
		}
	})
}

func TestKeyPinUnpinPins(t *testing.T) {
	k := newKeyEnv(t, "github")
	_, one := newTestSSHSigner(t)
	_, two := newTestSSHSigner(t)
	broker := brokerKey(k.b.URL())

	r := runCLI(t, k.env, "key", "pins").wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "no pins for "+broker) {
		t.Fatalf("pins = %q", r.stdout)
	}

	// The key line may be one quoted argument or several words.
	line := authLine(one, "bob@desk")
	r = runCLI(t, k.env, append([]string{"key", "pin", "Bob"}, strings.Fields(line)...)...).wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "pinned "+sshsig.Fingerprint(one)+" for bob on "+broker) {
		t.Fatalf("pin = %q", r.stdout)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(k.env.configDir(), pinsFile)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("pins.json: %v, %v; want 0600", info, err)
		}
	}
	r = runCLI(t, k.env, "key", "pin", "bob", line).wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "already pinned") {
		t.Fatalf("second pin = %q", r.stdout)
	}

	// A file: comments and blank lines are skipped, every key is pinned.
	file := filepath.Join(t.TempDir(), "bob.pub")
	if err := os.WriteFile(file, []byte("# bob's keys\n\n"+authLine(two, "second")+"\n"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = runCLI(t, k.env, "key", "pin", "bob", "@"+file).wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "pinned "+sshsig.Fingerprint(two)) || !strings.Contains(r.stdout, sshsig.Fingerprint(one)+" was already pinned") {
		t.Fatalf("file pin = %q", r.stdout)
	}
	r = runCLI(t, k.env, "key", "pins").wantCode(t, ExitOK)
	for _, fp := range []string{sshsig.Fingerprint(one), sshsig.Fingerprint(two)} {
		if !strings.Contains(r.stdout, "bob  "+fp+"  ssh-ed25519") {
			t.Errorf("pins lack %s:\n%s", fp, r.stdout)
		}
	}

	// Pins of this broker are not shown for another.
	k.env.set(EnvURL, "http://other.example")
	r = runCLI(t, k.env, "key", "pins").wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "no pins for http://other.example") {
		t.Fatalf("pins of another broker = %q", r.stdout)
	}
	runCLI(t, k.env, "key", "unpin", "bob").wantCode(t, ExitFailed)
	k.env.set(EnvURL, "")

	// Unpin one key by fingerprint, then the rest.
	runCLI(t, k.env, "key", "unpin", "bob", "SHA256:nothing").wantCode(t, ExitFailed)
	r = runCLI(t, k.env, "key", "unpin", "bob", sshsig.Fingerprint(one)).wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "unpinned 1 key(s) of bob") {
		t.Fatalf("unpin = %q", r.stdout)
	}
	p, err := LoadPins(k.env.configDir())
	if err != nil || len(p.Keys(broker, "bob")) != 1 {
		t.Fatalf("pins left = %v, %v", p.Keys(broker, "bob"), err)
	}
	runCLI(t, k.env, "key", "unpin", "bob").wantCode(t, ExitOK)
	if p, _ := LoadPins(k.env.configDir()); len(p.Logins(broker)) != 0 {
		t.Fatalf("logins left: %v", p.Logins(broker))
	}
}

func TestKeyPinErrors(t *testing.T) {
	k := newKeyEnv(t, "github")
	_, good := newTestSSHSigner(t)
	missing := filepath.Join(t.TempDir(), "missing")
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no key":          {"key", "pin", "bob"},
		"no login":        {"key", "pin"},
		"bad login":       {"key", "pin", "bad login", authLine(good, "x")},
		"not a key":       {"key", "pin", "bob", "ssh-ed25519 notbase64"},
		"options":         {"key", "pin", "bob", `command="x" ` + authLine(good, "x")},
		"missing file":    {"key", "pin", "bob", "@" + missing},
		"file without it": {"key", "pin", "bob", "@" + empty},
		"unpin no login":  {"key", "unpin"},
		"unpin too many":  {"key", "unpin", "bob", "a", "b"},
		"pins argument":   {"key", "pins", "x"},
		"unknown":         {"key", "frobnicate"},
		"none":            {"key"},
	} {
		t.Run(name, func(t *testing.T) {
			runCLI(t, k.env, args...).wantCode(t, ExitUsage)
		})
	}
	if _, err := os.Stat(filepath.Join(k.env.configDir(), pinsFile)); err == nil {
		t.Fatal("a refused pin wrote pins.json")
	}
	// A file with one bad key pins nothing.
	file := filepath.Join(t.TempDir(), "mixed")
	if err := os.WriteFile(file, []byte(authLine(good, "ok")+"\nnot a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, k.env, "key", "pin", "bob", "@"+file).wantCode(t, ExitUsage)
	if p, err := LoadPins(k.env.configDir()); err != nil || len(p.Logins(brokerKey(k.b.URL()))) != 0 {
		t.Fatalf("a failed pin left %v, %v", p.Logins(brokerKey(k.b.URL())), err)
	}
	// A corrupt pins file is a configuration error.
	if err := os.WriteFile(filepath.Join(k.env.configDir(), pinsFile), []byte("[1]"), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, k.env, "key", "pins").wantCode(t, ExitUsage)
	runCLI(t, k.env, "key", "pin", "bob", authLine(good, "x")).wantCode(t, ExitUsage)
}
