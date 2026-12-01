package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/brokertest"
	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/identity/githubfake"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// keyEnv is a receiver alice with a config directory whose credentials record
// the given provider for the broker b, and a fake GitHub that serves the key
// lookups.
type keyEnv struct {
	t   *testing.T
	b   *brokertest.Broker
	gh  *githubfake.Server
	env *cliEnv
}

func newKeyEnv(t *testing.T, provider string) *keyEnv {
	t.Helper()
	k := &keyEnv{t: t, b: brokertest.New(t), gh: githubfake.New(t), env: newCLIEnv(t)}
	k.gh.AddUser("bob", 2)
	k.env.set(EnvGitHubAPIURL, k.gh.URL())
	k.env.set(EnvSession, "laptop")
	creds := Credentials{URL: k.b.URL(), Token: k.b.Token("alice"), Login: "alice", Provider: provider}
	if err := SaveCredentials(k.env.configDir(), creds); err != nil {
		t.Fatal(err)
	}
	if _, err := client.New(k.b.URL(), k.b.Token("alice")).SessionEnsure(context.Background(), wire.SessionEnsureRequest{Session: "laptop"}); err != nil {
		t.Fatal(err)
	}
	return k
}

func (k *keyEnv) dial() Dialed {
	k.t.Helper()
	d, err := Dial(Flags{}, func(key string) string { return k.env.vars[key] }, k.env.cwd, k.env.clock.Now)
	if err != nil {
		k.t.Fatal(err)
	}
	return d
}

// bobSends sends a direct message from bob, signed by signer, to alice and
// returns it as the broker stored it.
func (k *keyEnv) bobSends(signer trust.Signer, text string) wire.Message {
	k.t.Helper()
	ctx := context.Background()
	bob := client.New(k.b.URL(), k.b.Token("bob"))
	if _, err := bob.SessionEnsure(ctx, wire.SessionEnsureRequest{Session: "desk"}); err != nil {
		k.t.Fatal(err)
	}
	s := &client.Sender{Client: bob, Session: "desk", Peer: "bob/desk", Signer: signer}
	reply, err := s.Send(ctx, wire.KindDirect, "alice/laptop", []byte(`"`+text+`"`))
	if err != nil {
		k.t.Fatal(err)
	}
	rec, err := bob.MessageGet(ctx, wire.MessageGetRequest{ID: reply.ID})
	if err != nil {
		k.t.Fatal(err)
	}
	return rec
}

func (k *keyEnv) githubRequests() int { return len(k.gh.Requests()) }

func TestDialVerifiesBySenderKeys(t *testing.T) {
	t.Run("a GitHub signing key is signed", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", pub)
		res := trust.ClassifyContext(context.Background(), k.bobSends(signer, "hi"), "alice/laptop", k.dial().Verifiers...)
		if res.Tier != trust.TierSigned || res.KeySource != string(keys.SourceGitHubSigning) || res.KeyFP != signer.Fingerprint() {
			t.Fatalf("result = %+v, want signed by a GitHub signing key", res)
		}
	})
	t.Run("a key GitHub does not list is attested", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, _ := newTestSSHSigner(t)
		_, listed := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", listed)
		res := trust.ClassifyContext(context.Background(), k.bobSends(signer, "hi"), "alice/laptop", k.dial().Verifiers...)
		if res.Tier != trust.TierAttested || res.Unchecked || !strings.Contains(res.Note, "not known for bob") {
			t.Fatalf("result = %+v, want attested, final, key not known", res)
		}
	})
	t.Run("keys that cannot be fetched are unchecked", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		k.gh.AddSigningKey("bob", pub)
		rec := k.bobSends(signer, "hi")
		k.gh.FailNext(http.StatusServiceUnavailable)
		res := trust.ClassifyContext(context.Background(), rec, "alice/laptop", k.dial().Verifiers...)
		if res.Tier != trust.TierAttested || !res.Unchecked {
			t.Fatalf("result = %+v, want attested and unchecked", res)
		}
	})
	t.Run("a pin binds without asking GitHub", func(t *testing.T) {
		k := newKeyEnv(t, "github")
		signer, pub := newTestSSHSigner(t)
		err := UpdatePins(context.Background(), k.env.configDir(), func(p *keys.Pins) (bool, error) {
			_, err := p.Add(brokerKey(k.b.URL()), "bob", string(ssh.MarshalAuthorizedKey(pub)))
			return true, err
		})
		if err != nil {
			t.Fatal(err)
		}
		res := trust.ClassifyContext(context.Background(), k.bobSends(signer, "hi"), "alice/laptop", k.dial().Verifiers...)
		if res.Tier != trust.TierSigned || res.KeySource != string(keys.SourcePinned) || k.githubRequests() != 0 {
			t.Fatalf("result = %+v, %d GitHub requests; want signed by a pin and none", res, k.githubRequests())
		}
	})
}

// TestDialNeverAsksGitHubWithoutTheRecord: only a provider recorded at login
// turns GitHub lookups on; a recorded static provider, no provider and an
// address that is only set in the environment never do.
func TestDialNeverAsksGitHubWithoutTheRecord(t *testing.T) {
	for _, provider := range []string{"static", ""} {
		t.Run("provider "+provider, func(t *testing.T) {
			k := newKeyEnv(t, provider)
			signer, pub := newTestSSHSigner(t)
			k.gh.AddSigningKey("bob", pub)
			res := trust.ClassifyContext(context.Background(), k.bobSends(signer, "hi"), "alice/laptop", k.dial().Verifiers...)
			if res.Tier != trust.TierAttested || !strings.Contains(res.Note, "no key source") || k.githubRequests() != 0 {
				t.Fatalf("result = %+v, %d GitHub requests; want attested with no key source and none", res, k.githubRequests())
			}
		})
	}
}

// TestDialTakesTheGitHubAddressFromTheClientOnly: the GitHub API address is
// the client's own. A broker whose info names a key server of its own, and
// whose provider is not the recorded one, changes neither.
func TestDialTakesTheGitHubAddressFromTheClientOnly(t *testing.T) {
	k := newKeyEnv(t, "github")
	other := githubfake.New(t)
	other.AddUser("bob", 2)
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	other.AddSigningKey("bob", pub)
	rec := k.bobSends(signer, "hi")
	d := k.dial()
	if d.GitHubAPIURL != k.gh.URL() {
		t.Fatalf("GitHub API URL = %q, want the client's %q", d.GitHubAPIURL, k.gh.URL())
	}
	if res := trust.ClassifyContext(context.Background(), rec, "alice/laptop", d.Verifiers...); res.Tier != trust.TierSigned {
		t.Fatalf("result = %+v", res)
	}
	if n := len(other.Requests()); n != 0 {
		t.Fatalf("a server the client did not name was asked %d times", n)
	}
	k.env.set(EnvGitHubAPIURL, "")
	if got := k.dial().GitHubAPIURL; got != keys.DefaultGitHubAPIURL {
		t.Fatalf("default GitHub API URL = %q", got)
	}
}

// TestDialSavesTheKeyCache: a lookup that reached GitHub is saved, so the
// next process answers from the file, and a corrupt file does not stop Dial.
func TestDialSavesTheKeyCache(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	rec := k.bobSends(signer, "hi")
	if res := trust.ClassifyContext(context.Background(), rec, "alice/laptop", k.dial().Verifiers...); res.Tier != trust.TierSigned {
		t.Fatalf("first process: %+v", res)
	}
	asked := k.githubRequests()
	if asked == 0 {
		t.Fatal("the first lookup did not reach GitHub")
	}
	path := filepath.Join(k.env.configDir(), keyCacheFile)
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key cache: %v, %v; want a 0600 file", info, err)
		}
	}
	if res := trust.ClassifyContext(context.Background(), rec, "alice/laptop", k.dial().Verifiers...); res.Tier != trust.TierSigned {
		t.Fatalf("second process: %+v", res)
	}
	if n := k.githubRequests(); n != asked {
		t.Fatalf("the second process asked GitHub (%d requests, was %d), want the saved answer", n, asked)
	}

	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := trust.ClassifyContext(context.Background(), rec, "alice/laptop", k.dial().Verifiers...); res.Tier != trust.TierSigned {
		t.Fatalf("with a corrupt cache: %+v", res)
	}
	if n := k.githubRequests(); n == asked {
		t.Fatal("a corrupt cache was used")
	}
}

// TestDialMissRefreshIsTenMinutes: on a client, a key miss inside ten
// minutes of the last fetch of the sender's keys is final and asks GitHub
// nothing (a sender that signs with fresh keys cannot use up the quota of an
// unauthenticated receiver); after ten minutes the miss asks again, and a
// key added on GitHub meanwhile binds. The clock is the one Dial was given.
func TestDialMissRefreshIsTenMinutes(t *testing.T) {
	k := newKeyEnv(t, "github")
	listed, listedPub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", listedPub)
	d := k.dial()
	classify := func(rec wire.Message) trust.Result {
		t.Helper()
		return trust.ClassifyContext(context.Background(), rec, "alice/laptop", d.Verifiers...)
	}
	if res := classify(k.bobSends(listed, "first")); res.Tier != trust.TierSigned {
		t.Fatalf("first message: %+v", res)
	}
	asked := k.githubRequests()

	added, addedPub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", addedPub)
	rec := k.bobSends(added, "with a new key")
	k.env.clock.Advance(clientMissRefresh - time.Second)
	if res := classify(rec); res.Tier != trust.TierAttested || res.Unchecked {
		t.Fatalf("inside the window: %+v, want attested and final", res)
	}
	if n := k.githubRequests(); n != asked {
		t.Fatalf("a miss inside the window asked GitHub (%d requests, was %d)", n, asked)
	}
	k.env.clock.Advance(time.Second)
	if res := classify(rec); res.Tier != trust.TierSigned {
		t.Fatalf("after the window: %+v, want signed through the refresh", res)
	}
	if n := k.githubRequests(); n == asked {
		t.Fatal("a miss after the window did not ask GitHub")
	}
}

// TestDialKeepsTheFailureBackoffAcrossProcesses: a failed GitHub request is
// saved with the key cache, so a process that starts inside its backoff (a
// `pull` or a `verify` run in a loop) asks GitHub nothing and reports what the
// first one did; after the backoff it asks. The backoff of a failure that can
// change is a minute and its keys are unavailable (unchecked); that of a
// final failure (a 4xx that is no rate limit) lasts the negative TTL, ten
// minutes, like an answer of "no keys", and the message is final attested.
func TestDialKeepsTheFailureBackoffAcrossProcesses(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		final  bool
		lasts  time.Duration
	}{
		{"a failure that can change", http.StatusServiceUnavailable, false, keys.DefaultFailBackoff},
		{"a final failure", http.StatusGone, true, keys.DefaultNegativeTTL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := newKeyEnv(t, "github")
			signer, pub := newTestSSHSigner(t)
			k.gh.AddSigningKey("bob", pub)
			rec := k.bobSends(signer, "hi")
			classify := func() trust.Result {
				t.Helper()
				return trust.ClassifyContext(context.Background(), rec, "alice/laptop", k.dial().Verifiers...)
			}
			failed := func(res trust.Result) bool {
				return res.Tier == trust.TierAttested && res.Unchecked != tt.final
			}
			k.gh.FailNext(tt.status)
			if res := classify(); !failed(res) {
				t.Fatalf("first process: %+v, want attested, unchecked %v", res, !tt.final)
			}
			asked := k.githubRequests()
			if asked == 0 {
				t.Fatal("the first process did not ask GitHub")
			}

			for _, step := range []time.Duration{keys.DefaultFailBackoff - time.Second, tt.lasts - keys.DefaultFailBackoff} {
				if step == 0 {
					continue
				}
				k.env.clock.Advance(step)
				if res := classify(); !failed(res) {
					t.Fatalf("a process inside the backoff: %+v, want attested, unchecked %v", res, !tt.final)
				}
				if n := k.githubRequests(); n != asked {
					t.Fatalf("a process asked GitHub inside the backoff (%d requests, was %d)", n, asked)
				}
			}

			k.env.clock.Advance(time.Second)
			if res := classify(); res.Tier != trust.TierSigned {
				t.Fatalf("the process after the backoff: %+v, want signed", res)
			}
			if n := k.githubRequests(); n == asked {
				t.Fatal("the process after the backoff did not ask GitHub")
			}
		})
	}
}

func TestDialCorruptPinsStopTheStart(t *testing.T) {
	k := newKeyEnv(t, "github")
	if err := os.WriteFile(filepath.Join(k.env.configDir(), pinsFile), []byte("[1]"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Dial(Flags{}, func(key string) string { return k.env.vars[key] }, k.env.cwd, k.env.clock.Now)
	a := &app{env: Env{Stderr: &strings.Builder{}}}
	var ce *ConfigError
	if !errors.As(err, &ce) || a.report(err) != ExitUsage {
		t.Fatalf("Dial = %v, want a *ConfigError", err)
	}
}

func TestDialSigningKey(t *testing.T) {
	k := newKeyEnv(t, "github")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	k.env.set("SSH_AUTH_SOCK", "")

	t.Run("an SSH key wins over an HMAC secret", func(t *testing.T) {
		k.env.set(EnvSSHKey, keyPath)
		k.env.set(EnvHMACSecret, secret32)
		d := k.dial()
		sig, err := d.Signer.Sign([]byte(`"x"`))
		if err != nil || sig.Alg != wire.AlgSSHSig || d.SSHFingerprint == "" || d.SSHSource.Kind != client.SourceFile {
			t.Fatalf("sig = %+v, err %v, dialed %+v", sig, err, d)
		}
		k.env.set(EnvHMACSecret, "")
	})
	t.Run("a key that can never sign stops the start", func(t *testing.T) {
		weakPath := writeWeakRSAKey(t)
		k.env.set(EnvSSHKey, weakPath)
		_, err := Dial(Flags{}, func(key string) string { return k.env.vars[key] }, k.env.cwd, k.env.clock.Now)
		a := &app{env: Env{Stderr: &strings.Builder{}}}
		if err == nil || a.report(err) != ExitUsage {
			t.Fatalf("Dial = %v, want a usage error", err)
		}
		if msg := err.Error(); !strings.Contains(msg, EnvSSHKey) || !strings.Contains(msg, "2048") || strings.Contains(msg, weakPath) {
			t.Fatalf("Dial = %q, want it to name %s and the reason, not the setting", msg, EnvSSHKey)
		}
		// status says so too, and does not call the key the signing one
		r := runCLI(t, k.env, "status").wantCode(t, ExitOK)
		if !strings.Contains(r.stdout, "is unusable: the key cannot sign") || strings.Contains(r.stdout, "signing:  sshsig") {
			t.Fatalf("status output:\n%s", r.stdout)
		}
	})
	t.Run("an unusable key is a usage error", func(t *testing.T) {
		k.env.set(EnvSSHKey, filepath.Join(t.TempDir(), "missing"))
		_, err := Dial(Flags{}, func(key string) string { return k.env.vars[key] }, k.env.cwd, k.env.clock.Now)
		a := &app{env: Env{Stderr: &strings.Builder{}}}
		if err == nil || a.report(err) != ExitUsage {
			t.Fatalf("Dial = %v, want a usage error", err)
		}
	})
}

// TestPrivateKeyInTheSettingIsNeverPrinted: PEERBUS_SSH_KEY holding the key
// itself instead of its path makes every command fail with a fixed message,
// and status and key show do not repeat the setting either.
func TestPrivateKeyInTheSettingIsNeverPrinted(t *testing.T) {
	k := newKeyEnv(t, "github")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))
	secretPart := strings.Split(pemText, "\n")[1][:24]
	k.env.set("SSH_AUTH_SOCK", "")
	k.env.set(EnvSSHKey, pemText)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"pull"}, ExitUsage},
		{[]string{"key", "show"}, ExitUsage},
		{[]string{"status"}, ExitOK},
		{[]string{"status", "--json"}, ExitOK},
	} {
		r := runCLI(t, k.env, tc.args...).wantCode(t, tc.code)
		if strings.Contains(r.stdout+r.stderr, secretPart) || strings.Contains(r.stdout+r.stderr, "PRIVATE KEY") {
			t.Errorf("%v printed the key:\nstdout %s\nstderr %s", tc.args, r.stdout, r.stderr)
		}
		if !strings.Contains(r.stdout+r.stderr, "neither a key fingerprint") {
			t.Errorf("%v does not say why the key is unusable:\nstdout %s\nstderr %s", tc.args, r.stdout, r.stderr)
		}
	}
}

// TestPullAcceptSignedStopsAtAnUncheckedRecord: PEERBUS_ACCEPT=signed holds
// back a record whose keys could not be fetched: nothing is acked, the command
// exits 1, and the record comes through once GitHub answers.
func TestPullAcceptSignedStopsAtAnUncheckedRecord(t *testing.T) {
	k := newKeyEnv(t, "github")
	signer, pub := newTestSSHSigner(t)
	k.gh.AddSigningKey("bob", pub)
	k.bobSends(signer, "held")
	k.env.set(EnvAccept, "signed")

	k.gh.FailNext(http.StatusServiceUnavailable)
	r := runCLI(t, k.env, "pull").wantCode(t, ExitFailed)
	if strings.Contains(r.stdout, "held") || !strings.Contains(r.stderr, "stays unread") {
		t.Fatalf("run = %+v, want nothing printed and a note that the message stays unread", r)
	}
	if left := unreadIDs(t, k.b, "alice", "laptop"); len(left) != 1 {
		t.Fatalf("unread = %d, want 1: an unchecked record is never acked", len(left))
	}

	// the next run inside the failure backoff saved by the first asks
	// GitHub nothing and still holds the message back
	asked := k.githubRequests()
	runCLI(t, k.env, "pull").wantCode(t, ExitFailed)
	if n := k.githubRequests(); n != asked {
		t.Fatalf("a pull inside the backoff asked GitHub (%d requests, was %d)", n, asked)
	}

	k.env.clock.Advance(keys.DefaultFailBackoff)
	r = runCLI(t, k.env, "pull").wantCode(t, ExitOK)
	if !strings.Contains(r.stdout, "| held") || !strings.Contains(r.stdout, "signed") {
		t.Fatalf("after the recovery: %+v", r)
	}
	if left := unreadIDs(t, k.b, "alice", "laptop"); len(left) != 0 {
		t.Fatalf("unread = %v, want none", left)
	}
}

// writeWeakRSAKey writes an unencrypted RSA private key of 1024 bits, which
// sshsig never signs with, and returns its path.
func writeWeakRSAKey(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_rsa_weak")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// gatedKeys is a key source whose lookups wait for gate and then answer with
// set and err; in receives once per lookup that started.
type gatedKeys struct {
	gate chan struct{}
	in   chan struct{}
	set  keys.Set
	err  error
}

func (g *gatedKeys) Keys(context.Context, string, string) (keys.Set, error) {
	g.in <- struct{}{}
	<-g.gate
	return g.set, g.err
}

// TestSavingResolverSavesAnAnswerThatOutlivesTheLookup: a lookup whose
// deadline (the 5 s bound of a receiver) ends before GitHub answers leaves
// the request running; the save waits for it, so the answer or the failure
// backoff it starts reaches keys-cache.json and the next process does not
// ask again. A failure that wraps a deadline of the request itself is
// GitHub's answer and is saved too.
func TestSavingResolverSavesAnAnswerThatOutlivesTheLookup(t *testing.T) {
	_, pub := newTestSSHSigner(t)
	var answer keys.Set
	answer.Add(pub, keys.SourceGitHubSigning)
	for _, tt := range []struct {
		name    string
		err     error
		expired bool
		check   func(keys.EntrySnapshot) bool
	}{
		{"an answer after the deadline", nil, true, func(e keys.EntrySnapshot) bool {
			return !e.Fetched.IsZero() && len(e.Keys) == 1
		}},
		{"a failure after the deadline", errors.New("answered 503 Service Unavailable"), true, func(e keys.EntrySnapshot) bool {
			return !e.Failed.IsZero() && e.FailedFinal == ""
		}},
		{"a final failure after the deadline", fmt.Errorf("%w: answered 410 Gone", keys.ErrLookupFinal), true, func(e keys.EntrySnapshot) bool {
			return !e.Failed.IsZero() && e.FailedFinal != ""
		}},
		{"a request that timed out on its own", fmt.Errorf("github: %w", context.DeadlineExceeded), false, func(e keys.EntrySnapshot) bool {
			return !e.Failed.IsZero()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			src := &gatedKeys{gate: make(chan struct{}), in: make(chan struct{}, 1), set: answer, err: tt.err}
			cache := keys.NewCache(keys.CacheConfig{Source: src, ID: "src"})
			waiting := make(chan struct{}, 1)
			s := &savingResolver{cache: cache, dir: dir, waiting: func() { waiting <- struct{}{} }}
			ctx := context.Background()
			if tt.expired {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Unix(0, 0))
				defer cancel()
			}
			done := make(chan error, 1)
			go func() {
				_, err := s.Keys(ctx, "bob", "")
				done <- err
			}()
			select {
			case <-src.in:
			case <-time.After(10 * time.Second):
				t.Fatal("the lookup did not reach the source")
			}
			if tt.expired {
				select {
				case <-waiting:
				case <-time.After(10 * time.Second):
					t.Fatal("the save does not wait for the request that outlived the lookup")
				}
			}
			close(src.gate)
			select {
			case err := <-done:
				if tt.expired && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("lookup err = %v, want its own deadline", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the lookup did not return")
			}
			if e, ok := LoadKeyCache(dir)["src"]["bob"]; !ok || !tt.check(e) {
				t.Fatalf("keys-cache.json holds %+v (present %v), want the outcome of the request", e, ok)
			}
		})
	}
}
