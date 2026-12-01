package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// allowPeers is the policy of the GitHub brokers of these tests: alice and
// bob are the senders, carol is the account that signs in meanwhile.
var allowPeers = identity.Policy{AllowedUsers: []string{"alice", "bob", "carol"}}

// newSSHSigner returns a fresh ed25519 signer.
func newSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return s
}

// sshSig signs payload the way a sender does.
func sshSig(t *testing.T, s ssh.Signer, payload string) *wire.Sig {
	t.Helper()
	blob, err := sshsig.Sign(s, []byte(payload))
	if err != nil {
		t.Fatalf("sshsig.Sign: %v", err)
	}
	return &wire.Sig{Alg: wire.AlgSSHSig, Value: base64.StdEncoding.EncodeToString(blob)}
}

// sshsigBlob assembles a blob from raw fields, so a test can make one that
// sshsig.Sign never produces.
func sshsigBlob(pub []byte, namespace string, sig *ssh.Signature) *wire.Sig {
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], 1)
	b.Write(v[:])
	for _, field := range [][]byte{pub, []byte(namespace), nil, []byte("sha512"), ssh.Marshal(sig)} {
		binary.BigEndian.PutUint32(v[:], uint32(len(field)))
		b.Write(v[:])
		b.Write(field)
	}
	return &wire.Sig{Alg: wire.AlgSSHSig, Value: base64.StdEncoding.EncodeToString(b.Bytes())}
}

// keyLine is the authorized_keys line of a signer's key.
func keyLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

// alicePayload is a payload from alice/laptop to the topic of the tests.
func alicePayload(t *testing.T, text string) string {
	t.Helper()
	return payloadText(t, wire.Payload{From: "alice/laptop", To: topicName, Kind: wire.KindTopic, Body: textBody(text)})
}

// storedCheck returns the sig_check and key_fp of a stored message.
func (tb *testBroker) storedCheck(t *testing.T, id string) (check, fp string) {
	t.Helper()
	row := tb.storedMessage(t, id)
	return row.SigCheck, row.KeyFP
}

// resolverFunc is a keys.Resolver of a test.
type resolverFunc func(ctx context.Context, login, want string) (keys.Set, error)

func (f resolverFunc) Keys(ctx context.Context, login, want string) (keys.Set, error) {
	return f(ctx, login, want)
}

// WouldFetch says every lookup asks the source.
func (resolverFunc) WouldFetch(string, string) bool { return true }

// setOf is a key set with one key from one source.
func setOf(src keys.Source, ks ...ssh.PublicKey) keys.Set {
	var set keys.Set
	for _, k := range ks {
		set.Add(k, src)
	}
	return set
}

// TestSend_SSHSignatureChecks sends sshsig signatures and checks what the
// broker stores for each: the verdict and the fingerprint of the key.
func TestSend_SSHSignatureChecks(t *testing.T) {
	alice, bob := newSSHSigner(t), newSSHSigner(t)
	fp := func(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

	tests := []struct {
		name  string
		setup func(tb *testBroker)
		// signer makes the signature of payload.
		signer    func(t *testing.T, payload string) *wire.Sig
		wantCheck string
		wantFP    string
	}{
		{
			name:      "a GitHub signing key",
			setup:     func(tb *testBroker) { tb.gh.AddSigningKey("alice", alice.PublicKey()) },
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckVerified, wantFP: fp(alice),
		},
		{
			name:      "a GitHub authentication key when there is no signing key",
			setup:     func(tb *testBroker) { tb.gh.AddAuthKey("alice", alice.PublicKey()) },
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckVerified, wantFP: fp(alice),
		},
		{
			name:      "a key that is not one of the account's",
			setup:     func(tb *testBroker) { tb.gh.AddSigningKey("alice", bob.PublicKey()) },
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckUnknownKey, wantFP: fp(alice),
		},
		{
			name: "a key of the account that is only an authentication key while a signing key exists",
			setup: func(tb *testBroker) {
				tb.gh.AddSigningKey("alice", bob.PublicKey())
				tb.gh.AddAuthKey("alice", alice.PublicKey())
			},
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckUnknownKey, wantFP: fp(alice),
		},
		{
			name:      "a lookup that fails",
			setup:     func(tb *testBroker) { tb.gh.FailNextAt("/users/alice/", http.StatusInternalServerError) },
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckUnverified, wantFP: fp(alice),
		},
		{
			name:      "a lookup that fails for good",
			setup:     func(tb *testBroker) { tb.gh.FailNextAt("/users/alice/", http.StatusUnauthorized) },
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, alice, p) },
			wantCheck: wire.SigCheckUnknownKey, wantFP: fp(alice),
		},
		{
			name: "the login of the caller and not the one of a key that is bob's",
			setup: func(tb *testBroker) {
				tb.gh.AddSigningKey("bob", bob.PublicKey())
			},
			signer:    func(t *testing.T, p string) *wire.Sig { return sshSig(t, bob, p) },
			wantCheck: wire.SigCheckUnknownKey, wantFP: fp(bob),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withGitHub(allowPeers))
			tb.gh.AddUser("alice", 1001)
			tb.gh.AddUser("bob", 1002)
			token := tb.login(t, "alice")
			decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token,
				wire.SessionEnsureRequest{Session: "laptop"}))
			tt.setup(tb)

			payload := alicePayload(t, tt.name)
			sig := tt.signer(t, payload)
			sent := decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, token,
				wire.SendRequest{Session: "laptop", Payload: payload, Sig: sig}))
			check, gotFP := tb.storedCheck(t, sent.ID)
			if check != tt.wantCheck || gotFP != tt.wantFP {
				t.Errorf("stored sig_check = %q, key_fp = %q, want %q, %q", check, gotFP, tt.wantCheck, tt.wantFP)
			}
			rec := decodeReply[wire.Message](t, tb.post(t, wire.PathMessageGet, token, wire.MessageGetRequest{ID: sent.ID}))
			if rec.Attestation.SigCheck != tt.wantCheck || rec.Attestation.KeyFP != tt.wantFP {
				t.Errorf("attestation = %+v, want %q, %q", rec.Attestation, tt.wantCheck, tt.wantFP)
			}
			wantAudit := `"sig_alg":"sshsig","sig_check":"` + tt.wantCheck + `","key_fp":"` + tt.wantFP + `"`
			posts := tb.posts(t)
			if len(posts) != 1 || !strings.Contains(posts[0], wantAudit) {
				t.Errorf("post events = %v, want one with %s", posts, wantAudit)
			}
		})
	}
}

// TestSend_SSHStaticKey: a static broker verifies against its configured
// keys.
func TestSend_SSHStaticKey(t *testing.T) {
	alice, other := newSSHSigner(t), newSSHSigner(t)
	tb := twoPeers(t, withConfig(func(c *Config) { c.StaticKeys = "alice=" + keyLine(alice) }))

	payload := alicePayload(t, "static")
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, alice, payload)))
	if check, fp := tb.storedCheck(t, sent.ID); check != wire.SigCheckVerified || fp != ssh.FingerprintSHA256(alice.PublicKey()) {
		t.Errorf("sig_check = %q, key_fp = %q, want verified", check, fp)
	}

	payload = alicePayload(t, "another key")
	sent = decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, other, payload)))
	if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckUnknownKey {
		t.Errorf("sig_check = %q, want unknown_key", check)
	}
}

// TestSend_SSHBinding: the keys are those of the login of the caller. A
// payload that names another login as the sender is refused before anything
// is stored, and a signature by a key of that other login does not verify.
func TestSend_SSHBinding(t *testing.T) {
	bob := newSSHSigner(t)
	tb := twoPeers(t, withConfig(func(c *Config) { c.StaticKeys = "bob=" + keyLine(bob) }))

	payload := alicePayload(t, "signed by bob's key")
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, bob, payload)))
	if check, _ := tb.storedCheck(t, sent.ID); check != wire.SigCheckUnknownKey {
		t.Errorf("sig_check = %q, want unknown_key: bob's key does not speak for alice", check)
	}

	forged := payloadText(t, wire.Payload{From: "bob/desk", To: topicName, Kind: wire.KindTopic, Body: textBody("forged")})
	wantError(t, tb.sendPayload(t, "alice", "laptop", forged, sshSig(t, bob, forged)), wire.CodeSenderMismatch)
	if posts := tb.posts(t); len(posts) != 1 {
		t.Errorf("post events = %v, want only the first", posts)
	}
}

// TestSend_SSHRefusals: a signature that is malformed, does not verify or
// uses a key the broker does not take is refused, and nothing is stored.
func TestSend_SSHRefusals(t *testing.T) {
	alice := newSSHSigner(t)
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsa1024)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	rsaSig, err := rsaSigner.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("x"), ssh.KeyAlgoRSASHA512)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ca := newSSHSigner(t)
	cert := &ssh.Certificate{Key: alice.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	edSig, err := alice.Sign(rand.Reader, []byte("x"))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	payload := alicePayload(t, "refused")
	good := sshSig(t, alice, payload)
	tests := []struct {
		name string
		sig  *wire.Sig
		code string
	}{
		{"math that fails", sshSig(t, alice, alicePayload(t, "another payload")), wire.CodeInvalidSignature},
		{"a wrong namespace", sshsigBlob(alice.PublicKey().Marshal(), "git", edSig), wire.CodeInvalidSignature},
		{"a blob that is cut short", &wire.Sig{Alg: wire.AlgSSHSig, Value: good.Value[:40]}, wire.CodeInvalidSignature},
		{"a certificate", sshsigBlob(cert.Marshal(), sshsig.Namespace, edSig), wire.CodeUnsupportedSig},
		{"an rsa key of 1024 bits", sshsigBlob(rsaSigner.PublicKey().Marshal(), sshsig.Namespace, rsaSig), wire.CodeUnsupportedSig},
		{"a value that is not base64", &wire.Sig{Alg: wire.AlgSSHSig, Value: "not base64!"}, wire.CodeBadRequest},
		{"a value with a line break in it", &wire.Sig{Alg: wire.AlgSSHSig, Value: good.Value[:20] + "\n" + good.Value[20:]}, wire.CodeBadRequest},
		{"an algorithm the broker does not take", &wire.Sig{Alg: "ssh-ed25519", Value: good.Value}, wire.CodeUnsupportedSig},
	}
	tb := twoPeers(t, withConfig(func(c *Config) { c.StaticKeys = "alice=" + keyLine(alice) }))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantError(t, tb.sendPayload(t, "alice", "laptop", payload, tt.sig), tt.code)
		})
	}
	if posts := tb.posts(t); len(posts) != 0 {
		t.Errorf("post events = %v, want none", posts)
	}
	if head := tb.head(t, topicLog(topicName)); head != 0 {
		t.Errorf("head = %d, want 0", head)
	}
	if spent := tb.tokensSpent(); spent != 0 {
		t.Errorf("the refused sends cost %v tokens of the rate limit, want none", spent)
	}
	decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, good))
}

// TestSend_SSHRetry: a retry with the same signature is the original; the
// same payload with another signature, an HMAC or none is an id conflict.
func TestSend_SSHRetry(t *testing.T) {
	alice, other := newSSHSigner(t), newSSHSigner(t)
	tb := twoPeers(t, withConfig(func(c *Config) {
		c.StaticKeys = "alice=" + keyLine(alice) + ";alice=" + keyLine(other)
	}))
	payload := alicePayload(t, "once")
	sig := sshSig(t, alice, payload)

	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig))
	if again := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sig)); again != sent {
		t.Errorf("retry = %+v, want %+v", again, sent)
	}
	wantError(t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, other, payload)), wire.CodeIDConflict)
	wantError(t, tb.sendPayload(t, "alice", "laptop", payload, sign(t, payload)), wire.CodeIDConflict)
	wantError(t, tb.sendPayload(t, "alice", "laptop", payload, nil), wire.CodeIDConflict)
	if posts := tb.posts(t); len(posts) != 1 {
		t.Errorf("post events = %v, want one", posts)
	}
	if head := tb.head(t, topicLog(topicName)); head != 1 {
		t.Errorf("head = %d, want 1", head)
	}

	// The other way round: a stored unsigned message is not a retry of a
	// signed one.
	plain := alicePayload(t, "unsigned first")
	decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", plain, nil))
	wantError(t, tb.sendPayload(t, "alice", "laptop", plain, sshSig(t, alice, plain)), wire.CodeIDConflict)
}

// TestSend_SSHKeyAddedAfterACachedLookup: a key added on GitHub after the
// broker cached the account's keys verifies once the cached entry is a
// minute old, and is "not known" before that.
func TestSend_SSHKeyAddedAfterACachedLookup(t *testing.T) {
	first, second := newSSHSigner(t), newSSHSigner(t)
	tb := newTestBroker(t, withGitHub(allowPeers))
	tb.gh.AddUser("alice", 1001)
	token := tb.login(t, "alice")
	decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token, wire.SessionEnsureRequest{Session: "laptop"}))
	tb.gh.AddSigningKey("alice", first.PublicKey())

	send := func(s ssh.Signer, text string) string {
		payload := alicePayload(t, text)
		sent := decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, token,
			wire.SendRequest{Session: "laptop", Payload: payload, Sig: sshSig(t, s, payload)}))
		check, _ := tb.storedCheck(t, sent.ID)
		return check
	}
	if check := send(first, "first"); check != wire.SigCheckVerified {
		t.Fatalf("the first key: sig_check = %q, want verified", check)
	}
	tb.gh.AddSigningKey("alice", second.PublicKey())
	if check := send(second, "too soon"); check != wire.SigCheckUnknownKey {
		t.Errorf("a key added seconds after the lookup: sig_check = %q, want unknown_key", check)
	}
	tb.clock.Advance(2 * time.Minute)
	if check := send(second, "later"); check != wire.SigCheckVerified {
		t.Errorf("the key after the refresh: sig_check = %q, want verified", check)
	}
}

// TestSend_SSHLookupTimeout: a lookup that does not answer in time leaves
// the post unverified, and the post goes through.
func TestSend_SSHLookupTimeout(t *testing.T) {
	alice := newSSHSigner(t)
	stuck := resolverFunc(func(ctx context.Context, _, _ string) (keys.Set, error) {
		<-ctx.Done()
		return keys.Set{}, ctx.Err()
	})
	tb := twoPeers(t, withOption(WithKeyResolver(stuck)),
		withConfig(func(c *Config) { c.keyTimeout = 20 * time.Millisecond }))
	payload := alicePayload(t, "slow keys")
	sent := decodeReply[wire.SendReply](t, tb.sendPayload(t, "alice", "laptop", payload, sshSig(t, alice, payload)))
	if check, fp := tb.storedCheck(t, sent.ID); check != wire.SigCheckUnverified || fp != ssh.FingerprintSHA256(alice.PublicKey()) {
		t.Errorf("sig_check = %q, key_fp = %q, want unverified with the key", check, fp)
	}
}

// TestSend_SlowKeyLookupHoldsNothing: while the keys of one send are being
// fetched, a hand-over of a login (admit) and the requests of other callers
// go through. The lookup runs before the hold of the caller, because a
// writer that waits for the hold stops every request that comes after it.
func TestSend_SlowKeyLookupHoldsNothing(t *testing.T) {
	alice := newSSHSigner(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	slow := resolverFunc(func(ctx context.Context, _, _ string) (keys.Set, error) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
			return setOf(keys.SourceGitHubSigning, alice.PublicKey()), nil
		case <-ctx.Done():
			return keys.Set{}, ctx.Err()
		}
	})
	tb := newTestBroker(t, withGitHub(allowPeers), withOption(WithKeyResolver(slow)))
	tb.gh.AddUser("alice", 1001)
	tb.gh.AddUser("bob", 1002)
	tb.gh.AddUser("carol", 1003)
	aliceToken, bobToken := tb.login(t, "alice"), tb.login(t, "bob")
	for _, s := range []struct{ token, name string }{{aliceToken, "laptop"}, {bobToken, "desk"}} {
		decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, s.token, wire.SessionEnsureRequest{Session: s.name}))
	}

	payload := alicePayload(t, "waiting for the keys")
	body, err := json.Marshal(wire.SendRequest{Session: "laptop", Payload: payload, Sig: sshSig(t, alice, payload)})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	type outcome struct {
		status int
		body   []byte
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, tb.srv.URL+wire.PathSend, bytes.NewReader(body))
		if err != nil {
			done <- outcome{err: err}
			return
		}
		req.Header.Set("Content-Type", wire.ContentTypeJSON)
		req.Header.Set("Authorization", wire.AuthScheme+" "+aliceToken)
		resp, err := tb.streams.Do(req)
		if err != nil {
			done <- outcome{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		done <- outcome{status: resp.StatusCode, body: raw, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(requestTimeout):
		t.Fatal("the send never asked for the keys")
	}

	// The lookup is under way. Another caller's send is served, and so is a
	// sign-in that hands a login to an account (admit takes the writer lock).
	decodeReply[wire.SendReply](t, tb.post(t, wire.PathSend, bobToken, wire.SendRequest{
		Session: "desk", Message: &wire.SendMessage{Kind: wire.KindTopic, To: topicName, Body: textBody("not delayed")},
	}))
	if token := tb.login(t, "carol"); token == "" {
		t.Fatal("carol got no token")
	}
	select {
	case got := <-done:
		t.Fatalf("the send was answered before the keys: %+v", got)
	default:
	}

	close(release)
	select {
	case got := <-done:
		if got.err != nil || got.status != http.StatusOK {
			t.Fatalf("send: status %d, err %v, body %s", got.status, got.err, got.body)
		}
	case <-time.After(requestTimeout):
		t.Fatal("the send was not answered after the keys came")
	}
	posts := tb.posts(t)
	if len(posts) != 2 || !strings.Contains(posts[1], `"sig_check":"verified"`) {
		t.Errorf("post events = %v, want bob's and then alice's verified post", posts)
	}
}

// TestSend_KeySourceRefusal: a 401 from GitHub is about the broker's own
// token when it sends one, which the operator can fix: the post is stored
// unverified (keys_unavailable under require-signed), not unknown_key, and
// the operator hears of it at warn level. Without a token the same answer is
// final: unknown_key, and a warning that says so.
func TestSend_KeySourceRefusal(t *testing.T) {
	alice := newSSHSigner(t)
	tests := []struct {
		name      string
		token     string
		require   bool
		wantCheck string
		wantCode  string
		wantLog   string
	}{
		{"with a token", "ghp_expired", false, wire.SigCheckUnverified, "", "refused the broker's token"},
		{"with a token under require-signed", "ghp_expired", true, "", wire.CodeKeysUnavailable, "refused the broker's token"},
		{"without a token", "", false, wire.SigCheckUnknownKey, "", "failed for good"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tb := newTestBroker(t, withGitHub(allowPeers), withConfig(func(c *Config) {
				c.GitHubOrgToken = tt.token
				c.RequireSigned = tt.require
			}))
			tb.gh.AddUser("alice", 1001)
			tb.gh.AddSigningKey("alice", alice.PublicKey())
			token := tb.login(t, "alice")
			decodeReply[wire.SessionEnsureReply](t, tb.post(t, wire.PathSessionEnsure, token,
				wire.SessionEnsureRequest{Session: "laptop"}))
			tb.gh.FailNextAt("/users/alice/", http.StatusUnauthorized)

			payload := alicePayload(t, tt.name)
			r := tb.post(t, wire.PathSend, token, wire.SendRequest{Session: "laptop", Payload: payload, Sig: sshSig(t, alice, payload)})
			if tt.wantCode != "" {
				wantError(t, r, tt.wantCode)
			} else {
				sent := decodeReply[wire.SendReply](t, r)
				if check, _ := tb.storedCheck(t, sent.ID); check != tt.wantCheck {
					t.Errorf("sig_check = %q, want %q", check, tt.wantCheck)
				}
			}
			var warned bool
			for _, line := range strings.Split(tb.log.String(), "\n") {
				if strings.Contains(line, "level=WARN") && strings.Contains(line, tt.wantLog) && strings.Contains(line, "401") {
					warned = true
				}
			}
			if !warned {
				t.Errorf("no warning containing %q and the status in the log:\n%s", tt.wantLog, tb.log.String())
			}
		})
	}
}
