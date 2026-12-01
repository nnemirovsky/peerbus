package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

func edSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sshSigner(t *testing.T, s ssh.Signer) SSHSigner {
	t.Helper()
	out, err := NewSSHSigner(s)
	if err != nil {
		t.Fatalf("NewSSHSigner: %v", err)
	}
	return out
}

// fakeKeys is a keys.Resolver with a fixed answer. It records what it was
// asked.
type fakeKeys struct {
	set   keys.Set
	err   error
	calls int
	login string
	want  string
	// block makes Keys wait for its context, or fail with errNotBounded when
	// the context does not end within unboundedAfter, so a test of a lookup
	// bound fails on its own deadline instead of hanging.
	block bool
}

// unboundedAfter is how long a blocking fakeKeys waits for its context.
const unboundedAfter = 5 * time.Second

var errNotBounded = errors.New("the lookup was not bounded")

func (f *fakeKeys) Keys(ctx context.Context, login, want string) (keys.Set, error) {
	f.calls++
	f.login, f.want = login, want
	if f.block {
		select {
		case <-ctx.Done():
			return keys.Set{}, ctx.Err()
		case <-time.After(unboundedAfter):
			return keys.Set{}, errNotBounded
		}
	}
	return f.set, f.err
}

func setOf(src keys.Source, ks ...ssh.PublicKey) keys.Set {
	var s keys.Set
	for _, k := range ks {
		s.Add(k, src)
	}
	return s
}

func TestSSHSignerSign(t *testing.T) {
	s := edSigner(t)
	sig, err := sshSigner(t, s).Sign([]byte("payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.Alg != wire.AlgSSHSig {
		t.Errorf("alg = %q, want %q", sig.Alg, wire.AlgSSHSig)
	}
	if err := wire.ValidSigValue(sig.Alg, sig.Value); err != nil {
		t.Errorf("value is not canonical: %v", err)
	}
	if got, want := sshSigner(t, s).Fingerprint(), ssh.FingerprintSHA256(s.PublicKey()); got != want {
		t.Errorf("Fingerprint = %q, want %q", got, want)
	}

	if _, err := NewSSHSigner(nil); err == nil {
		t.Error("NewSSHSigner(nil) succeeded")
	}
	var zero SSHSigner
	if _, err := zero.Sign([]byte("x")); err == nil {
		t.Error("the zero SSHSigner signed")
	}
	if zero.Fingerprint() != "" {
		t.Error("the zero SSHSigner has a fingerprint")
	}
}

// TestSSHSignerRefusesAKeyThatCannotSign: a key sshsig never signs with is
// refused when the signer is made, so a client stops at start instead of
// failing every send.
func TestSSHSignerRefusesAKeyThatCannotSign(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ed := edSigner(t)
	cert := &ssh.Certificate{Key: ed.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, edSigner(t)); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, ed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		signer ssh.Signer
		want   error
	}{
		{"rsa 1024", weak, sshsig.ErrRSASize},
		{"certificate", certSigner, sshsig.ErrCertificate},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewSSHSigner(tt.signer); !errors.Is(err, tt.want) || !errors.Is(err, sshsig.ErrUnsupported) {
				t.Fatalf("NewSSHSigner: err = %v, want %v", err, tt.want)
			}
		})
	}
}

func blobString(b *bytes.Buffer, s []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	b.Write(l[:])
	b.Write(s)
}

// blob assembles an sshsig blob from raw fields, so a test can make one that
// Sign never produces.
func blob(pub []byte, ns, hash string, sig []byte) string {
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	b.Write([]byte{0, 0, 0, 1})
	blobString(&b, pub)
	blobString(&b, []byte(ns))
	blobString(&b, nil)
	blobString(&b, []byte(hash))
	blobString(&b, sig)
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestClassifySSH(t *testing.T) {
	alice1 := edSigner(t)
	other := edSigner(t)
	fp := ssh.FingerprintSHA256(alice1.PublicKey())
	failed := errors.New("github is down")

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakKey, err := ssh.NewPublicKey(&weak.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fakeSig := ssh.Marshal(&ssh.Signature{Format: ssh.KeyAlgoRSASHA512, Blob: []byte{1}})

	signed := func(t *testing.T) wire.Message { return record(t, wire.KindTopic, topic, sshSigner(t, alice1)) }
	tests := []struct {
		name        string
		msg         func(t *testing.T) wire.Message
		keys        *fakeKeys
		noResolver  bool
		wantTier    Tier
		wantNote    string
		wantSource  string
		wantFP      bool
		wantUnchek  bool
		wantNoCalls bool
	}{
		{
			name: "pinned key", msg: signed, keys: &fakeKeys{set: setOf(keys.SourcePinned, alice1.PublicKey())},
			wantTier: TierSigned, wantNote: "ssh key pinned for alice", wantSource: "pinned", wantFP: true,
		},
		{
			name: "github signing key", msg: signed, keys: &fakeKeys{set: setOf(keys.SourceGitHubSigning, other.PublicKey(), alice1.PublicKey())},
			wantTier: TierSigned, wantNote: "ssh signing key on GitHub", wantSource: "github-signing", wantFP: true,
		},
		{
			name: "github authentication key", msg: signed, keys: &fakeKeys{set: setOf(keys.SourceGitHubAuth, alice1.PublicKey())},
			wantTier: TierSigned, wantNote: "ssh key on GitHub", wantSource: "github-auth", wantFP: true,
		},
		{
			name: "static key", msg: signed, keys: &fakeKeys{set: setOf(keys.SourceStatic, alice1.PublicKey())},
			wantTier: TierSigned, wantNote: "static configuration", wantSource: "static-config", wantFP: true,
		},
		{
			name: "lookup succeeded, key not among them", msg: signed, keys: &fakeKeys{set: setOf(keys.SourceGitHubSigning, other.PublicKey())},
			wantTier: TierAttested, wantNote: "ssh signature by a key not known for alice", wantFP: true,
		},
		{
			name: "lookup succeeded with an empty set", msg: signed, keys: &fakeKeys{},
			wantTier: TierAttested, wantNote: "ssh signature by a key not known for alice", wantFP: true,
		},
		{
			name: "no key source", msg: signed, keys: &fakeKeys{err: keys.ErrNoSource},
			wantTier: TierAttested, wantNote: "no key source for alice", wantFP: true,
		},
		{
			name: "no resolver at all", msg: signed, noResolver: true,
			wantTier: TierAttested, wantNote: "no key source for alice", wantFP: true, wantNoCalls: true,
		},
		{
			name: "lookup failed", msg: signed, keys: &fakeKeys{err: failed},
			wantTier: TierAttested, wantNote: "ssh signature not checked here: github is down", wantFP: true, wantUnchek: true,
		},
		{
			name: "lookup failed for good is final", msg: signed,
			keys:     &fakeKeys{err: fmt.Errorf("%w: github ssh_signing_keys of alice lists more than 100 keys", keys.ErrLookupFinal)},
			wantTier: TierAttested, wantNote: "asking again will not help", wantFP: true,
		},
		{
			name: "the signature does not verify", wantTier: TierInvalid, keys: &fakeKeys{set: setOf(keys.SourcePinned, alice1.PublicKey())},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Payload = strings.Replace(m.Payload, "parser", "parsed", 1)
				return m
			},
			wantNote: "signature check failed", wantNoCalls: true,
		},
		{
			name: "the signature is by another key but verifies, not the sender's", keys: &fakeKeys{set: setOf(keys.SourcePinned, alice1.PublicKey())},
			msg: func(t *testing.T) wire.Message {
				return record(t, wire.KindTopic, topic, sshSigner(t, other))
			},
			wantTier: TierAttested, wantNote: "not known for alice", wantFP: true,
		},
		{
			name: "malformed base64 value", keys: &fakeKeys{},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Sig.Value = "not base64 !!"
				return m
			},
			wantTier: TierInvalid, wantNote: "base64", wantNoCalls: true,
		},
		{
			name: "a line break in the value", keys: &fakeKeys{set: setOf(keys.SourcePinned, alice1.PublicKey())},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Sig.Value = m.Sig.Value[:20] + "\n" + m.Sig.Value[20:]
				return m
			},
			wantTier: TierInvalid, wantNote: "canonical", wantNoCalls: true,
		},
		{
			name: "a carriage return in the value", keys: &fakeKeys{set: setOf(keys.SourcePinned, alice1.PublicKey())},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Sig.Value += "\r"
				return m
			},
			wantTier: TierInvalid, wantNote: "canonical", wantNoCalls: true,
		},
		{
			name: "truncated blob", keys: &fakeKeys{},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				raw, _ := base64.StdEncoding.DecodeString(m.Sig.Value)
				m.Sig.Value = base64.StdEncoding.EncodeToString(raw[:len(raw)-7])
				return m
			},
			wantTier: TierInvalid, wantNote: "signature check failed", wantNoCalls: true,
		},
		{
			name: "another namespace", keys: &fakeKeys{},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Sig.Value = blob(alice1.PublicKey().Marshal(), "git", "sha512", fakeSig)
				return m
			},
			wantTier: TierInvalid, wantNote: "namespace", wantNoCalls: true,
		},
		{
			name: "unsupported key", keys: &fakeKeys{},
			msg: func(t *testing.T) wire.Message {
				m := signed(t)
				m.Sig.Value = blob(weakKey.Marshal(), sshsig.Namespace, "sha512", fakeSig)
				return m
			},
			wantTier: TierAttested, wantNote: NoteSSHUnsupported, wantNoCalls: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := SSHVerifier{Timeout: time.Second}
			if !tt.noResolver {
				v.Keys = tt.keys
			}
			got := Classify(tt.msg(t), bob, v)
			if got.Tier != tt.wantTier {
				t.Fatalf("tier = %q (note %q), want %q", got.Tier, got.Note, tt.wantTier)
			}
			if !strings.Contains(got.Note, tt.wantNote) {
				t.Errorf("note = %q, want it to contain %q", got.Note, tt.wantNote)
			}
			if got.KeySource != tt.wantSource {
				t.Errorf("KeySource = %q, want %q", got.KeySource, tt.wantSource)
			}
			switch {
			case !tt.wantFP:
				if got.KeyFP != "" {
					t.Errorf("KeyFP = %q, want none", got.KeyFP)
				}
			case tt.wantTier == TierSigned:
				if got.KeyFP != fp {
					t.Errorf("KeyFP = %q, want %q", got.KeyFP, fp)
				}
			case !strings.HasPrefix(got.KeyFP, "SHA256:"):
				t.Errorf("KeyFP = %q, want a fingerprint", got.KeyFP)
			}
			if got.Unchecked != tt.wantUnchek {
				t.Errorf("Unchecked = %v, want %v", got.Unchecked, tt.wantUnchek)
			}
			if got.SigAlg != wire.AlgSSHSig {
				t.Errorf("SigAlg = %q", got.SigAlg)
			}
			if tt.keys != nil && !tt.noResolver {
				if tt.wantNoCalls && tt.keys.calls != 0 {
					t.Errorf("the resolver was asked %d times, want 0", tt.keys.calls)
				}
				if !tt.wantNoCalls {
					if tt.keys.calls != 1 {
						t.Fatalf("the resolver was asked %d times, want 1", tt.keys.calls)
					}
					if tt.keys.login != "alice" {
						t.Errorf("login = %q, want alice", tt.keys.login)
					}
					if tt.keys.want == "" {
						t.Error("the resolver was not told which fingerprint to bind")
					}
				}
			}
		})
	}
}

func TestSSHVerifierLowercasesLogin(t *testing.T) {
	s := edSigner(t)
	f := &fakeKeys{set: setOf(keys.SourcePinned, s.PublicKey())}
	sig, err := sshSigner(t, s).Sign([]byte("p"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (SSHVerifier{Keys: f}).Verify(context.Background(), []byte("p"), sig, "Alice/laptop"); err != nil {
		t.Fatal(err)
	}
	if f.login != "alice" {
		t.Errorf("login = %q, want alice", f.login)
	}
}

func TestSSHVerifierTimeoutIsUnchecked(t *testing.T) {
	s := edSigner(t)
	f := &fakeKeys{block: true}
	msg := record(t, wire.KindTopic, topic, sshSigner(t, s))
	got := Classify(msg, bob, SSHVerifier{Keys: f, Timeout: 20 * time.Millisecond})
	if got.Tier != TierAttested || !got.Unchecked {
		t.Fatalf("tier %q unchecked %v (note %q), want attested and unchecked", got.Tier, got.Unchecked, got.Note)
	}
	if !strings.Contains(got.Note, "timed out") {
		t.Errorf("note = %q, want it to say the lookup timed out", got.Note)
	}
}

func TestSSHVerifierParentContextBoundsLookup(t *testing.T) {
	s := edSigner(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	msg := record(t, wire.KindTopic, topic, sshSigner(t, s))
	got := ClassifyContext(ctx, msg, bob, SSHVerifier{Keys: &fakeKeys{block: true}, Timeout: time.Minute})
	if got.Tier != TierAttested || !got.Unchecked {
		t.Fatalf("tier %q unchecked %v, want attested and unchecked", got.Tier, got.Unchecked)
	}
	if strings.Contains(got.Note, errNotBounded.Error()) {
		t.Errorf("note = %q: the parent context did not bound the lookup", got.Note)
	}
}

func TestSSHVerifierWrongAlg(t *testing.T) {
	_, err := SSHVerifier{}.Verify(context.Background(), []byte("p"), wire.Sig{Alg: wire.AlgHMAC, Value: "00"}, alice)
	if !errors.Is(err, ErrWrongAlg) {
		t.Fatalf("err = %v, want ErrWrongAlg", err)
	}
	if SSHVerifier.Alg(SSHVerifier{}) != wire.AlgSSHSig {
		t.Error("Alg is not sshsig")
	}
}

// TestHMACNextToSSHVerifier: both kinds of verifier sit side by side and each
// takes only its own algorithm.
func TestHMACNextToSSHVerifier(t *testing.T) {
	s := edSigner(t)
	f := &fakeKeys{set: setOf(keys.SourcePinned, s.PublicKey())}
	sv := SSHVerifier{Keys: f}
	hm := verifier(t, secret)

	hmacMsg := record(t, wire.KindTopic, topic, signer(t, secret))
	got := Classify(hmacMsg, bob, sv, hm)
	if got.Tier != TierSigned || got.KeyFP != "" || got.KeySource != "" {
		t.Fatalf("hmac: tier %q fp %q source %q", got.Tier, got.KeyFP, got.KeySource)
	}
	if f.calls != 0 {
		t.Errorf("the ssh verifier was asked about an hmac message %d times", f.calls)
	}

	sshMsg := record(t, wire.KindTopic, topic, sshSigner(t, s))
	if got := Classify(sshMsg, bob, hm, sv); got.Tier != TierSigned || got.KeySource != "pinned" {
		t.Fatalf("ssh: tier %q source %q (note %q)", got.Tier, got.KeySource, got.Note)
	}

	// An hmac message with only an ssh verifier is unchecked, as in plan 1.
	got = Classify(hmacMsg, bob, sv)
	if got.Tier != TierAttested || got.Note != NoteSigUnchecked || got.Unchecked {
		t.Fatalf("hmac with only an ssh verifier: %+v", got)
	}
}

// TestClassifyBindingRanking: a signed answer beats an unbound one, which
// beats a failure, and an unchecked answer outranks an unbound one.
func TestClassifyBindingRanking(t *testing.T) {
	msg := record(t, wire.KindTopic, topic, signer(t, secret))
	failing := &stubVerifier{alg: wire.AlgHMAC, err: errors.New("no")}
	unbound := &stubVerifier{alg: wire.AlgHMAC, binding: Binding{Unbound: true, Note: "unbound", KeyFP: "SHA256:a"}}
	unchecked := &stubVerifier{alg: wire.AlgHMAC, binding: Binding{Unchecked: true, Note: "unchecked"}}
	signedStub := &stubVerifier{alg: wire.AlgHMAC, binding: Binding{KeyFP: "SHA256:b", KeySource: "pinned", Note: "pinned"}}

	tests := []struct {
		name      string
		vs        []Verifier
		tier      Tier
		note      string
		unchecked bool
	}{
		{"signed after a failure", []Verifier{failing, signedStub}, TierSigned, "pinned", false},
		{"signed after unbound", []Verifier{unbound, signedStub}, TierSigned, "pinned", false},
		{"unbound beats failure", []Verifier{failing, unbound}, TierAttested, "unbound", false},
		{"unchecked beats unbound", []Verifier{unbound, unchecked}, TierAttested, "unchecked", true},
		{"unchecked first stays", []Verifier{unchecked, unbound}, TierAttested, "unchecked", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(msg, bob, tt.vs...)
			if got.Tier != tt.tier || got.Note != tt.note || got.Unchecked != tt.unchecked {
				t.Fatalf("got tier %q note %q unchecked %v", got.Tier, got.Note, got.Unchecked)
			}
		})
	}
}
