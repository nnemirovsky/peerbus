package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func skipWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("ssh-agent on a unix socket is not tested on windows")
	}
}

// agentServer serves an in-process agent on a unix socket.
type agentServer struct {
	path string
	ring agent.Agent

	mu    sync.Mutex
	ln    net.Listener
	conns []net.Conn
	wg    sync.WaitGroup
}

// newAgentServer starts an agent on a short socket path (macOS limits it to
// 104 bytes, which t.TempDir paths exceed).
func newAgentServer(t *testing.T) *agentServer {
	t.Helper()
	skipWindows(t)
	dir, err := os.MkdirTemp("", "pb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &agentServer{path: filepath.Join(dir, "a.sock"), ring: agent.NewKeyring()}
	s.start(t)
	t.Cleanup(s.stop)
	return s
}

func (s *agentServer) start(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { _ = c.Close() }()
				_ = agent.ServeAgent(s.ring, c)
			}()
		}
	}()
}

// stop closes the listener and every open connection.
func (s *agentServer) stop() {
	s.mu.Lock()
	ln, conns := s.ln, s.conns
	s.ln, s.conns = nil, nil
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
}

// restart drops every connection and serves the same keys again.
func (s *agentServer) restart(t *testing.T) {
	t.Helper()
	s.stop()
	_ = os.Remove(s.path)
	s.start(t)
}

func sockEnv(path string) func(string) string {
	return func(k string) string {
		if k == "SSH_AUTH_SOCK" {
			return path
		}
		return ""
	}
}

func noEnv(string) string { return "" }

type keyFile struct {
	raw  any
	priv string
	pub  string
	fp   string
}

// writeKey writes a private key (encrypted with a passphrase when pass is
// not empty) and its .pub file under dir.
func writeKey(t *testing.T, dir, name string, raw any, pass string) keyFile {
	t.Helper()
	var block *pem.Block
	var err error
	if pass == "" {
		block, err = ssh.MarshalPrivateKey(raw, "test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(raw, "test", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	kf := keyFile{raw: raw, priv: filepath.Join(dir, name), fp: sshsig.Fingerprint(signer.PublicKey())}
	if err := os.WriteFile(kf.priv, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	kf.pub = kf.priv + ".pub"
	if err := os.WriteFile(kf.pub, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	return kf
}

func newEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func addToAgent(t *testing.T, s *agentServer, raw any) {
	t.Helper()
	if err := s.ring.Add(agent.AddedKey{PrivateKey: raw}); err != nil {
		t.Fatal(err)
	}
}

// checkSigns signs a payload with signer and verifies the blob.
func checkSigns(t *testing.T, signer ssh.Signer) {
	t.Helper()
	payload := []byte(`{"v":2,"id":"m1","from":"alice/a"}`)
	blob, err := sshsig.Sign(signer, payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	parsed, err := sshsig.Parse(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(payload); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got, want := sshsig.Fingerprint(parsed.Key), sshsig.Fingerprint(signer.PublicKey()); got != want {
		t.Fatalf("blob key %s, want %s", got, want)
	}
}

func TestLoadSSHSignerKeyFile(t *testing.T) {
	kf := writeKey(t, t.TempDir(), "id", newEd25519(t), "")
	signer, src, err := LoadSSHSigner(kf.priv, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if src.Kind != SourceFile || src.Path != kf.priv {
		t.Fatalf("source = %+v", src)
	}
	if got := sshsig.Fingerprint(signer.PublicKey()); got != kf.fp {
		t.Fatalf("fingerprint %s, want %s", got, kf.fp)
	}
	checkSigns(t, signer)
}

func TestLoadSSHSignerAgentByEachSelector(t *testing.T) {
	srv := newAgentServer(t)
	raw := newEd25519(t)
	dir := t.TempDir()
	plain := writeKey(t, dir, "plain", raw, "")
	addToAgent(t, srv, raw)

	cases := []struct{ name, selector string }{
		{"private key file", plain.priv},
		{"public key file", plain.pub},
		{"fingerprint", plain.fp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			signer, src, err := LoadSSHSigner(c.selector, sockEnv(srv.path))
			if err != nil {
				t.Fatal(err)
			}
			if src.Kind != SourceAgent || src.Path != srv.path {
				t.Fatalf("source = %+v, want the agent", src)
			}
			checkSigns(t, signer)
		})
	}
}

func TestLoadSSHSignerEncryptedFileHeldByAgent(t *testing.T) {
	srv := newAgentServer(t)
	raw := newEd25519(t)
	enc := writeKey(t, t.TempDir(), "enc", raw, "correct horse")
	addToAgent(t, srv, raw)

	signer, src, err := LoadSSHSigner(enc.priv, sockEnv(srv.path))
	if err != nil {
		t.Fatal(err)
	}
	if src.Kind != SourceAgent {
		t.Fatalf("source = %+v", src)
	}
	checkSigns(t, signer)
}

func TestLoadSSHSignerEncryptedFileNotHeld(t *testing.T) {
	srv := newAgentServer(t)
	enc := writeKey(t, t.TempDir(), "enc", newEd25519(t), "correct horse")

	for name, env := range map[string]func(string) string{
		"agent without the key": sockEnv(srv.path),
		"no agent":              noEnv,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := LoadSSHSigner(enc.priv, env)
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), "ssh-add "+enc.priv) {
				t.Fatalf("error lacks the ssh-add hint: %v", err)
			}
		})
	}
}

func TestLoadSSHSignerSelectorNotHeld(t *testing.T) {
	srv := newAgentServer(t)
	held := newEd25519(t)
	addToAgent(t, srv, held)
	other := writeKey(t, t.TempDir(), "other", newEd25519(t), "")

	cases := []struct{ name, selector string }{
		{"public key path", other.pub},
		{"fingerprint", other.fp},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := LoadSSHSigner(c.selector, sockEnv(srv.path))
			if err == nil || !errors.Is(err, errKeyNotHeld) {
				t.Fatalf("err = %v, want the agent not holding the key", err)
			}
		})
		t.Run(c.name+" without an agent", func(t *testing.T) {
			_, _, err := LoadSSHSigner(c.selector, noEnv)
			if err == nil || !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
				t.Fatalf("err = %v, want a SSH_AUTH_SOCK error", err)
			}
		})
	}
}

func TestLoadSSHSignerBadSelector(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, sel := range map[string]string{
		"empty":   "",
		"missing": filepath.Join(dir, "none"),
		"junk":    junk,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := LoadSSHSigner(sel, noEnv); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

// TestLoadSSHSignerNeverRepeatsASelectorThatIsNoKeyFile: a setting that holds
// the private key itself (or anything that is neither a fingerprint nor an
// existing file) is refused with a fixed error that repeats none of it, and
// is not shown by ShownSSHKeySelector.
func TestLoadSSHSignerNeverRepeatsASelectorThatIsNoKeyFile(t *testing.T) {
	block, err := ssh.MarshalPrivateKey(newEd25519(t), "")
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(block))
	body := strings.Split(pemText, "\n")[1]
	kf := writeKey(t, t.TempDir(), "id", newEd25519(t), "")
	for name, sel := range map[string]string{
		"pem text":                  pemText,
		"pem text without newlines": strings.ReplaceAll(pemText, "\n", " "),
		"base64 body only":          body,
		"fingerprint prefix":        "SHA256:" + body,
		"fingerprint with newline":  kf.fp[:20] + "\n" + kf.fp[20:],
		"missing path":              filepath.Join(t.TempDir(), body[:16]),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := LoadSSHSigner(sel, noEnv)
			if !errors.Is(err, ErrSSHKeySelector) {
				t.Fatalf("err = %v, want ErrSSHKeySelector", err)
			}
			if strings.Contains(err.Error(), body[:16]) {
				t.Fatalf("the error repeats the setting: %v", err)
			}
			if shown := ShownSSHKeySelector(sel); shown != HiddenSSHKeySelector {
				t.Fatalf("ShownSSHKeySelector = %q, want it hidden", shown)
			}
		})
	}
	for _, sel := range []string{kf.priv, kf.pub, kf.fp} {
		if shown := ShownSSHKeySelector(sel); shown != sel {
			t.Errorf("ShownSSHKeySelector(%q) = %q, want it shown", sel, shown)
		}
	}
}

func TestLoadSSHSignerReconnectsAfterAgentRestart(t *testing.T) {
	srv := newAgentServer(t)
	raw := newEd25519(t)
	addToAgent(t, srv, raw)
	fp := writeKey(t, t.TempDir(), "k", raw, "").fp

	signer, _, err := LoadSSHSigner(fp, sockEnv(srv.path))
	if err != nil {
		t.Fatal(err)
	}
	checkSigns(t, signer)

	srv.restart(t)
	checkSigns(t, signer)

	// An agent that no longer holds the key makes the sign fail.
	if err := srv.ring.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	srv.restart(t)
	if _, err := sshsig.Sign(signer, []byte("x")); err == nil {
		t.Fatal("want an error when the restarted agent lost the key")
	}
}

func TestLoadSSHSignerRSASignsSHA512(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	kf := writeKey(t, dir, "rsa", rsaKey, "")

	check := func(t *testing.T, signer ssh.Signer) {
		t.Helper()
		rec := &algRecorder{AlgorithmSigner: signer.(ssh.AlgorithmSigner)}
		blob, err := sshsig.Sign(rec, []byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		if rec.alg != ssh.KeyAlgoRSASHA512 {
			t.Fatalf("signed with %q, want %q", rec.alg, ssh.KeyAlgoRSASHA512)
		}
		parsed, err := sshsig.Parse(blob)
		if err != nil {
			t.Fatal(err)
		}
		if err := parsed.Verify([]byte("payload")); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("file", func(t *testing.T) {
		signer, _, err := LoadSSHSigner(kf.priv, noEnv)
		if err != nil {
			t.Fatal(err)
		}
		check(t, signer)
	})
	t.Run("agent", func(t *testing.T) {
		srv := newAgentServer(t)
		addToAgent(t, srv, rsaKey)
		signer, src, err := LoadSSHSigner(kf.fp, sockEnv(srv.path))
		if err != nil {
			t.Fatal(err)
		}
		if src.Kind != SourceAgent {
			t.Fatalf("source = %+v", src)
		}
		check(t, signer)
	})
}

// algRecorder remembers the algorithm it was asked to sign with.
type algRecorder struct {
	ssh.AlgorithmSigner
	alg string
}

func (r *algRecorder) SignWithAlgorithm(rd io.Reader, data []byte, alg string) (*ssh.Signature, error) {
	r.alg = alg
	return r.AlgorithmSigner.SignWithAlgorithm(rd, data, alg)
}

func TestSourceString(t *testing.T) {
	if got := (Source{Kind: SourceAgent}).String(); got != "ssh-agent" {
		t.Fatalf("agent: %q", got)
	}
	if got := (Source{Kind: SourceFile, Path: "/k"}).String(); got != "key file /k" {
		t.Fatalf("file: %q", got)
	}
}
