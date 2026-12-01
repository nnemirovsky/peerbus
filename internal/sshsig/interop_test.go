package sshsig

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshKeygen returns the path of ssh-keygen or skips the test.
func sshKeygen(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("windows OpenSSH refuses key files in a temp dir")
	}
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on PATH")
	}
	return p
}

func run(t *testing.T, stdin []byte, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, errb.String())
		}
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("%s timed out", name)
	}
	return out.Bytes()
}

const (
	armorBegin = "-----BEGIN SSH SIGNATURE-----"
	armorEnd   = "-----END SSH SIGNATURE-----"
)

func armor(blob []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.WriteString(armorBegin + "\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	b.WriteString(enc + "\n" + armorEnd + "\n")
	return []byte(b.String())
}

func unarmor(t *testing.T, text []byte) []byte {
	t.Helper()
	var enc strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		line = strings.TrimSpace(line)
		if line == armorBegin || line == armorEnd {
			continue
		}
		enc.WriteString(line)
	}
	blob, err := base64.StdEncoding.DecodeString(enc.String())
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestInteropKeygenSignsPeerbusVerifies(t *testing.T) {
	kg := sshKeygen(t)
	for _, typ := range []string{"ed25519", "ecdsa", "rsa"} {
		t.Run(typ, func(t *testing.T) {
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			args := []string{"-q", "-t", typ, "-N", "", "-f", key}
			if typ == "rsa" {
				args = append(args, "-b", "2048")
			}
			run(t, nil, kg, args...)
			out := run(t, payload, kg, "-Y", "sign", "-n", Namespace, "-f", key)
			sig, err := Parse(unarmor(t, out))
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(payload); err != nil {
				t.Errorf("verify: %v", err)
			}
			pubText, err := os.ReadFile(key + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			pub, _, _, _, err := ssh.ParseAuthorizedKey(pubText)
			if err != nil {
				t.Fatal(err)
			}
			if Fingerprint(sig.Key) != Fingerprint(pub) {
				t.Errorf("fingerprint %s, want %s", Fingerprint(sig.Key), Fingerprint(pub))
			}
		})
	}
}

func TestInteropPeerbusSignsKeygenVerifies(t *testing.T) {
	kg := sshKeygen(t)
	for name, signer := range map[string]ssh.Signer{
		"ed25519": ed25519Signer(t),
		"rsa":     rsaSigner(t, 2048),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			blob, err := Sign(signer, payload)
			if err != nil {
				t.Fatal(err)
			}
			sigFile := filepath.Join(dir, "sig")
			if err := os.WriteFile(sigFile, armor(blob), 0o600); err != nil {
				t.Fatal(err)
			}
			allowed := filepath.Join(dir, "allowed")
			line := "alice " + string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
			if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			run(t, payload, kg, "-Y", "verify", "-f", allowed, "-I", "alice", "-n", Namespace, "-s", sigFile)

			// The wrong namespace must not verify.
			cmd := exec.Command(kg, "-Y", "verify", "-f", allowed, "-I", "alice", "-n", "git", "-s", sigFile)
			cmd.Stdin = bytes.NewReader(payload)
			if err := cmd.Run(); err == nil {
				t.Error("ssh-keygen verified a peerbus signature in the git namespace")
			}
		})
	}
}

// ssh-keygen and peerbus agree on a blob with bytes appended inside its
// signature string, after the signature: both refuse it, so a verifier built
// on OpenSSH and peerbus give such a record the same tier.
func TestInteropJunkAfterTheSignatureIsRefusedByBoth(t *testing.T) {
	kg := sshKeygen(t)
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	run(t, nil, kg, "-q", "-t", "ed25519", "-N", "", "-f", key)
	good := unarmor(t, run(t, payload, kg, "-Y", "sign", "-n", Namespace, "-f", key))
	sig, err := Parse(good)
	if err != nil {
		t.Fatal(err)
	}
	junk := assemble(sig.Key.Marshal(), Namespace, "", sig.HashAlg,
		withRest(t, ssh.Marshal(sig.signature), []byte{1, 2, 3, 4, 5}))
	if _, err := Parse(junk); !errors.Is(err, ErrMalformed) {
		t.Errorf("peerbus: error %v, want ErrMalformed", err)
	}

	pubText, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed")
	if err := os.WriteFile(allowed, append([]byte("alice "), pubText...), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(blob []byte) error {
		sigFile := filepath.Join(dir, "sig")
		if err := os.WriteFile(sigFile, armor(blob), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, kg, "-Y", "verify", "-f", allowed, "-I", "alice", "-n", Namespace, "-s", sigFile)
		cmd.Stdin = bytes.NewReader(payload)
		return cmd.Run()
	}
	if err := verify(good); err != nil {
		t.Fatalf("ssh-keygen refused the blob it made: %v", err)
	}
	if err := verify(junk); err == nil {
		t.Error("ssh-keygen verified the blob with junk after the signature")
	}
}
