package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

var payload = []byte(`{"v":2,"id":"m1","from":"alice/a","body":"hi"}`)

func ed25519Signer(t *testing.T) ssh.Signer {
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

func ecdsaSigner(t *testing.T, curve elliptic.Curve) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rsaSigner(t *testing.T, bits int) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// assemble builds a blob from raw fields, so a test can make one that Sign
// would never produce.
func assemble(pub []byte, ns, reserved, hash string, sig []byte) []byte {
	var b bytes.Buffer
	b.WriteString(magic)
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], version)
	b.Write(v[:])
	writeString(&b, pub)
	writeString(&b, []byte(ns))
	writeString(&b, []byte(reserved))
	writeString(&b, []byte(hash))
	writeString(&b, sig)
	return b.Bytes()
}

// signWith signs the sshsig data of payload under hash, with an algorithm.
func signWith(t *testing.T, s ssh.Signer, hash, algo string) []byte {
	t.Helper()
	data, err := signedData(hash, payload)
	if err != nil {
		t.Fatal(err)
	}
	var sig *ssh.Signature
	if algo != "" {
		sig, err = s.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, algo)
	} else {
		sig, err = s.Sign(rand.Reader, data)
	}
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(sig)
}

func TestSignParseVerify(t *testing.T) {
	tests := []struct {
		name   string
		signer ssh.Signer
	}{
		{"ed25519", ed25519Signer(t)},
		{"ecdsa-256", ecdsaSigner(t, elliptic.P256())},
		{"ecdsa-384", ecdsaSigner(t, elliptic.P384())},
		{"ecdsa-521", ecdsaSigner(t, elliptic.P521())},
		{"rsa-2048", rsaSigner(t, 2048)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blob, err := Sign(tt.signer, payload)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := Parse(blob)
			if err != nil {
				t.Fatal(err)
			}
			if Fingerprint(sig.Key) != Fingerprint(tt.signer.PublicKey()) {
				t.Errorf("fingerprint %s, want %s", Fingerprint(sig.Key), Fingerprint(tt.signer.PublicKey()))
			}
			if sig.HashAlg != "sha512" {
				t.Errorf("hash %q, want sha512", sig.HashAlg)
			}
			if err := sig.Verify(payload); err != nil {
				t.Errorf("verify: %v", err)
			}
			tampered := append([]byte(nil), payload...)
			tampered[len(tampered)-3] ^= 1
			if err := sig.Verify(tampered); !errors.Is(err, ErrVerify) || !errors.Is(err, ErrInvalid) {
				t.Errorf("tampered payload: %v, want ErrVerify", err)
			}
		})
	}
}

func TestFingerprintFormat(t *testing.T) {
	fp := Fingerprint(ed25519Signer(t).PublicKey())
	if !strings.HasPrefix(fp, "SHA256:") || strings.HasSuffix(fp, "=") {
		t.Errorf("fingerprint %q is not SHA256:<unpadded base64>", fp)
	}
}

func TestRSAVariants(t *testing.T) {
	s := rsaSigner(t, 2048)
	for _, algo := range []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512} {
		t.Run(algo, func(t *testing.T) {
			blob := assemble(s.PublicKey().Marshal(), Namespace, "", "sha512", signWith(t, s, "sha512", algo))
			sig, err := Parse(blob)
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(payload); err != nil {
				t.Errorf("verify: %v", err)
			}
		})
	}
}

func TestSHA256Accepted(t *testing.T) {
	s := ed25519Signer(t)
	blob := assemble(s.PublicKey().Marshal(), Namespace, "", "sha256", signWith(t, s, "sha256", ""))
	sig, err := Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	if sig.HashAlg != "sha256" {
		t.Errorf("hash %q", sig.HashAlg)
	}
	if err := sig.Verify(payload); err != nil {
		t.Errorf("verify: %v", err)
	}
}

func TestHashMismatchDoesNotVerify(t *testing.T) {
	s := ed25519Signer(t)
	// Signed over the sha256 structure, labelled sha512.
	blob := assemble(s.PublicKey().Marshal(), Namespace, "", "sha512", signWith(t, s, "sha256", ""))
	sig, err := Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(payload); !errors.Is(err, ErrVerify) {
		t.Errorf("verify: %v, want ErrVerify", err)
	}
}

func TestParseRefusals(t *testing.T) {
	ed := ed25519Signer(t)
	edPub := ed.PublicKey().Marshal()
	edSig := signWith(t, ed, "sha512", "")
	good, err := Sign(ed, payload)
	if err != nil {
		t.Fatal(err)
	}

	rsa1024 := rsaSigner(t, 1024)
	rsa2048 := rsaSigner(t, 2048)

	caKey := ed25519Signer(t)
	cert := &ssh.Certificate{
		Key:             ed.PublicKey(),
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"alice"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caKey); err != nil {
		t.Fatal(err)
	}

	badMagic := append([]byte(nil), good...)
	badMagic[0] = 'X'
	badVersion := append([]byte(nil), good...)
	binary.BigEndian.PutUint32(badVersion[len(magic):], 2)

	tests := []struct {
		name  string
		blob  []byte
		class error
		want  error
	}{
		{"empty", nil, ErrInvalid, ErrMagic},
		{"wrong magic", badMagic, ErrInvalid, ErrMagic},
		{"wrong version", badVersion, ErrInvalid, ErrVersion},
		{"truncated", good[:len(good)-5], ErrInvalid, ErrMalformed},
		{"truncated header", good[:8], ErrInvalid, ErrMalformed},
		{"trailing bytes", append(append([]byte(nil), good...), 0), ErrInvalid, ErrMalformed},
		{"wrong namespace", assemble(edPub, "git", "", "sha512", edSig), ErrInvalid, ErrNamespace},
		{"empty namespace", assemble(edPub, "", "", "sha512", edSig), ErrInvalid, ErrNamespace},
		{"reserved set", assemble(edPub, Namespace, "x", "sha512", edSig), ErrInvalid, ErrReserved},
		{"unknown hash", assemble(edPub, Namespace, "", "sha1", edSig), ErrInvalid, ErrHash},
		{"garbage key", assemble([]byte{0, 0, 0, 1}, Namespace, "", "sha512", edSig), ErrInvalid, ErrMalformed},
		{"garbage signature", assemble(edPub, Namespace, "", "sha512", []byte{1, 2}), ErrInvalid, ErrMalformed},
		{"certificate", assemble(cert.Marshal(), Namespace, "", "sha512", edSig), ErrUnsupported, ErrCertificate},
		{"unknown key type", assemble(stringBlob("ssh-dss"), Namespace, "", "sha512", edSig), ErrUnsupported, ErrKeyType},
		{"rsa 1024", assemble(rsa1024.PublicKey().Marshal(), Namespace, "", "sha512",
			signWith(t, rsa1024, "sha512", ssh.KeyAlgoRSASHA512)), ErrUnsupported, ErrRSASize},
		{"ssh-rsa signature", assemble(rsa2048.PublicKey().Marshal(), Namespace, "", "sha512",
			signWith(t, rsa2048, "sha512", ssh.KeyAlgoRSA)), ErrUnsupported, ErrSHA1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.blob)
			if err == nil {
				t.Fatal("parsed, want a refusal")
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("error %v, want %v", err, tt.want)
			}
			if !errors.Is(err, tt.class) {
				t.Errorf("error %v is not in class %v", err, tt.class)
			}
			other := ErrUnsupported
			if errors.Is(tt.class, ErrUnsupported) {
				other = ErrInvalid
			}
			if errors.Is(err, other) {
				t.Errorf("error %v is in both classes", err)
			}
		})
	}
}

func stringBlob(s string) []byte {
	var b bytes.Buffer
	writeString(&b, []byte(s))
	return b.Bytes()
}

func TestTamperedBlobNeverVerifies(t *testing.T) {
	blob, err := Sign(ed25519Signer(t), payload)
	if err != nil {
		t.Fatal(err)
	}
	// Flipping any single bit either fails to parse or fails to verify.
	for i := range blob {
		c := append([]byte(nil), blob...)
		c[i] ^= 0x01
		sig, err := Parse(c)
		if err != nil {
			if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnsupported) {
				t.Fatalf("byte %d: error %v is in no class", i, err)
			}
			continue
		}
		if err := sig.Verify(payload); err == nil {
			// A flip inside the embedded key can still verify only with that
			// other key; ed25519 never verifies a different key's signature.
			t.Fatalf("byte %d: tampered blob verified", i)
		}
	}
}

func TestSignRefusals(t *testing.T) {
	tests := []struct {
		name   string
		signer ssh.Signer
		want   error
	}{
		{"rsa 1024", rsaSigner(t, 1024), ErrRSASize},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Sign(tt.signer, payload)
			if !errors.Is(err, tt.want) || !errors.Is(err, ErrUnsupported) {
				t.Errorf("error %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("certificate", func(t *testing.T) {
		ed := ed25519Signer(t)
		cert := &ssh.Certificate{Key: ed.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, ed25519Signer(t)); err != nil {
			t.Fatal(err)
		}
		cs, err := ssh.NewCertSigner(cert, ed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Sign(cs, payload); !errors.Is(err, ErrCertificate) {
			t.Errorf("error %v, want ErrCertificate", err)
		}
	})
}

func TestVerifyZeroSig(t *testing.T) {
	if err := (Sig{}).Verify(payload); !errors.Is(err, ErrInvalid) {
		t.Errorf("error %v, want ErrInvalid", err)
	}
}
