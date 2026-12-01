package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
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
	ec := ecdsaSigner(t, elliptic.P256())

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
		{"ed25519 bytes after the signature", assemble(edPub, Namespace, "", "sha512",
			withRest(t, edSig, []byte{1, 2, 3, 4, 5})), ErrInvalid, ErrMalformed},
		{"rsa bytes after the signature", assemble(rsa2048.PublicKey().Marshal(), Namespace, "", "sha512",
			withRest(t, signWith(t, rsa2048, "sha512", ssh.KeyAlgoRSASHA512), []byte{0})), ErrInvalid, ErrMalformed},
		{"ecdsa bytes after the signature", assemble(ec.PublicKey().Marshal(), Namespace, "", "sha512",
			withRest(t, signWith(t, ec, "sha512", ""), []byte("junk"))), ErrInvalid, ErrMalformed},
		{
			"fido without its fields", skBlob(t, skEd25519, flagPresence, func([]byte) []byte { return nil }),
			ErrInvalid, ErrMalformed,
		},
		{
			"fido bytes after its fields", skBlob(t, skEd25519, flagPresence, func(r []byte) []byte { return append(r, 0) }),
			ErrInvalid, ErrMalformed,
		},
		{
			"fido ecdsa bytes after its fields", skBlob(t, skECDSA, flagPresence, func(r []byte) []byte { return append(r, 9, 9) }),
			ErrInvalid, ErrMalformed,
		},
		{"certificate with bytes after the signature", assemble(cert.Marshal(), Namespace, "", "sha512",
			withRest(t, edSig, []byte{1})), ErrUnsupported, ErrCertificate},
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

// withRest returns a marshalled signature with rest appended inside the
// signature string, after its blob.
func withRest(t *testing.T, marshalled, rest []byte) []byte {
	t.Helper()
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(marshalled, sig); err != nil {
		t.Fatal(err)
	}
	sig.Rest = append(append([]byte(nil), sig.Rest...), rest...)
	return ssh.Marshal(sig)
}

const (
	skEd25519 = "ed25519"
	skECDSA   = "ecdsa"

	skApplication = "ssh:"
	flagPresence  = 0x01
)

// skBlob builds the sshsig blob of payload under a FIDO key of kind (a
// software stand-in for the authenticator: the key is generated here) with
// the authenticator flags given. rest, when not nil, rewrites the flags and
// counter that follow the signature blob, so a test can drop or extend them.
func skBlob(t *testing.T, kind string, flags byte, rest func([]byte) []byte) []byte {
	t.Helper()
	data, err := signedData(hashSHA512, payload)
	if err != nil {
		t.Fatal(err)
	}
	app := sha256.Sum256([]byte(skApplication))
	msg := sha256.Sum256(data)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], 7)
	signed := append(append(append(app[:], flags), counter[:]...), msg[:]...)

	var pub, blob []byte
	var format string
	switch kind {
	case skEd25519:
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		format = ssh.KeyAlgoSKED25519
		pub = ssh.Marshal(struct {
			Name, Key, App string
		}{format, string(edPub), skApplication})
		blob = ed25519.Sign(edPriv, signed)
	case skECDSA:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		format = ssh.KeyAlgoSKECDSA256
		point, err := priv.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		pub = ssh.Marshal(struct {
			Name, Curve, Key, App string
		}{format, "nistp256", string(point), skApplication})
		digest := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		blob = ssh.Marshal(struct{ R, S *big.Int }{r, s})
	default:
		t.Fatalf("unknown fido kind %q", kind)
	}
	fields := ssh.Marshal(struct {
		Flags   byte
		Counter uint32
	}{flags, 7})
	if rest != nil {
		fields = rest(fields)
	}
	sig := ssh.Marshal(&ssh.Signature{Format: format, Blob: blob, Rest: fields})
	return assemble(pub, Namespace, "", hashSHA512, sig)
}

// FIDO keys verify only with the user-presence flag set, as OpenSSH requires
// by default: a key made with -O no-touch-required signs without it, and such
// a signature is invalid here (the docs say so).
func TestFIDOUserPresence(t *testing.T) {
	for _, kind := range []string{skEd25519, skECDSA} {
		t.Run(kind+" presence set verifies", func(t *testing.T) {
			sig, err := Parse(skBlob(t, kind, flagPresence, nil))
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(payload); err != nil {
				t.Errorf("verify: %v", err)
			}
			if err := sig.Verify([]byte("another payload")); !errors.Is(err, ErrVerify) {
				t.Errorf("another payload: error %v, want ErrVerify", err)
			}
		})
		t.Run(kind+" presence clear is invalid", func(t *testing.T) {
			sig, err := Parse(skBlob(t, kind, 0x04, nil))
			if err != nil {
				t.Fatal(err)
			}
			err = sig.Verify(payload)
			if !errors.Is(err, ErrVerify) || !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v, want ErrVerify", err)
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
			if err := CheckSigner(tt.signer); !errors.Is(err, tt.want) {
				t.Errorf("CheckSigner: error %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("an rsa signer that cannot choose its algorithm", func(t *testing.T) {
		s := plainSigner{rsaSigner(t, MinRSABits)}
		if err := CheckSigner(s); !errors.Is(err, ErrUnsupported) {
			t.Errorf("CheckSigner: error %v, want ErrUnsupported", err)
		}
		if _, err := Sign(s, payload); !errors.Is(err, ErrUnsupported) {
			t.Errorf("Sign: error %v, want ErrUnsupported", err)
		}
	})
	t.Run("no signer", func(t *testing.T) {
		if err := CheckSigner(nil); !errors.Is(err, ErrUnsupported) {
			t.Errorf("CheckSigner(nil): error %v, want ErrUnsupported", err)
		}
	})
	t.Run("supported keys pass", func(t *testing.T) {
		for _, s := range []ssh.Signer{ed25519Signer(t), rsaSigner(t, MinRSABits)} {
			if err := CheckSigner(s); err != nil {
				t.Errorf("CheckSigner(%s): %v", s.PublicKey().Type(), err)
			}
		}
	})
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

// The test vector of docs/wire-protocol.md section 4. The key comes from a
// seed built here, so the tree holds no private key; ed25519 signatures are
// deterministic, so the blob is pinned too.
const (
	specPayload     = `{"protocol_version":"v2","id":"7f3c9a1e52b84d06a1c2e3f405162738","from":"alice/laptop","to":"conflict/widgets/12+15","kind":"topic","ts":"2026-11-27T10:00:00Z","source":"peer-bus","body":{"text":"taking the parser change, rebasing after yours"}}`
	specPublicKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBl/ayPhbIUyxqvIOPrNXqeJvgx2spIDNAOb+os9No1h"
	specFingerprint = "SHA256:1Lt0B6m58n9i5yp9hABit7qhCJ/7aR7kRxt8QRziO8k"
	specSignedData  = "53534853494700000007706565726275730000000000000006736861353132000000404d420cf73126dc2d369d20f0699470dc5b10928b20e79c926a92712b3b0490822be7a3a3fada2de77d8fc65aaa889d6d085d7475a7fa6b75d7646ec1a744fa7b"
	specBlob        = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgGX9rI+FshTLGq8g4+s1ep4m+DHaykgM0A5v6iz02jWEAAAAHcGVlcmJ1cwAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAjPTcBeizwnHTG+xYcBpEjrA/oYfG8XDwX5u+9D6RgHnuyGQuIOa0TsIg4mLja4WD9cdd/B7chMZGNQ0nnkdQM"
)

func specSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x2a}, ed25519.SeedSize))
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSpecificationVector pins the vector: the same seed and payload always
// give the same key, signed data and blob, and the blob verifies.
func TestSpecificationVector(t *testing.T) {
	s := specSigner(t)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
	if pub != specPublicKey {
		t.Errorf("public key = %s, want %s", pub, specPublicKey)
	}
	if fp := Fingerprint(s.PublicKey()); fp != specFingerprint {
		t.Errorf("fingerprint = %s, want %s", fp, specFingerprint)
	}
	data, err := signedData(hashSHA512, []byte(specPayload))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(data); got != specSignedData {
		t.Errorf("signed data = %s, want %s", got, specSignedData)
	}
	blob, err := Sign(s, []byte(specPayload))
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(blob); got != specBlob {
		t.Errorf("blob = %s, want %s", got, specBlob)
	}
	pinned, err := base64.StdEncoding.DecodeString(specBlob)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Parse(pinned)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify([]byte(specPayload)); err != nil {
		t.Errorf("pinned blob does not verify: %v", err)
	}
	if err := sig.Verify([]byte(specPayload + " ")); !errors.Is(err, ErrVerify) {
		t.Errorf("a changed payload: %v, want ErrVerify", err)
	}
}

// TestSpecificationPrintsTheVector: what docs/wire-protocol.md prints is the
// pinned vector, so the document and the implementation cannot drift apart.
func TestSpecificationPrintsTheVector(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "wire-protocol.md"))
	if err != nil {
		t.Fatalf("read the protocol description: %v", err)
	}
	text := string(doc)
	for what, want := range map[string]string{
		"the payload":     specPayload,
		"the public key":  specPublicKey,
		"the fingerprint": specFingerprint,
		"the signed data": specSignedData,
		"the blob":        specBlob,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("docs/wire-protocol.md does not print %s: %s", what, want)
		}
	}
}

// plainSigner hides every method of a signer but those of ssh.Signer, so it
// is no ssh.AlgorithmSigner.
type plainSigner struct{ s ssh.Signer }

func (p plainSigner) PublicKey() ssh.PublicKey { return p.s.PublicKey() }

func (p plainSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) { return p.s.Sign(r, data) }
