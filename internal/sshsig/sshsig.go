// Package sshsig signs and verifies a message payload in the OpenSSH sshsig
// format (PROTOCOL.sshsig), with the namespace "peerbus".
//
// A blob holds the signer's public key, the namespace, a hash name and the SSH
// signature over a fixed structure that commits to the hash of the payload
// bytes. The signature covers the payload exactly as given and nothing here
// re-encodes it. The namespace keeps a peerbus signature from passing as a git
// or file signature and the reverse.
//
// Verification here is the math only: the blob verifies with the key it
// carries. Whether that key belongs to the sender is a decision for the caller
// (internal/keys, internal/trust). Every refusal wraps one of two sentinels,
// told apart with errors.Is: ErrInvalid (malformed or not verifying) and
// ErrUnsupported (well formed, but a key or signature kind this package does
// not take, so the caller cannot say anything about it).
//
// The package depends on golang.org/x/crypto/ssh (pure Go, no cgo): the SSH
// public key and signature wire formats, the key type implementations and the
// RSA/ECDSA/ed25519/FIDO verification are the standard library of the SSH
// protocol for Go, and writing them again would only add bugs.
package sshsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Namespace is the sshsig namespace of every peerbus signature.
const Namespace = "peerbus"

// MinRSABits is the smallest accepted RSA modulus.
const MinRSABits = 2048

const (
	magic   = "SSHSIG"
	version = 1

	hashSHA256 = "sha256"
	hashSHA512 = "sha512"

	certSuffix = "-cert-v01@openssh.com"
)

var (
	// ErrInvalid is the class of a blob that is malformed or does not verify.
	ErrInvalid = errors.New("sshsig: invalid signature")
	// ErrUnsupported is the class of a well formed blob that uses a key or
	// signature kind this package does not take.
	ErrUnsupported = errors.New("sshsig: unsupported signature")

	// ErrMalformed is a blob that is truncated, has trailing bytes or has a
	// field that does not parse.
	ErrMalformed = fmt.Errorf("%w: malformed blob", ErrInvalid)
	// ErrMagic is a blob that does not start with the SSHSIG magic.
	ErrMagic = fmt.Errorf("%w: wrong magic", ErrInvalid)
	// ErrVersion is a blob of a version other than 1.
	ErrVersion = fmt.Errorf("%w: unknown version", ErrInvalid)
	// ErrNamespace is a blob whose namespace is not "peerbus".
	ErrNamespace = fmt.Errorf("%w: namespace is not %q", ErrInvalid, Namespace)
	// ErrReserved is a blob with a non-empty reserved field.
	ErrReserved = fmt.Errorf("%w: reserved field is not empty", ErrInvalid)
	// ErrHash is a blob whose hash is neither sha256 nor sha512.
	ErrHash = fmt.Errorf("%w: hash is not sha256 or sha512", ErrInvalid)
	// ErrVerify is a signature that does not verify over the payload.
	ErrVerify = fmt.Errorf("%w: signature does not verify", ErrInvalid)

	// ErrKeyType is a key type outside the allow-list.
	ErrKeyType = fmt.Errorf("%w: key type", ErrUnsupported)
	// ErrCertificate is a certificate in place of a plain public key.
	ErrCertificate = fmt.Errorf("%w: certificate keys", ErrUnsupported)
	// ErrRSASize is an RSA key under MinRSABits.
	ErrRSASize = fmt.Errorf("%w: rsa key under %d bits", ErrUnsupported, MinRSABits)
	// ErrSHA1 is an ssh-rsa (SHA-1) signature.
	ErrSHA1 = fmt.Errorf("%w: ssh-rsa (sha-1) signature", ErrUnsupported)
)

// allowed lists the accepted public key types.
var allowed = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoRSA:        true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
}

// Sig is a parsed blob. A Sig that Parse returned has passed every structural
// check; Verify decides the math.
type Sig struct {
	// Key is the public key the blob carries.
	Key ssh.PublicKey
	// HashAlg is "sha256" or "sha512".
	HashAlg string

	signature *ssh.Signature
}

// Fingerprint returns the OpenSSH fingerprint of a public key,
// "SHA256:<base64 without padding>".
func Fingerprint(key ssh.PublicKey) string {
	return ssh.FingerprintSHA256(key)
}

// checkType refuses a public key type that is not on the allow-list.
func checkType(typ string) error {
	if strings.HasSuffix(typ, certSuffix) {
		return ErrCertificate
	}
	if !allowed[typ] {
		return fmt.Errorf("%w %q", ErrKeyType, typ)
	}
	return nil
}

// checkKey refuses a public key that is not on the allow-list.
func checkKey(key ssh.PublicKey) error {
	typ := key.Type()
	if err := checkType(typ); err != nil {
		return err
	}
	if typ == ssh.KeyAlgoRSA {
		ck, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return fmt.Errorf("%w %q", ErrKeyType, typ)
		}
		pub, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w %q", ErrKeyType, typ)
		}
		if pub.N.BitLen() < MinRSABits {
			return ErrRSASize
		}
	}
	return nil
}

// CheckSigner reports, with an error that wraps ErrUnsupported, whether Sign
// would refuse signer for its key: a certificate, a key type outside the
// list, an RSA key under MinRSABits, or an RSA signer that cannot choose
// rsa-sha2-512 (not an ssh.AlgorithmSigner). A client checks its key with it
// at start, so a key that can never sign stops the start instead of every
// send. A nil signer is refused too.
func CheckSigner(signer ssh.Signer) error {
	if signer == nil {
		return fmt.Errorf("%w: no signer", ErrUnsupported)
	}
	pub := signer.PublicKey()
	if err := checkKey(pub); err != nil {
		return err
	}
	if pub.Type() == ssh.KeyAlgoRSA {
		if _, ok := signer.(ssh.AlgorithmSigner); !ok {
			return fmt.Errorf("%w: rsa signer cannot choose rsa-sha2-512", ErrUnsupported)
		}
	}
	return nil
}

// signedData builds the structure the SSH signature covers.
func signedData(hashAlg string, payload []byte) ([]byte, error) {
	var digest []byte
	switch hashAlg {
	case hashSHA256:
		sum := sha256.Sum256(payload)
		digest = sum[:]
	case hashSHA512:
		sum := sha512.Sum512(payload)
		digest = sum[:]
	default:
		return nil, ErrHash
	}
	var b bytes.Buffer
	b.WriteString(magic)
	writeString(&b, []byte(Namespace))
	writeString(&b, nil)
	writeString(&b, []byte(hashAlg))
	writeString(&b, digest)
	return b.Bytes(), nil
}

func writeString(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s))) //nolint:gosec // lengths here are far below 4 GiB
	b.Write(n[:])
	b.Write(s)
}

// Sign returns the binary sshsig blob of payload under signer, with the
// namespace "peerbus" and the hash sha512. An RSA signer must be an
// ssh.AlgorithmSigner and signs with rsa-sha2-512; wrap a crypto.Signer with
// ssh.NewSignerFromSigner. A signer whose key is not accepted for
// verification (a certificate, a key type outside the list, a short RSA key)
// is refused with ErrUnsupported, so a blob this package makes always parses.
func Sign(signer ssh.Signer, payload []byte) ([]byte, error) {
	if err := CheckSigner(signer); err != nil {
		return nil, err
	}
	pub := signer.PublicKey()
	data, err := signedData(hashSHA512, payload)
	if err != nil {
		return nil, err
	}
	var sig *ssh.Signature
	if pub.Type() == ssh.KeyAlgoRSA {
		// CheckSigner made sure it is an AlgorithmSigner
		as, _ := signer.(ssh.AlgorithmSigner)
		sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	} else {
		sig, err = signer.Sign(rand.Reader, data)
	}
	if err != nil {
		return nil, fmt.Errorf("sshsig: sign: %w", err)
	}
	var b bytes.Buffer
	b.WriteString(magic)
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], version)
	b.Write(v[:])
	writeString(&b, pub.Marshal())
	writeString(&b, []byte(Namespace))
	writeString(&b, nil)
	writeString(&b, []byte(hashSHA512))
	writeString(&b, ssh.Marshal(sig))
	return b.Bytes(), nil
}

// reader takes length-prefixed fields off a blob.
type reader struct{ b []byte }

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || len(r.b) < n {
		return nil, ErrMalformed
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *reader) uint32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *reader) string() ([]byte, error) {
	n, err := r.uint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.b)) {
		return nil, ErrMalformed
	}
	return r.take(int(n))
}

// Parse reads a binary sshsig blob and checks everything but the math. It
// stops at the first refusal, in this order (docs/wire-protocol.md section
// 4.2 states it, because the order decides the class of a blob with two
// defects): magic, version, the fields and trailing bytes after them, the
// namespace, the reserved field, the hash name (all ErrInvalid); the key type
// name, a certificate or a type outside the allow-list (ErrUnsupported); the
// public key (ErrInvalid); the RSA size (ErrUnsupported); the signature string
// and bytes left after it (ErrInvalid); an ssh-rsa (SHA-1) signature
// (ErrUnsupported). Verify does the math (ErrInvalid).
func Parse(blob []byte) (Sig, error) {
	r := &reader{b: blob}
	m, err := r.take(len(magic))
	if err != nil || string(m) != magic {
		return Sig{}, ErrMagic
	}
	v, err := r.uint32()
	if err != nil {
		return Sig{}, err
	}
	if v != version {
		return Sig{}, ErrVersion
	}
	keyBlob, err := r.string()
	if err != nil {
		return Sig{}, err
	}
	ns, err := r.string()
	if err != nil {
		return Sig{}, err
	}
	reserved, err := r.string()
	if err != nil {
		return Sig{}, err
	}
	hashName, err := r.string()
	if err != nil {
		return Sig{}, err
	}
	sigBlob, err := r.string()
	if err != nil {
		return Sig{}, err
	}
	if len(r.b) != 0 {
		return Sig{}, ErrMalformed
	}
	if string(ns) != Namespace {
		return Sig{}, ErrNamespace
	}
	if len(reserved) != 0 {
		return Sig{}, ErrReserved
	}
	if h := string(hashName); h != hashSHA256 && h != hashSHA512 {
		return Sig{}, ErrHash
	}
	kr := &reader{b: keyBlob}
	typeName, err := kr.string()
	if err != nil {
		return Sig{}, err
	}
	if err := checkType(string(typeName)); err != nil {
		return Sig{}, err
	}
	key, err := ssh.ParsePublicKey(keyBlob)
	if err != nil {
		return Sig{}, fmt.Errorf("%w: public key: %v", ErrMalformed, err)
	}
	if err := checkKey(key); err != nil {
		return Sig{}, err
	}
	sig := new(ssh.Signature)
	if err := ssh.Unmarshal(sigBlob, sig); err != nil {
		return Sig{}, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	if err := checkRest(key.Type(), sig.Rest); err != nil {
		return Sig{}, err
	}
	if sig.Format == ssh.KeyAlgoRSA && key.Type() == ssh.KeyAlgoRSA {
		return Sig{}, ErrSHA1
	}
	return Sig{Key: key, HashAlg: string(hashName), signature: sig}, nil
}

// skFields are the fields a FIDO signature carries after its signature blob
// (PROTOCOL.u2f): the flags and the counter of the authenticator.
type skFields struct {
	Flags   byte
	Counter uint32
}

// checkRest refuses bytes after the signature blob inside the signature
// string, as OpenSSH does ("unexpected bytes remain after decoding"). A FIDO
// signature carries exactly its flags and counter there; any other carries
// nothing. Without this one blob would have many spellings that verify, and a
// verifier built on OpenSSH would call invalid what this package accepts.
func checkRest(keyType string, rest []byte) error {
	if keyType == ssh.KeyAlgoSKED25519 || keyType == ssh.KeyAlgoSKECDSA256 {
		var f skFields
		if err := ssh.Unmarshal(rest, &f); err != nil {
			return fmt.Errorf("%w: fido signature fields: %v", ErrMalformed, err)
		}
		return nil
	}
	if len(rest) != 0 {
		return fmt.Errorf("%w: bytes after the signature", ErrMalformed)
	}
	return nil
}

// Verify checks the signature over payload with the key the blob carries. A
// failure wraps ErrVerify.
func (s Sig) Verify(payload []byte) error {
	if s.Key == nil || s.signature == nil {
		return ErrMalformed
	}
	data, err := signedData(s.HashAlg, payload)
	if err != nil {
		return err
	}
	if err := s.Key.Verify(data, s.signature); err != nil {
		return fmt.Errorf("%w: %v", ErrVerify, err)
	}
	return nil
}
