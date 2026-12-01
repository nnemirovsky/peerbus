package trust

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/wire"
	"golang.org/x/crypto/ssh"
)

// The notes of an sshsig result that is not signed, and of one that is.
const (
	// NoteSSHUnsupported is the note of a well-formed signature made with a
	// key this build does not support.
	NoteSSHUnsupported = "ssh signature with an unsupported key, not checked here"
	noteSSHPinned      = "ssh key pinned for %s"
	noteSSHSigning     = "ssh signing key on GitHub"
	noteSSHAuth        = "ssh key on GitHub"
	noteSSHStatic      = "ssh key in the static configuration"
	noteSSHUnknownKey  = "ssh signature by a key not known for %s"
	noteSSHNoSource    = "ssh signature not checked here: no key source for %s"
	noteSSHFailed      = "ssh signature not checked here: %s"
	noteSSHFinal       = "ssh signature not checked here, and asking again will not help: %s"
)

// DefaultSSHTimeout is the bound on the key lookup of one signature on a
// receiver. It stays well under the stream idle watchdog.
const DefaultSSHTimeout = 5 * time.Second

// SSHSigner signs payloads with an SSH key, in the sshsig format.
type SSHSigner struct {
	signer ssh.Signer
}

// NewSSHSigner returns a signer that signs with s, which must hold a key
// sshsig accepts (an RSA signer must be an ssh.AlgorithmSigner). A key that
// can never sign (a certificate, a type outside the list, an RSA key under
// 2048 bits) is refused here, with an error that wraps
// sshsig.ErrUnsupported, so a client stops at start instead of failing every
// send.
func NewSSHSigner(s ssh.Signer) (SSHSigner, error) {
	if s == nil {
		return SSHSigner{}, errors.New("trust: no ssh signer")
	}
	if err := sshsig.CheckSigner(s); err != nil {
		return SSHSigner{}, fmt.Errorf("trust: the ssh key cannot sign: %w", err)
	}
	return SSHSigner{signer: s}, nil
}

// Fingerprint returns the fingerprint of the signing key, empty for the zero
// value.
func (s SSHSigner) Fingerprint() string {
	if s.signer == nil {
		return ""
	}
	return sshsig.Fingerprint(s.signer.PublicKey())
}

// Sign returns the sshsig signature of payload.
func (s SSHSigner) Sign(payload []byte) (wire.Sig, error) {
	if s.signer == nil {
		return wire.Sig{}, errors.New("trust: no ssh signer")
	}
	blob, err := sshsig.Sign(s.signer, payload)
	if err != nil {
		return wire.Sig{}, err
	}
	return wire.Sig{Alg: wire.AlgSSHSig, Value: base64.StdEncoding.EncodeToString(blob)}, nil
}

// SSHVerifier verifies sshsig signatures: the math first, then whether the
// key the blob carries is one of the sender's keys, as Keys tells.
type SSHVerifier struct {
	// Keys resolves the keys of the sender's login. Nil means there is no
	// key source: a signature whose math holds is attested.
	Keys keys.Resolver
	// Timeout bounds one lookup. Zero means DefaultSSHTimeout.
	Timeout time.Duration
}

// Alg returns wire.AlgSSHSig.
func (SSHVerifier) Alg() string { return wire.AlgSSHSig }

// Verify checks sig over payload. An error means the signature is invalid (a
// value that is not canonical base64, a malformed blob, a wrong namespace or hash, a failing signature).
// A signature that holds is signed when its key is one of the keys of the
// login in from, and otherwise attested with a note: the key is unsupported
// or not known for the login, there is no key source, or the lookup failed
// (Binding.Unchecked).
func (v SSHVerifier) Verify(ctx context.Context, payload []byte, sig wire.Sig, from string) (Binding, error) {
	if sig.Alg != wire.AlgSSHSig {
		return Binding{}, fmt.Errorf("%w: %s", ErrWrongAlg, wire.Echo(sig.Alg))
	}
	// The value must be the one canonical spelling of its blob (the broker
	// refuses any other with bad_request): Go's decoder skips line breaks and
	// ignores the pad bits, so without this check one blob would verify under
	// many values, and a receiver built to the specification would call
	// invalid what this one accepts.
	if err := wire.ValidSigValue(sig.Alg, sig.Value); err != nil {
		return Binding{}, fmt.Errorf("%w: sig value: %v", sshsig.ErrMalformed, err)
	}
	blob, err := base64.StdEncoding.DecodeString(sig.Value)
	if err != nil {
		return Binding{}, fmt.Errorf("%w: sig value is not base64", sshsig.ErrMalformed)
	}
	parsed, err := sshsig.Parse(blob)
	if err != nil {
		if errors.Is(err, sshsig.ErrUnsupported) {
			return Binding{Unbound: true, Note: NoteSSHUnsupported}, nil
		}
		return Binding{}, err
	}
	if err := parsed.Verify(payload); err != nil {
		return Binding{}, err
	}

	fp := sshsig.Fingerprint(parsed.Key)
	login := wire.NormalizeLogin(wire.LoginOf(from))
	if v.Keys == nil {
		return Binding{KeyFP: fp, Unbound: true, Note: fmt.Sprintf(noteSSHNoSource, login)}, nil
	}

	timeout := v.Timeout
	if timeout <= 0 {
		timeout = DefaultSSHTimeout
	}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	set, err := v.Keys.Keys(lctx, login, fp)
	switch {
	case errors.Is(err, keys.ErrNoSource):
		return Binding{KeyFP: fp, Unbound: true, Note: fmt.Sprintf(noteSSHNoSource, login)}, nil
	case errors.Is(err, keys.ErrLookupFinal):
		// The source answered, and its answer will not become a key list:
		// final, so a receiver that accepts signed messages only drops the
		// message instead of holding it back for good.
		return Binding{KeyFP: fp, Unbound: true, Note: fmt.Sprintf(noteSSHFinal, err.Error())}, nil
	case err != nil:
		reason := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			reason = "the key lookup timed out"
		}
		return Binding{KeyFP: fp, Unchecked: true, Note: fmt.Sprintf(noteSSHFailed, reason)}, nil
	}
	if _, src, ok := set.Find(fp); ok {
		return Binding{KeyFP: fp, KeySource: string(src), Note: bindNote(src, login)}, nil
	}
	return Binding{KeyFP: fp, Unbound: true, Note: fmt.Sprintf(noteSSHUnknownKey, login)}, nil
}

// bindNote is the note of a signed message by the source that vouched for the
// key.
func bindNote(src keys.Source, login string) string {
	switch src {
	case keys.SourcePinned:
		return fmt.Sprintf(noteSSHPinned, login)
	case keys.SourceGitHubSigning:
		return noteSSHSigning
	case keys.SourceGitHubAuth:
		return noteSSHAuth
	case keys.SourceStatic:
		return noteSSHStatic
	}
	return "ssh key from " + string(src)
}
