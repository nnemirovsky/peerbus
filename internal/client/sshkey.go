package client

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"unicode"

	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// The kinds of Source.
const (
	// SourceAgent means the key signs through ssh-agent.
	SourceAgent = "agent"
	// SourceFile means the key signs from an unencrypted private key file.
	SourceFile = "file"
)

// Source says where the signing key of an SSH signer lives.
type Source struct {
	// Kind is SourceAgent or SourceFile.
	Kind string
	// Path is the private key file for SourceFile, the SSH_AUTH_SOCK
	// socket for SourceAgent.
	Path string
}

// String describes the source for a status line or a log.
func (s Source) String() string {
	switch s.Kind {
	case SourceAgent:
		return "ssh-agent"
	case SourceFile:
		return "key file " + s.Path
	}
	return s.Kind
}

const fingerprintPrefix = "SHA256:"

// fingerprintLen is the length of an OpenSSH SHA256 fingerprint: the prefix
// and the unpadded base64 of 32 bytes.
const fingerprintLen = len(fingerprintPrefix) + 43

// ErrSSHKeySelector is the error of a key setting that is neither a key
// fingerprint nor the path of an existing file. The setting is not repeated:
// a setting that holds the private key itself instead of its path is a
// common mistake (PEERBUS_SSH_KEY="$(cat id_ed25519)"), and the key must not
// reach a terminal or a log.
var ErrSSHKeySelector = errors.New("the ssh key setting is neither a key fingerprint (SHA256:...) nor the path of an existing file " +
	"(it is not repeated here: it may hold the key itself; set the path of the key file instead)")

// HiddenSSHKeySelector stands in for a key setting that ShownSSHKeySelector
// does not repeat.
const HiddenSSHKeySelector = "(not shown: neither a fingerprint nor an existing file)"

// ShownSSHKeySelector returns selector as it may be printed: as it is when it
// is a key fingerprint or the path of an existing file, HiddenSSHKeySelector
// otherwise (it may hold the key itself; see ErrSSHKeySelector).
func ShownSSHKeySelector(selector string) string {
	if isFingerprint(selector) || isKeyFile(selector) {
		return selector
	}
	return HiddenSSHKeySelector
}

// isFingerprint reports whether s is an OpenSSH SHA256 fingerprint.
func isFingerprint(s string) bool {
	if len(s) != fingerprintLen || !strings.HasPrefix(s, fingerprintPrefix) {
		return false
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(s[len(fingerprintPrefix):])
	return err == nil && len(b) == sha256.Size
}

// isKeyFile reports whether s can be the path of a key file: it holds no
// control character and names an existing file that is not a directory. A
// private key pasted in place of its path holds line breaks, or names no
// file.
func isKeyFile(s string) bool {
	if s == "" || strings.ContainsFunc(s, unicode.IsControl) || strings.Contains(s, "PRIVATE KEY") {
		return false
	}
	fi, err := os.Stat(s)
	return err == nil && !fi.IsDir()
}

// LoadSSHSigner returns the signer selected by selector and where it signs.
// selector is a path to a private key, a path to a public key, or a
// fingerprint ("SHA256:..."). The key is matched by its public key: from a
// public key file, from the public half of a private key (also one that is
// protected by a passphrase, through its .pub sibling when the file does not
// carry the public key), or by fingerprint.
//
// When SSH_AUTH_SOCK names an agent that holds the key, the signer asks the
// agent, and dials SSH_AUTH_SOCK again once after a failed sign, because a
// long-lived adapter outlives an agent that restarts. Otherwise an
// unencrypted private key file signs by itself. A passphrase-protected file
// the agent does not hold is refused with a hint, and so is a public key
// path or fingerprint the agent does not hold.
func LoadSSHSigner(selector string, getenv func(string) string) (ssh.Signer, Source, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if selector == "" {
		return nil, Source{}, errors.New("no ssh key selected")
	}
	wantFP, fileSigner, keyPath, err := resolveSelector(selector)
	if err != nil {
		return nil, Source{}, err
	}

	sock := getenv("SSH_AUTH_SOCK")
	var agentErr error
	if sock != "" {
		as, err := dialAgentSigner(sock, wantFP)
		if err == nil {
			return as, Source{Kind: SourceAgent, Path: sock}, nil
		}
		agentErr = err
	}

	if fileSigner != nil {
		return fileSigner, Source{Kind: SourceFile, Path: keyPath}, nil
	}
	if keyPath != "" {
		// A passphrase-protected private key file.
		return nil, Source{}, fmt.Errorf("ssh key %s is protected by a passphrase and ssh-agent does not hold it%s; run: ssh-add %s",
			keyPath, agentReason(sock, agentErr), keyPath)
	}
	if sock == "" {
		return nil, Source{}, fmt.Errorf("ssh key %s is not available: SSH_AUTH_SOCK is not set", wantFP)
	}
	return nil, Source{}, fmt.Errorf("ssh key %s is not available: %w", wantFP, agentErr)
}

// agentReason words why the agent could not sign, for a hint.
func agentReason(sock string, err error) string {
	if sock == "" {
		return " (SSH_AUTH_SOCK is not set)"
	}
	if errors.Is(err, errKeyNotHeld) {
		return ""
	}
	return fmt.Sprintf(" (%v)", err)
}

// resolveSelector turns a selector into the fingerprint of the key to find. When the
// selector is an unencrypted private key file it also returns its signer.
// keyPath is set for a private key file, whether or not it is encrypted.
//
// A selector that is neither a fingerprint nor the path of an existing file
// is ErrSSHKeySelector, which does not repeat it.
func resolveSelector(selector string) (fp string, signer ssh.Signer, keyPath string, err error) {
	if isFingerprint(selector) {
		return selector, nil, "", nil
	}
	if !isKeyFile(selector) {
		return "", nil, "", ErrSSHKeySelector
	}
	data, err := os.ReadFile(selector)
	if err != nil {
		return "", nil, "", fmt.Errorf("read ssh key: %w", err)
	}
	if key, _, _, _, perr := ssh.ParseAuthorizedKey(data); perr == nil {
		return sshsig.Fingerprint(key), nil, "", nil
	}
	s, perr := ssh.ParsePrivateKey(data)
	if perr == nil {
		return sshsig.Fingerprint(s.PublicKey()), s, selector, nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(perr, &missing) {
		return "", nil, "", fmt.Errorf("ssh key %s is neither a public nor a usable private key: %w", selector, perr)
	}
	key := missing.PublicKey
	if key == nil {
		pubData, rerr := os.ReadFile(selector + ".pub")
		if rerr != nil {
			return "", nil, "", fmt.Errorf("ssh key %s is protected by a passphrase and has no %s.pub next to it; add it to ssh-agent and name the .pub file", selector, selector)
		}
		k, _, _, _, aerr := ssh.ParseAuthorizedKey(pubData)
		if aerr != nil {
			return "", nil, "", fmt.Errorf("parse %s.pub: %w", selector, aerr)
		}
		key = k
	}
	return sshsig.Fingerprint(key), nil, selector, nil
}

var errKeyNotHeld = errors.New("the ssh agent does not hold the key")

// agentSigner signs through ssh-agent and dials again once after a failed sign.
type agentSigner struct {
	sock string
	fp   string
	pub  ssh.PublicKey

	mu   sync.Mutex
	conn net.Conn
	cur  ssh.Signer
}

// dialAgentSigner connects to the agent and finds the key with fingerprint
// fp among its keys.
func dialAgentSigner(sock, fp string) (*agentSigner, error) {
	a := &agentSigner{sock: sock, fp: fp}
	if err := a.connect(); err != nil {
		return nil, err
	}
	// The agent hands out its own key type; a parsed key is the plain one
	// (an RSA key must expose its size).
	pub, err := ssh.ParsePublicKey(a.cur.PublicKey().Marshal())
	if err != nil {
		_ = a.conn.Close()
		return nil, fmt.Errorf("parse ssh-agent key: %w", err)
	}
	a.pub = pub
	return a, nil
}

// connect dials the agent and takes the signer of the wanted key. The caller
// holds mu or owns a.
func (a *agentSigner) connect() error {
	conn, err := net.Dial("unix", a.sock)
	if err != nil {
		return fmt.Errorf("dial ssh-agent: %w", err)
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("list ssh-agent keys: %w", err)
	}
	for _, s := range signers {
		if sshsig.Fingerprint(s.PublicKey()) == a.fp {
			if a.conn != nil {
				_ = a.conn.Close()
			}
			a.conn, a.cur = conn, s
			return nil
		}
	}
	_ = conn.Close()
	return errKeyNotHeld
}

// PublicKey returns the key the agent signs with.
func (a *agentSigner) PublicKey() ssh.PublicKey { return a.pub }

// Sign signs data with the key's default algorithm.
func (a *agentSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return a.SignWithAlgorithm(r, data, "")
}

// SignWithAlgorithm signs data with algorithm, the key's default for "".
func (a *agentSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sig, err := signWith(a.cur, r, data, algorithm)
	if err == nil {
		return sig, nil
	}
	if cerr := a.connect(); cerr != nil {
		return nil, fmt.Errorf("sign with ssh-agent: %w (reconnect: %v)", err, cerr)
	}
	return signWith(a.cur, r, data, algorithm)
}

func signWith(s ssh.Signer, r io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if as, ok := s.(ssh.AlgorithmSigner); ok && algorithm != "" {
		return as.SignWithAlgorithm(r, data, algorithm)
	}
	return s.Sign(r, data)
}

var _ ssh.AlgorithmSigner = (*agentSigner)(nil)
