package cli

import (
	"strings"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// KeyDescription words how a client signs and where it takes the keys of its
// senders from. `peerbus status` and the start log of the adapters both
// print it, so the two never say different things.
type KeyDescription struct {
	// Signing is "ssh <fingerprint> (<source>)", "hmac-sha256" or "none".
	Signing string
	// SenderKeys says where the keys of senders come from.
	SenderKeys string
	// Accept is PEERBUS_ACCEPT: "any" or "signed".
	Accept string
	// Warning is set when a github provider is recorded and the keys are
	// looked up on github.com: a receiver of a GitHub Enterprise broker that
	// does so checks each sender against the github.com account of the same
	// name, which may belong to somebody else.
	Warning string
}

// The words of a KeyDescription that tests and docs look for.
const (
	hintPinsNoProvider = "pins only (no provider recorded: run `peerbus login` to enable GitHub keys)"
	warnGitHubDotCom   = "sender keys are looked up on github.com: a receiver of a GitHub Enterprise broker " +
		"must set " + EnvGitHubAPIURL + " to the API address of that instance (or log in again with " +
		"--github-api-url), or each sender is checked against the github.com account of the same name"
)

// DescribeKeys describes the keys of r. sshFingerprint and sshSource are the
// signing key's fingerprint and where it lives, both empty when the client
// signs with no SSH key.
func DescribeKeys(r Resolved, sshFingerprint, sshSource string) KeyDescription {
	d := KeyDescription{Signing: "none", Accept: "any"}
	switch {
	case sshFingerprint != "":
		d.Signing = "ssh " + sshFingerprint + " (" + sshSource + ")"
	case r.HMACSecret != "":
		d.Signing = wire.AlgHMAC
	}
	if r.Accept == client.AcceptSigned {
		d.Accept = "signed"
	}
	switch r.Provider {
	case "":
		d.SenderKeys = hintPinsNoProvider
	case providerGitHub:
		d.SenderKeys = "pins, then GitHub (" + r.GitHubAPIURL + ")"
		if strings.TrimRight(r.GitHubAPIURL, "/") == keys.DefaultGitHubAPIURL {
			d.Warning = warnGitHubDotCom
		}
	case providerOIDC:
		d.SenderKeys = "pins only (the oidc provider recorded at login has no key server: " +
			"pin the keys of your senders with `peerbus key pin`, and ask the operator to list yours for the broker's own check)"
	default:
		d.SenderKeys = "pins only (the " + r.Provider + " provider recorded at login has no key server: " +
			"pin the keys of your senders with `peerbus key pin`)"
	}
	return d
}
