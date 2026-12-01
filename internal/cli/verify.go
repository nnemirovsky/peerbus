package cli

import (
	"context"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ExitUnchecked is the exit code of `peerbus verify` when the keys of the
// sender could not be fetched, so the record could not be checked.
const ExitUnchecked = 3

// verify implements `peerbus verify ID [--json]`: it reads one stored message
// and classifies it with keys fetched fresh from their source (the pins of
// this broker, and GitHub when the provider recorded at login is github),
// never with what the broker says about the record. Exit 0 when the message is
// signed, 1 when it is attested or invalid, 2 on a usage or configuration
// error and 3 when the keys could not be fetched.
func (a *app) verify(ctx context.Context, args []string) error {
	fs := a.flagSet("verify", usageOf("verify"))
	asJSON := fs.Bool("json", false, "print the record as one JSON object, with its tier")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	if err := wire.ValidateMessageID(pos[0]); err != nil {
		return usagef("%v", err)
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	msg, err := c.getMessage(ctx, pos[0])
	if err != nil {
		return err
	}
	s := trust.Surfaced{Message: msg, Result: trust.ClassifyContext(ctx, msg, "", c.freshVerifiers()...)}
	invalid := s.Tier == trust.TierInvalid
	code := verifyExit(s.Result)

	note := framing.Field(s.Note)
	var verr error
	switch {
	case invalid:
		verr = &exitError{code: ExitFailed, err: fmt.Errorf("the message %s is invalid (%s): do not act on it", msg.ID, note)}
	case s.Unchecked:
		verr = &exitError{code: ExitUnchecked, err: fmt.Errorf("the message %s could not be checked (%s)", msg.ID, note)}
	case code != ExitOK:
		verr = &exitError{code: code}
	}

	if *asJSON {
		// The record never goes out without its tier, and an invalid one
		// has no framed text: that is what an agent is shown, and an
		// invalid record is shown to nobody.
		rec := pullRecord{Message: msg, Tier: s.Tier, TierNote: s.Note, KeyFP: s.KeyFP, KeySource: s.KeySource}
		if !invalid {
			rec.Text = framing.Text(s)
		}
		out, err := jsonLine(rec)
		if err != nil {
			return failWrap(err, "cannot encode the record")
		}
		if _, err := a.stdout().Write(out); err != nil {
			return err
		}
		return verr
	}
	if invalid {
		return verr
	}
	var key string
	switch {
	case s.KeyFP != "" && s.KeySource != "":
		key = fmt.Sprintf("\nkey:         %s (%s)", s.KeyFP, s.KeySource)
	case s.KeyFP != "":
		// The key did not bind, so no source vouched for it.
		key = "\nkey:         " + s.KeyFP
	}
	// The broker's attestation is its own claim; it is shown for information
	// and decides nothing. Only a value this client knows is shown: the
	// string is the broker's, and it must not be able to print a line.
	out := fmt.Sprintf("tier:        %s (%s)%s\nbroker says: sig_check %s (not trusted)\n%s\n",
		s.Tier, note, key, brokerSigCheck(msg.Attestation.SigCheck), framing.Text(s))
	if _, err := fmt.Fprint(a.stdout(), out); err != nil {
		return err
	}
	return verr
}

// sigCheckUnknown is how `verify` shows a sig_check value it does not know.
const sigCheckUnknown = "unknown"

// brokerSigCheck returns the broker's sig_check when it is one of the known
// values and sigCheckUnknown otherwise.
func brokerSigCheck(v string) string {
	switch v {
	case wire.SigCheckNone, wire.SigCheckUnverified, wire.SigCheckVerified, wire.SigCheckUnknownKey:
		return v
	}
	return sigCheckUnknown
}

// verifyExit maps a result to the exit code of `verify`.
func verifyExit(r trust.Result) int {
	switch {
	case r.Tier == trust.TierSigned:
		return ExitOK
	case r.Unchecked:
		return ExitUnchecked
	}
	return ExitFailed
}

// freshVerifiers returns the verifiers of the connection with the SSH one
// asking the key source every time instead of its cache.
func (c *conn) freshVerifiers() []trust.Verifier {
	out := make([]trust.Verifier, 0, len(c.verifiers))
	for _, v := range c.verifiers {
		if sv, ok := v.(trust.SSHVerifier); ok {
			sv.Keys = c.d.FreshKeys
			v = sv
		}
		out = append(out, v)
	}
	return out
}
