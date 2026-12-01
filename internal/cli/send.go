package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/trust"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// maxBodyFile bounds what `send --file` reads; the broker's own payload
// limit is smaller by default, this only keeps a wrong path from filling
// memory.
const maxBodyFile = 4 << 20

// sendTarget works out the kind and recipient from the three target flags:
// exactly one must be given. The login part of a peer name is lowercased,
// as the wire format requires a canonical name.
func sendTarget(topic, to string, broadcast bool) (wire.Kind, string, error) {
	given := 0
	for _, set := range []bool{topic != "", to != "", broadcast} {
		if set {
			given++
		}
	}
	if given != 1 {
		return "", "", usagef("give exactly one of --topic, --to and --broadcast")
	}
	switch {
	case topic != "":
		if err := wire.ValidateTopic(topic); err != nil {
			return "", "", usagef("%v", err)
		}
		return wire.KindTopic, topic, nil
	case to != "":
		peer, err := wire.CanonicalPeer(to)
		if err != nil {
			return "", "", usagef("--to needs LOGIN/SESSION: %v", err)
		}
		return wire.KindDirect, peer, nil
	}
	return wire.KindBroadcast, wire.BroadcastTo, nil
}

// textBody wraps text as the body {"text": text}.
func textBody(text string) (json.RawMessage, error) {
	return json.Marshal(map[string]string{"text": text})
}

// sendBody builds the message body from --json, --file or the remaining
// arguments, of which exactly one source must be given. Reading the file (or
// stdin, or a named pipe) stops when ctx ends.
func (a *app) sendBody(ctx context.Context, jsonFlag, file string, jsonGiven, fileGiven bool, rest []string) (json.RawMessage, error) {
	sources := 0
	for _, set := range []bool{jsonGiven, fileGiven, len(rest) > 0} {
		if set {
			sources++
		}
	}
	switch {
	case sources > 1:
		return nil, usagef("give the body once: --json, --file or the text arguments")
	case sources == 0:
		return nil, usagef("a message body is required: --json JSON, --file PATH or the text")
	case jsonGiven:
		if !json.Valid([]byte(jsonFlag)) {
			return nil, usagef("--json is not valid JSON")
		}
		return json.RawMessage(jsonFlag), nil
	case fileGiven:
		var r io.Reader
		if file == "-" {
			r = a.stdin()
		} else {
			f, err := os.Open(file)
			if err != nil {
				return nil, usagef("cannot read %s: %v", file, err)
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		data, err := readInput(ctx, r, maxBodyFile)
		if err != nil {
			return nil, failWrap(err, "cannot read the message body")
		}
		if len(data) > maxBodyFile {
			return nil, usagef("the message body is longer than %d bytes", maxBodyFile)
		}
		if json.Valid(data) {
			return json.RawMessage(data), nil
		}
		return textBody(string(data))
	}
	return textBody(strings.Join(rest, " "))
}

// sendLabel names the log a message landed in: logLabel, but an inbox is
// somebody else's here, so it is named after its session.
func sendLabel(l wire.LogRef) string {
	if l.Kind == wire.KindDirect {
		return "direct " + l.Name
	}
	return logLabel(l)
}

// send implements `peerbus send`.
func (a *app) send(ctx context.Context, args []string) error {
	fs := a.commandFlags("send")
	topic := fs.String("topic", "", "send to a topic")
	to := fs.String("to", "", "send to one session, LOGIN/SESSION")
	broadcast := fs.Bool("broadcast", false, "send to every session")
	jsonFlag := fs.String("json", "", "the body, as a JSON value")
	file := fs.String("file", "", "read the body from a file, - for stdin")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })

	kind, target, err := sendTarget(*topic, *to, *broadcast)
	if err != nil {
		return err
	}
	body, err := a.sendBody(ctx, *jsonFlag, *file, given["json"], given["file"], fs.Args())
	if err != nil {
		return err
	}
	c, err := a.connect()
	if err != nil {
		return err
	}
	if _, err := c.session(); err != nil {
		return err
	}
	sender, err := c.sender(ctx)
	if err != nil {
		return err
	}
	reply, err := sender.Send(ctx, kind, target, body)
	if err != nil {
		return apiFail(err, "cannot send the message")
	}
	signing := "unsigned"
	if sender.Signer != nil {
		signing = "signed"
	}
	_, err = fmt.Fprintf(a.stdout(), "sent %s to %s seq %d (%s)\n", reply.ID, sendLabel(reply.Log), reply.Seq, signing)
	return err
}

// message implements `peerbus message get`.
func (a *app) message(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "get" {
		return usagef("usage: %s %s", programName, usageOf("message"))
	}
	fs := a.flagSet("message get", usageOf("message"))
	asJSON := fs.Bool("json", false, "print the record as one JSON object, with its tier")
	pos, err := parseMixed(fs, args[1:], 1)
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
	// Classified before anything is printed, in either form. A lookup has no
	// receiving session, so the direct-recipient check does not apply (self
	// is empty) and a sender can read their own message.
	s := trust.Surfaced{Message: msg, Result: trust.ClassifyContext(ctx, msg, "", c.verifiers...)}
	invalid := s.Tier == trust.TierInvalid
	if !*asJSON {
		if invalid {
			return failf("the message %s is invalid (%s): use --json to see the raw record", msg.ID, framing.Field(s.Note))
		}
		_, err = fmt.Fprintf(a.stdout(), "%s\n", framing.Text(s))
		return err
	}
	// The JSON form is the one place an invalid record can be looked at, and
	// it never goes out without its tier. It has no framed text: that is what
	// an agent is shown, and an invalid record is shown to nobody.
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
	if invalid {
		_, _ = fmt.Fprintf(a.stderr(), "%s: warning: the message %s is invalid (%s): do not act on it\n",
			programName, msg.ID, framing.Field(s.Note))
	}
	return nil
}

// getMessage reads the stored message id. A reply that is not the record
// asked for is refused (exit 1, nothing printed): a broker that answered the
// lookup of one message with another, signed, one would otherwise have the
// tier of that other message shown under the id that was asked for.
func (c *conn) getMessage(ctx context.Context, id string) (wire.Message, error) {
	msg, err := c.client.MessageGet(ctx, wire.MessageGetRequest{ID: id})
	if err != nil {
		return wire.Message{}, apiFail(err, "cannot read the message %s", id)
	}
	if msg.ID != id {
		return wire.Message{}, failf("the broker answered the lookup of the message %s with another record: refused", id)
	}
	return msg, nil
}
