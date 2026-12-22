package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// maxWebhookSecretStdin bounds what a webhook secret read from stdin may
// weigh: the broker takes at most wire.MaxWebhookSecretBytes, so an input of
// twice that is no secret.
const maxWebhookSecretStdin = 2 * wire.MaxWebhookSecretBytes

// webhook implements `peerbus webhook set|show|clear|test`.
func (a *app) webhook(ctx context.Context, args []string) error {
	usage := usageOf("webhook")
	if len(args) == 0 {
		return usagef("usage: %s %s", programName, usage)
	}
	switch args[0] {
	case "set":
		return a.webhookSet(ctx, args[1:])
	case "show":
		return a.webhookShow(ctx, args[1:])
	case "clear":
		return a.webhookClear(ctx, args[1:])
	case "test":
		return a.webhookTest(ctx, args[1:])
	}
	return usagef("unknown webhook command %q: usage: %s %s", args[0], programName, usage)
}

// webhookConn connects and names the session the webhook belongs to.
func (a *app) webhookConn() (*conn, string, error) {
	c, err := a.connect()
	if err != nil {
		return nil, "", err
	}
	session, err := c.session()
	if err != nil {
		return nil, "", err
	}
	return c, session, nil
}

func (a *app) webhookSet(ctx context.Context, args []string) error {
	fs := a.flagSet("webhook set", "webhook set URL [--format github|standard] [--header NAME] [--prefix TEXT] [--encoding hex|base64] (secret on stdin)")
	format := fs.String("format", "", "signature format: github (default) or standard (secret whsec_<base64>)")
	header := fs.String("header", "", "name of the signature header (github format)")
	prefix := fs.String("prefix", "", "text before the signature (github format)")
	encoding := fs.String("encoding", "", "encoding of the signature: hex (default) or base64 (github format)")
	pos, err := parseMixed(fs, args, 1)
	if err != nil {
		return err
	}
	c, session, err := a.webhookConn()
	if err != nil {
		return err
	}
	secret, err := a.readSecret(ctx, maxWebhookSecretStdin)
	if err != nil {
		return err
	}
	switch {
	case secret == "":
		return usagef("no webhook secret on stdin: pipe it in, for example `peerbus webhook set URL < secret-file`")
	case strings.ContainsAny(secret, "\r\n"):
		return usagef("the webhook secret on stdin must be one line")
	}
	reply, err := c.client.WebhookSet(ctx, wire.WebhookSetRequest{
		Session: session, URL: pos[0], Secret: secret,
		Format: *format, Header: *header, Prefix: *prefix, Encoding: *encoding,
	})
	if err != nil {
		return apiFail(err, "cannot set the webhook")
	}
	w := a.stdout()
	_, _ = fmt.Fprintf(w, "webhook set for session %s\n", session)
	a.printWebhook(reply.Webhook)
	return nil
}

func (a *app) webhookShow(ctx context.Context, args []string) error {
	fs := a.flagSet("webhook show", "webhook show [--json]")
	asJSON := fs.Bool("json", false, "print the webhook as one JSON object")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, session, err := a.webhookConn()
	if err != nil {
		return err
	}
	reply, err := c.client.WebhookShow(ctx, wire.SessionRequest{Session: session})
	if err != nil {
		return apiFail(err, "cannot show the webhook")
	}
	if *asJSON {
		out, err := jsonLine(reply.Webhook)
		if err != nil {
			return failWrap(err, "cannot encode the webhook")
		}
		_, err = a.stdout().Write(out)
		return err
	}
	a.printWebhook(reply.Webhook)
	return nil
}

func (a *app) webhookClear(ctx context.Context, args []string) error {
	fs := a.flagSet("webhook clear", "webhook clear")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, session, err := a.webhookConn()
	if err != nil {
		return err
	}
	if err := c.client.WebhookClear(ctx, wire.SessionRequest{Session: session}); err != nil {
		return apiFail(err, "cannot clear the webhook")
	}
	_, err = fmt.Fprintf(a.stdout(), "webhook of session %s cleared: delivery to a stream or `peerbus pull` works again\n", session)
	return err
}

func (a *app) webhookTest(ctx context.Context, args []string) error {
	fs := a.flagSet("webhook test", "webhook test")
	if err := parse(fs, args); err != nil {
		return err
	}
	c, session, err := a.webhookConn()
	if err != nil {
		return err
	}
	reply, err := c.client.WebhookTest(ctx, wire.SessionRequest{Session: session})
	if err != nil {
		return apiFail(err, "cannot test the webhook")
	}
	if reply.Error != "" {
		return failf("the test delivery failed: %s", framing.Field(reply.Error))
	}
	_, err = fmt.Fprintf(a.stdout(), "the test delivery was accepted (status %d)\n", reply.Status)
	return err
}

// printWebhook writes the human form of a webhook. Every string in it came
// from the broker, so each goes through framing.Field. The secret is not in
// it: the broker never returns one.
func (a *app) printWebhook(h wire.WebhookInfo) {
	p := fieldPrinter(a.stdout())
	p("url:      %s\n", h.URL)
	p("format:   %s\n", h.Format)
	if h.Header != "" {
		p("header:   %s\n", h.Header)
	}
	if h.Prefix != "" {
		p("prefix:   %s\n", h.Prefix)
	}
	if h.Encoding != "" {
		p("encoding: %s\n", h.Encoding)
	}
	p("state:    %s\n", webhookState(h))
	if h.LastOKAt != nil {
		p("last ok:  %s\n", h.LastOKAt.UTC().Format(time.RFC3339))
	}
	if h.LastError != "" {
		p("last error: %s\n", h.LastError)
	}
	if d, ok := webhookDisabled(h); ok {
		p("disabled: %s; run `peerbus webhook set` again to enable it\n", d)
	}
}

// webhookDisabled words when and why the broker disabled h, and reports
// whether it did. The state decides, for `webhook show` and the webhook line
// of `status` alike.
func webhookDisabled(h wire.WebhookInfo) (string, bool) {
	if h.State != wire.WebhookStateDisabled {
		return "", false
	}
	d := orUnknown(h.DisabledAt)
	if h.DisabledReason != "" {
		d += " (" + h.DisabledReason + ")"
	}
	return d, true
}

func orUnknown(t *time.Time) string {
	if t == nil {
		return "at an unknown time"
	}
	return t.UTC().Format(time.RFC3339)
}

// webhookState words the state of a webhook in one phrase.
func webhookState(h wire.WebhookInfo) string {
	switch h.State {
	case wire.WebhookStateFailing:
		return fmt.Sprintf("failing (%d consecutive failures; the broker keeps trying)", h.Failures)
	case wire.WebhookStateInactive:
		return "inactive (" + inactiveText(h.InactiveReason) + ")"
	}
	return h.State
}

func inactiveText(reason string) string {
	switch reason {
	case wire.InactiveWebhooksOff:
		return "this broker has webhooks turned off"
	case wire.InactiveKey:
		return "this broker's key cannot open the stored webhook"
	case wire.InactiveDestination:
		return "this broker's allowlist refuses the destination now"
	case wire.InactiveOAuthOff:
		return "it was set through an OAuth sign-in and this broker has OAuth turned off"
	}
	return reason
}
