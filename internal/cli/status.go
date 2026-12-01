package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// statusReport is what `peerbus status` shows. Every part reports its own
// problem in Error, so one missing piece never hides the others.
type statusReport struct {
	Version       string              `json:"version"`
	Problems      []string            `json:"problems,omitempty"`
	Broker        statusBroker        `json:"broker"`
	Identity      statusIdentity      `json:"identity"`
	Session       statusSession       `json:"session"`
	Subscriptions []wire.Subscription `json:"subscriptions"`
	Signing       statusSigning       `json:"signing"`
}

type statusBroker struct {
	URL             string `json:"url"`
	URLFrom         string `json:"url_from,omitempty"`
	Reachable       bool   `json:"reachable"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	BrokerVersion   string `json:"broker_version,omitempty"`
	Provider        string `json:"provider,omitempty"`
	Mismatch        string `json:"mismatch,omitempty"`
	Error           string `json:"error,omitempty"`
	// RequireSigned is the broker's own statement that it refuses a post
	// without a broker-verified SSH signature; nil when it was not read.
	RequireSigned *bool `json:"require_signed,omitempty"`
}

type statusIdentity struct {
	LoggedIn  bool       `json:"logged_in"`
	Login     string     `json:"login,omitempty"`
	Provider  string     `json:"provider,omitempty"`
	Via       string     `json:"via,omitempty"`
	TokenFrom string     `json:"token_from,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Error     string     `json:"error,omitempty"`
}

type statusSession struct {
	Name     string `json:"name,omitempty"`
	Peer     string `json:"peer,omitempty"`
	From     string `json:"from,omitempty"`
	BoundDir string `json:"bound_dir,omitempty"`
	Exists   bool   `json:"exists"`
	Attached bool   `json:"attached"`
	// Sink is what pushes the session's messages: "stream", "webhook" or
	// empty for none.
	Sink string `json:"sink"`
	// Webhook is the session's webhook, when it has one the broker could
	// show.
	Webhook *wire.WebhookInfo `json:"webhook,omitempty"`
	Error   string            `json:"error,omitempty"`
}

type statusSigning struct {
	HMAC bool   `json:"hmac"`
	From string `json:"from,omitempty"`
	// SSHKey is the configured key, with where it lives and whether it is
	// published; SSHError says why it cannot be used.
	SSHKey         string `json:"ssh_key,omitempty"`
	SSHSource      string `json:"ssh_source,omitempty"`
	SSHFingerprint string `json:"ssh_fingerprint,omitempty"`
	SSHPublished   string `json:"ssh_published,omitempty"`
	SSHError       string `json:"ssh_error,omitempty"`
	// Accept is PEERBUS_ACCEPT of this client: any or signed.
	Accept string `json:"accept"`
	// Provider is the provider recorded at `peerbus login` for this broker;
	// empty means pins only.
	Provider string `json:"provider,omitempty"`
	// SenderKeys says where the keys of senders come from, GitHubAPIURL is
	// the GitHub API address they are looked up at (for a github provider)
	// and KeyWarning is set when that is github.com (see KeyDescription).
	SenderKeys   string `json:"sender_keys"`
	GitHubAPIURL string `json:"github_api_url,omitempty"`
	KeyWarning   string `json:"key_warning,omitempty"`
}

// status implements `peerbus status`. It reports what it can and exits 0
// even when a part is missing: the report is the answer.
func (a *app) status(ctx context.Context, args []string) error {
	fs := a.commandFlags("status")
	asJSON := fs.Bool("json", false, "print the report as one JSON object")
	urlFlag := fs.String("url", "", "broker address")
	sessionFlag := fs.String("session", "", "session name")
	if err := parse(fs, args); err != nil {
		return err
	}

	rep := statusReport{Version: version.Version, Subscriptions: []wire.Subscription{}}
	r, err := a.resolve(Flags{URL: *urlFlag, Session: *sessionFlag})
	if err != nil {
		rep.Problems = append(rep.Problems, err.Error())
	}
	desc := DescribeKeys(r, "", "")
	rep.Signing = statusSigning{
		HMAC: r.HMACSecret != "", From: r.HMACFrom, Accept: desc.Accept, Provider: r.Provider,
		SenderKeys: desc.SenderKeys, KeyWarning: desc.Warning,
	}
	if r.Provider == providerGitHub {
		rep.Signing.GitHubAPIURL = r.GitHubAPIURL
	}

	c := client.New(r.URL, r.Token)
	reachable := a.statusBroker(ctx, &rep, r, c)
	a.statusIdentity(ctx, &rep, r, c, reachable)
	a.statusSession(ctx, &rep, r, c)
	a.statusSSH(ctx, &rep, r)

	if *asJSON {
		out, err := jsonLine(rep)
		if err != nil {
			return failWrap(err, "cannot encode the report")
		}
		_, err = a.stdout().Write(out)
		return err
	}
	a.printStatus(rep)
	return nil
}

// statusBroker fills the broker part and reports whether the broker
// answered.
func (a *app) statusBroker(ctx context.Context, rep *statusReport, r Resolved, c *client.Client) bool {
	b := &rep.Broker
	b.URL, b.URLFrom = r.URL, r.URLFrom
	if r.URL == "" {
		b.Error = hintNoBroker
		return false
	}
	info, err := c.Info(ctx)
	if err != nil {
		b.Error = err.Error()
		return false
	}
	b.Reachable = true
	b.ProtocolVersion, b.BrokerVersion, b.Provider = info.ProtocolVersion, info.BrokerVersion, info.Auth.Provider
	b.RequireSigned = &info.Signing.RequireSigned
	switch {
	case info.ProtocolVersion != wire.ProtocolVersion:
		b.Mismatch = fmt.Sprintf("this binary speaks protocol %s, the broker %s", wire.ProtocolVersion, info.ProtocolVersion)
	case info.BrokerVersion != version.Version:
		b.Mismatch = fmt.Sprintf("this binary is %s, the broker %s", version.Version, info.BrokerVersion)
	}
	return true
}

func (a *app) statusIdentity(ctx context.Context, rep *statusReport, r Resolved, c *client.Client, reachable bool) {
	id := &rep.Identity
	if r.Token == "" {
		id.Error = r.NoTokenHint()
		return
	}
	id.TokenFrom = r.TokenFrom
	if !reachable {
		id.Error = "cannot check the token: the broker is not reachable"
		return
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		id.Error = err.Error()
		return
	}
	id.LoggedIn = true
	id.Login, id.Provider, id.Via, id.ExpiresAt = who.Login, who.Provider, who.Via, who.Token.ExpiresAt
}

func (a *app) statusSession(ctx context.Context, rep *statusReport, r Resolved, c *client.Client) {
	s := &rep.Session
	if r.Session == "" {
		s.Error = hintNoSession
		return
	}
	s.Name, s.From, s.BoundDir = r.Session, r.SessionFrom, r.BoundDir
	if !rep.Identity.LoggedIn {
		s.Error = "cannot look the session up without a working login"
		return
	}
	s.Peer = wire.PeerName(rep.Identity.Login, r.Session)
	list, err := c.SessionList(ctx, wire.SessionListRequest{})
	if err != nil {
		s.Error = err.Error()
		return
	}
	for _, p := range list.Sessions {
		if p.Name == s.Peer {
			s.Exists, s.Attached, s.Sink = true, p.Attached, p.Sink
		}
	}
	if !s.Exists {
		s.Error = fmt.Sprintf("the session %s does not exist on the broker: run `peerbus session use %s`", s.Peer, r.Session)
		return
	}
	a.statusWebhook(ctx, s, c, r.Session)
	subs, err := c.Subscriptions(ctx, wire.SessionRequest{Session: r.Session})
	var we *wire.Error
	switch {
	case errors.As(err, &we) && we.Code == wire.CodeUnknownSession:
		s.Exists, s.Error = false, we.Message
	case err != nil:
		s.Error = err.Error()
	default:
		rep.Subscriptions = append(rep.Subscriptions, subs.Subscriptions...)
	}
}

// statusWebhook adds the webhook of the session to the session part. A
// session without one is no problem, and neither is a broker older than
// webhooks, which answers not_found for the path; a webhook the broker cannot
// show is reported as an error of the part.
func (a *app) statusWebhook(ctx context.Context, s *statusSession, c *client.Client, session string) {
	reply, err := c.WebhookShow(ctx, wire.SessionRequest{Session: session})
	switch {
	case err == nil:
		s.Webhook = &reply.Webhook
	case wire.IsCode(err, wire.CodeUnknownWebhook), wire.IsCode(err, wire.CodeNotFound):
	default:
		s.Error = "cannot read the webhook: " + err.Error()
	}
}

// statusSSH fills the SSH key of the signing part.
func (a *app) statusSSH(ctx context.Context, rep *statusReport, r Resolved) {
	if r.SSHKey == "" {
		return
	}
	g := &rep.Signing
	// The setting is shown only when it is a fingerprint or names a file:
	// otherwise it may hold the private key itself.
	g.SSHKey = client.ShownSSHKeySelector(r.SSHKey)
	signer, src, err := client.LoadSSHSigner(r.SSHKey, a.getenv)
	if err != nil {
		g.SSHError = err.Error()
		return
	}
	if err := sshsig.CheckSigner(signer); err != nil {
		// what Dial refuses at start: a key that can never sign
		g.SSHError = "the key cannot sign: " + err.Error()
		return
	}
	g.SSHSource = src.String()
	g.SSHFingerprint = sshsig.Fingerprint(signer.PublicKey())
	g.SSHPublished = a.keyPublished(ctx, r, g.SSHFingerprint)
}

// printStatus writes the human form of the report: one line per part.
func (a *app) printStatus(rep statusReport) {
	w := a.stdout()
	// Most values of the report came from outside (the broker's answers and
	// error messages, a key server's answer): none may start a line of its
	// own or act on a terminal.
	p := func(format string, args ...any) {
		for i, arg := range args {
			if s, ok := arg.(string); ok {
				args[i] = framing.Field(s)
			}
		}
		_, _ = fmt.Fprintf(w, format, args...)
	}

	p("peerbus %s\n", rep.Version)
	for _, problem := range rep.Problems {
		p("problem:  %s\n", problem)
	}

	b := rep.Broker
	switch {
	case b.Error != "" && !b.Reachable && b.URL == "":
		p("broker:   %s\n", b.Error)
	case !b.Reachable:
		p("broker:   %s (%s) is not reachable: %s\n", b.URL, b.URLFrom, b.Error)
	default:
		p("broker:   %s (%s), protocol %s, version %s, %s provider\n",
			b.URL, b.URLFrom, b.ProtocolVersion, b.BrokerVersion, b.Provider)
		if b.Mismatch != "" {
			p("          version mismatch: %s\n", b.Mismatch)
		}
	}

	id := rep.Identity
	if id.LoggedIn {
		expires := "never expires"
		if id.ExpiresAt != nil {
			expires = "expires " + id.ExpiresAt.UTC().Format(time.RFC3339)
		}
		p("identity: %s (%s, admitted via %s; token from the %s, %s)\n", id.Login, id.Provider, id.Via, id.TokenFrom, expires)
	} else {
		p("identity: %s\n", id.Error)
	}

	s := rep.Session
	switch {
	case s.Name == "":
		p("session:  %s\n", s.Error)
	case s.Error != "":
		p("session:  %s (%s): %s\n", s.Name, s.From, s.Error)
	default:
		sink := "no stream attached"
		switch {
		case s.Sink == wire.SinkWebhook:
			sink = "pushes to a webhook"
		case s.Attached:
			sink = "a stream is attached"
		}
		p("session:  %s (%s), %s\n", s.Peer, s.From, sink)
		if s.Webhook != nil {
			p("webhook:  %s, %s\n", s.Webhook.URL, webhookState(*s.Webhook))
		}
	}
	if len(rep.Subscriptions) > 0 {
		p("subscriptions:\n")
		for _, sub := range rep.Subscriptions {
			p("  %-40s cursor %d, head %d, unread %d\n", logLabel(sub.Log), sub.Cursor, sub.Head, sub.Unread)
		}
	}

	g := rep.Signing
	switch {
	case g.SSHError != "":
		p("ssh key:  %s is unusable: %s\n", g.SSHKey, g.SSHError)
	case g.SSHKey != "":
		p("ssh key:  %s (%s); published: %s\n", g.SSHFingerprint, g.SSHSource, g.SSHPublished)
	default:
		p("ssh key:  none: run `peerbus key init`, or set %s\n", EnvSSHKey)
	}
	switch {
	case g.SSHKey != "" && g.SSHError == "":
		p("signing:  %s (messages are signed with the ssh key", wire.AlgSSHSig)
		if g.HMAC {
			p("; the HMAC secret is not used for sending")
		}
		p(")\n")
	case g.HMAC:
		p("signing:  %s (secret from the %s)\n", wire.AlgHMAC, g.From)
	default:
		p("signing:  none: messages are sent unsigned\n")
	}
	switch {
	case rep.Broker.RequireSigned == nil:
		p("require-signed (broker): unknown\n")
	case *rep.Broker.RequireSigned:
		p("require-signed (broker): yes, a post needs an ssh signature the broker verified\n")
	default:
		p("require-signed (broker): no\n")
	}
	p("accept:   %s (%s)\n", g.Accept, EnvAccept)
	if g.Provider == "" {
		p("provider: none recorded\n")
	} else {
		p("provider: %s (recorded at login)\n", g.Provider)
	}
	p("sender keys: %s\n", g.SenderKeys)
	if g.KeyWarning != "" {
		p("warning:  %s\n", g.KeyWarning)
	}
}

// logLabel names a log for a human.
func logLabel(l wire.LogRef) string {
	switch l.Kind {
	case wire.KindTopic:
		return "topic " + l.Name
	case wire.KindDirect:
		return "inbox"
	case wire.KindBroadcast:
		return "broadcast"
	}
	return string(l.Kind) + " " + l.Name
}
