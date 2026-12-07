package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/client"
	"github.com/nnemirovsky/peerbus/internal/sshsig"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// statusReport is what `peerbus status` shows. Every part reports its own
// problem in Error, so one missing piece never hides the others.
type statusReport struct {
	Version string `json:"version"`
	// Mode is how this session receives messages, or what stops it: see
	// modeOf.
	Mode          string              `json:"mode"`
	Problems      []string            `json:"problems,omitempty"`
	Versions      statusVersions      `json:"versions"`
	Broker        statusBroker        `json:"broker"`
	Identity      statusIdentity      `json:"identity"`
	Session       statusSession       `json:"session"`
	Subscriptions []wire.Subscription `json:"subscriptions"`
	Signing       statusSigning       `json:"signing"`
}

// The states of a part of statusVersions.
const (
	versionNone    = "none"
	versionOK      = "ok"
	versionDev     = "dev"
	versionUnknown = "unknown"
	versionSkew    = "skew"
)

// statusVersion is one of the three versions a report names. Note is the text
// of the human line's parenthesis.
type statusVersion struct {
	Version string `json:"version,omitempty"`
	State   string `json:"state"`
	Note    string `json:"note,omitempty"`
}

// statusVersions holds the version of the plugin that launched this binary,
// of the binary and of the broker. None of them is a problem by itself: the
// protocol check decides whether the broker is compatible.
type statusVersions struct {
	Plugin statusVersion `json:"plugin"`
	Binary statusVersion `json:"binary"`
	Broker statusVersion `json:"broker"`
}

type statusBroker struct {
	URL       string `json:"url"`
	URLFrom   string `json:"url_from,omitempty"`
	Reachable bool   `json:"reachable"`
	// Incompatible says the broker answered, but as another protocol version
	// or as no peerbus v2 broker at all (HTTP 404 for info).
	Incompatible    bool   `json:"incompatible,omitempty"`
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
	LoggedIn bool `json:"logged_in"`
	// Refused says the broker refused the token: it is revoked, expired or
	// not this broker's.
	Refused bool `json:"refused,omitempty"`
	// CheckFailed says the token could not be checked for a reason that may
	// pass (a timeout, a broker error): whether it works is unknown.
	CheckFailed bool       `json:"check_failed,omitempty"`
	Login       string     `json:"login,omitempty"`
	Provider    string     `json:"provider,omitempty"`
	Via         string     `json:"via,omitempty"`
	TokenFrom   string     `json:"token_from,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Error       string     `json:"error,omitempty"`
}

type statusSession struct {
	Name     string `json:"name,omitempty"`
	Peer     string `json:"peer,omitempty"`
	From     string `json:"from,omitempty"`
	BoundDir string `json:"bound_dir,omitempty"`
	Exists   bool   `json:"exists"`
	// LookupFailed says the session could not be looked up for a reason that
	// may pass (a timeout, a broker error): its state is unknown, not absent.
	LookupFailed bool `json:"lookup_failed,omitempty"`
	Attached     bool `json:"attached"`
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
	// Pins counts the keys pinned for the resolved broker.
	Pins statusPins `json:"pins"`
}

// statusPins is what pins.json holds for the resolved broker.
type statusPins struct {
	Keys   int      `json:"keys,omitempty"`
	Logins []string `json:"logins,omitempty"`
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
	infoOK := a.statusBroker(ctx, &rep, r, c)
	rep.Versions = a.statusVersions(rep.Broker)
	if rep.Broker.Mismatch == "" && rep.Versions.Broker.State == versionSkew {
		rep.Broker.Mismatch = fmt.Sprintf("this binary is %s, the broker %s", version.Version, rep.Broker.BrokerVersion)
	}
	a.statusIdentity(ctx, &rep, r, c, infoOK)
	a.statusSession(ctx, &rep, r, c)
	a.statusSSH(ctx, &rep, r)
	a.statusPins(&rep, r)
	rep.Mode = modeOf(rep)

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

// statusBroker fills the broker part and reports whether info succeeded. A
// broker that answered info with 404 is reachable (it answered) but did not
// give info. A protocol mismatch is set here; a version skew is set from the
// versions part, which decides it.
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
		// A 404 for info is a v1 broker, or no peerbus v2 broker at this
		// address: it answered, and will not be compatible.
		var we *wire.Error
		if errors.As(err, &we) && we.Status == http.StatusNotFound {
			b.Reachable, b.Incompatible = true, true
		}
		return false
	}
	b.Reachable = true
	b.ProtocolVersion, b.BrokerVersion, b.Provider = info.ProtocolVersion, info.BrokerVersion, info.Auth.Provider
	b.RequireSigned = &info.Signing.RequireSigned
	if info.ProtocolVersion != wire.ProtocolVersion {
		b.Incompatible = true
		b.Mismatch = fmt.Sprintf("this binary speaks protocol %s, the broker %s", wire.ProtocolVersion, info.ProtocolVersion)
	}
	return true
}

// statusVersions works out the three versions of the report. The plugin is
// "none" when the launcher did not set its variable, or set it to a version
// other than that of a binary that is not dev (only possible by hand: the
// launcher never starts such a binary).
func (a *app) statusVersions(b statusBroker) statusVersions {
	bin := version.Version
	v := statusVersions{Binary: statusVersion{Version: bin, State: versionOK}}
	if bin == version.Dev {
		v.Binary.State = versionDev
	}

	plugin, _ := version.Plugin(a.getenv)
	switch {
	case plugin == "" || (bin != version.Dev && plugin != bin):
		v.Plugin = statusVersion{State: versionNone, Note: "not running under the plugin"}
	case bin == version.Dev:
		v.Plugin = statusVersion{Version: plugin, State: versionDev, Note: "the binary is a development build"}
	default:
		v.Plugin = statusVersion{Version: plugin, State: versionOK, Note: "matches the binary"}
	}

	switch {
	case !b.Reachable || b.BrokerVersion == "":
		v.Broker = statusVersion{State: versionUnknown, Note: "not reached"}
	case bin == version.Dev || b.BrokerVersion == version.Dev:
		v.Broker = statusVersion{Version: b.BrokerVersion, State: versionDev, Note: "a development build is involved"}
	case b.BrokerVersion == bin:
		v.Broker = statusVersion{Version: b.BrokerVersion, State: versionOK, Note: "matches the binary"}
	default:
		v.Broker = statusVersion{Version: b.BrokerVersion, State: versionSkew, Note: "differs from the binary " + bin}
	}
	return v
}

// statusIdentity fills the identity part. infoOK is what statusBroker
// returned: whoami is asked only of a broker that gave info.
func (a *app) statusIdentity(ctx context.Context, rep *statusReport, r Resolved, c *client.Client, infoOK bool) {
	id := &rep.Identity
	if r.Token == "" {
		id.Error = r.NoTokenHint()
		return
	}
	id.TokenFrom = r.TokenFrom
	switch {
	case rep.Broker.Incompatible && !infoOK:
		id.Error = "cannot check the token: the broker is not a peerbus v2 broker"
		return
	case !infoOK:
		id.Error = "cannot check the token: the broker is not reachable"
		return
	}
	who, err := c.WhoAmI(ctx)
	if err != nil {
		id.Error = err.Error()
		id.Refused = wire.IsCode(err, wire.CodeUnauthorized, wire.CodeForbidden)
		id.CheckFailed = !id.Refused
		return
	}
	id.LoggedIn = true
	id.Login, id.Provider, id.Via, id.ExpiresAt = who.Login, who.Provider, who.Via, who.Token.ExpiresAt
}

func (a *app) statusSession(ctx context.Context, rep *statusReport, r Resolved, c *client.Client) {
	s := &rep.Session
	if r.Session == "" {
		s.Error = hintNoSession
		if rep.Versions.Plugin.State != versionNone {
			s.Error = hintNoSessionPlugin
		}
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
		s.LookupFailed = !wire.IsCode(err, wire.CodeUnknownSession)
		return
	}
	for _, p := range list.Sessions {
		if p.Name == s.Peer {
			s.Exists, s.Attached, s.Sink = true, p.Attached, p.Sink
		}
	}
	if !s.Exists {
		s.gone(r.Session)
		return
	}
	if !a.statusWebhook(ctx, s, c, r.Session) {
		return
	}
	subs, err := c.Subscriptions(ctx, wire.SessionRequest{Session: r.Session})
	switch {
	case wire.IsCode(err, wire.CodeUnknownSession):
		s.gone(r.Session)
	case err != nil:
		s.Error, s.LookupFailed = err.Error(), true
	default:
		rep.Subscriptions = append(rep.Subscriptions, subs.Subscriptions...)
	}
}

// gone records that the session is not on the broker: the session list does
// not name it, or a later call of the lookup answered unknown_session because
// it was deleted in between. What an earlier call left (the list's sink, a
// webhook read that failed) no longer describes anything, so it is dropped
// and the mode reads no-session, not broker-unreachable.
func (s *statusSession) gone(session string) {
	s.Exists, s.Attached, s.Sink, s.Webhook, s.LookupFailed = false, false, "", nil, false
	s.Error = fmt.Sprintf("the session %s does not exist on the broker: run `peerbus session use %s`", s.Peer, session)
}

// statusWebhook adds the webhook of the session to the session part and says
// whether the session is still there. A session without a webhook is no
// problem, and neither is a broker older than webhooks, which answers
// not_found for the path; unknown_session means the session was deleted since
// the list; a webhook the broker cannot show for another reason is reported
// as an error of the part.
func (a *app) statusWebhook(ctx context.Context, s *statusSession, c *client.Client, session string) bool {
	reply, err := c.WebhookShow(ctx, wire.SessionRequest{Session: session})
	switch {
	case err == nil:
		s.Webhook = &reply.Webhook
	case wire.IsCode(err, wire.CodeUnknownSession):
		s.gone(session)
		return false
	case wire.IsCode(err, wire.CodeUnknownWebhook), wire.IsCode(err, wire.CodeNotFound):
	default:
		s.Error, s.LookupFailed = "cannot read the webhook: "+err.Error(), true
	}
	return true
}

// statusPins counts the keys pinned for the resolved broker, as Dial reads
// them. A pins file that cannot be read is a problem of the report.
func (a *app) statusPins(rep *statusReport, r Resolved) {
	if r.URL == "" || r.ConfigDir == "" {
		return
	}
	p, err := LoadPins(r.ConfigDir)
	if err != nil {
		rep.Problems = append(rep.Problems, err.Error())
		return
	}
	broker := brokerKey(r.URL)
	rep.Signing.Pins.Logins = p.Logins(broker)
	for _, login := range rep.Signing.Pins.Logins {
		rep.Signing.Pins.Keys += len(p.Keys(broker, login))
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
	// Most values of the report came from outside (the broker's answers and
	// error messages, a key server's answer).
	p := fieldPrinter(a.stdout())

	p("peerbus %s\n", rep.Version)
	for _, problem := range rep.Problems {
		p("problem:  %s\n", problem)
	}

	b := rep.Broker
	switch {
	case b.Incompatible && b.ProtocolVersion == "":
		p("broker:   %s (%s) answered, but is not a peerbus %s broker: %s\n", b.URL, b.URLFrom, wire.ProtocolVersion, b.Error)
	case b.Error != "" && !b.Reachable && b.URL == "":
		p("broker:   %s\n", b.Error)
	case !b.Reachable:
		p("broker:   %s (%s) is not reachable: %s\n", b.URL, b.URLFrom, b.Error)
	default:
		p("broker:   %s (%s), protocol %s, version %s, %s provider\n",
			b.URL, b.URLFrom, b.ProtocolVersion, b.BrokerVersion, b.Provider)
	}
	printVersions(p, rep.Versions)
	if b.Mismatch != "" {
		p("mismatch: %s\n", b.Mismatch)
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
			p("webhook:  %s\n", webhookHealth(*s.Webhook))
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
	p("pins:     %s\n", pinsText(g.Pins))
	if g.KeyWarning != "" {
		p("warning:  %s\n", g.KeyWarning)
	}
}

// printVersions writes the three versions lines, aligned under the first.
func printVersions(p func(string, ...any), v statusVersions) {
	line := func(label string, part statusVersion) {
		shown := part.Version
		if shown == "" {
			shown = part.State
		}
		if part.Note != "" {
			p("%s %s (%s)\n", label, shown, part.Note)
			return
		}
		p("%s %s\n", label, shown)
	}
	line("versions: plugin", v.Plugin)
	line("          binary", v.Binary)
	line("          broker", v.Broker)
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

// webhookHealth is the text of the human webhook line after its label: the
// shortened URL and state, then what is known of the deliveries. Parts that
// are empty are left out.
func webhookHealth(h wire.WebhookInfo) string {
	out := h.URL + ", " + h.State
	var parts []string
	if h.InactiveReason != "" {
		parts = append(parts, inactiveText(h.InactiveReason))
	}
	if h.Failures > 0 {
		parts = append(parts, fmt.Sprintf("%d failures", h.Failures))
	}
	ok := "never"
	if h.LastOKAt != nil {
		ok = h.LastOKAt.UTC().Format(time.RFC3339)
	}
	parts = append(parts, "last ok "+ok)
	if h.LastError != "" {
		parts = append(parts, "last error "+h.LastError)
	}
	if d, ok := webhookDisabled(h); ok {
		parts = append(parts, "disabled "+d)
	}
	return out + ": " + strings.Join(parts, ", ")
}

// pinsText is the human form of the pins of the resolved broker.
func pinsText(p statusPins) string {
	if p.Keys == 0 {
		return "none"
	}
	noun := "keys"
	if p.Keys == 1 {
		noun = "key"
	}
	return fmt.Sprintf("%d %s for %s", p.Keys, noun, strings.Join(p.Logins, ", "))
}
