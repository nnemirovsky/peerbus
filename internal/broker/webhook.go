package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/version"
	"github.com/nnemirovsky/peerbus/internal/webhook"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// webhookChangeLimit is how many times a login may set or test a webhook
	// in one webhookChangeWindow, each counted on its own.
	webhookChangeLimit  = 10
	webhookChangeWindow = time.Hour

	// maxWebhookURLBytes is the longest webhook URL a broker takes.
	maxWebhookURLBytes = 2048
	// minWebhookSecretBytes and maxWebhookSecretBytes bound a webhook secret.
	minWebhookSecretBytes = 16
	maxWebhookSecretBytes = 512
	// maxWebhookPrefixBytes is the longest signature prefix.
	maxWebhookPrefixBytes = 32
	// webhookIDBytes is the number of random bytes of a webhook generation id.
	webhookIDBytes = 16
)

// webhooks is the webhook machinery of a Service.
type webhooks struct {
	// policy is the allowlist of destinations; key seals URLs and secrets and
	// is nil when the broker has none. on says that webhooks run: there is a
	// key and an allowlist.
	policy *webhook.Policy
	key    *webhook.Key
	on     bool
	// resolver is how the client looks host names up; nil means the system
	// resolver.
	resolver webhook.Resolver
	client   *webhook.Client
	// sets and tests limit how often a login sets and tests a webhook.
	sets, tests *rateLimiter
}

// init finishes the webhooks of a Service once its options have run.
func (w *webhooks) init(policy *webhook.Policy, key *webhook.Key, now func() time.Time) {
	w.policy, w.key = policy, key
	w.on = key != nil && !policy.Empty()
	w.client = webhook.NewClient(policy, w.resolver)
	w.sets = newRateLimiter(webhookChangeLimit, webhookChangeWindow, now)
	w.tests = newRateLimiter(webhookChangeLimit, webhookChangeWindow, now)
}

// webhooksOff is the error of an operation on a broker that runs no webhooks.
func webhooksOff() *wire.Error {
	return wire.WebhooksDisabled("this broker has no webhooks: the operator sets " +
		EnvWebhookAllow + " and " + EnvWebhookKey)
}

// sealAAD is the additional data a webhook value is sealed under: the id of
// the row, the session it belongs to and which value it is, so a blob cannot
// be moved to another row or field.
func sealAAD(id string, key store.SessionKey, field string) []byte {
	return []byte(id + "|" + key.Peer() + "|" + field)
}

// inspectWebhook decides whether this broker can run the stored webhook now.
// It returns the URL when the key opens it, and the reason it is inactive
// (one of wire.Inactive*), or "" when it is not. It does not look at the
// disabled state of the row.
func (s *Service) inspectWebhook(row store.Webhook) (rawURL, inactive string) {
	w := &s.webhooks
	if w.key != nil {
		if b, err := w.key.Open(row.URLEnc, sealAAD(row.ID, row.Key(), "url")); err == nil {
			rawURL = string(b)
		} else if w.on {
			return "", wire.InactiveKey
		}
	}
	if !w.on {
		return rawURL, wire.InactiveWebhooksOff
	}
	u, err := url.Parse(rawURL)
	if err != nil || w.policy.AllowURL(u) != nil {
		return rawURL, wire.InactiveDestination
	}
	return rawURL, ""
}

// activeWebhook reports whether the stored webhook gets a push sink: it is
// not disabled, the broker runs webhooks, its key opens the row and the
// allowlist allows the URL.
func (s *Service) activeWebhook(row store.Webhook) bool {
	if !row.Disabled.IsZero() {
		return false
	}
	_, inactive := s.inspectWebhook(row)
	return inactive == ""
}

// loadWebhooks turns the active webhooks of the store into sinks of the hub,
// before the first request is served. A webhook this broker cannot run stays
// inactive: it is logged (session and reason, never the URL) and nothing is
// written, so restoring the key or the allowlist brings it back at the next
// start.
func (s *Service) loadWebhooks() error {
	rows, err := s.store.ListWebhooks()
	if err != nil {
		return fmt.Errorf("broker: load the webhooks: %w", err)
	}
	for _, row := range rows {
		if s.activeWebhook(row) {
			s.hub.setWebhook(row.Key(), row.ID, Caller{Login: row.Login, TokenHash: row.TokenHash})
			continue
		}
		if row.Disabled.IsZero() {
			_, inactive := s.inspectWebhook(row)
			s.log.Warn("webhook inactive", "session", row.Key().Peer(), "reason", inactive)
		}
	}
	return nil
}

// redactURL shortens a webhook URL for display: the query becomes "?…" and a
// path of more than two segments is cut after the second, followed by "/…".
// A receiver's token often sits in the path or the query. A value that is no
// URL gives "".
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	path := u.EscapedPath()
	if segments := strings.Split(strings.Trim(path, "/"), "/"); len(segments) > 2 {
		path = "/" + strings.Join(segments[:2], "/") + "/…"
	}
	out := u.Scheme + "://" + u.Host + path
	if u.RawQuery != "" || u.ForceQuery {
		out += "?…"
	}
	return out
}

// webhookInfo describes a stored webhook as the API shows it. rawURL is what
// inspectWebhook returned and inactive is its reason.
func webhookInfo(row store.Webhook, rawURL, inactive string) wire.WebhookInfo {
	info := wire.WebhookInfo{
		URL:       redactURL(rawURL),
		Format:    row.Format,
		Header:    row.Header,
		Prefix:    row.Prefix,
		Encoding:  row.Encoding,
		Failures:  row.Failures,
		LastOKAt:  timeOrNil(row.LastOK),
		LastError: row.LastError,
	}
	switch {
	case !row.Disabled.IsZero():
		info.State = wire.WebhookStateDisabled
		info.DisabledAt = timeOrNil(row.Disabled)
		info.DisabledReason = row.DisabledReason
	case inactive != "":
		info.State = wire.WebhookStateInactive
		info.InactiveReason = inactive
	case row.Failures > 0:
		info.State = wire.WebhookStateFailing
	default:
		info.State = wire.WebhookStateActive
	}
	return info
}

// webhookSpec is a validated webhook set request, with the defaults of its
// format filled in.
type webhookSpec struct {
	url      *url.URL
	secret   []byte
	format   string
	header   string
	prefix   string
	encoding string
}

// checkWebhookRequest validates a webhook/set request against "Defaults and
// limits". The errors name the field and the rule and never repeat the URL or
// the secret. A URL the allowlist refuses is "destination_not_allowed".
func (s *Service) checkWebhookRequest(req wire.WebhookSetRequest) (webhookSpec, error) {
	spec := webhookSpec{secret: []byte(req.Secret), format: req.Format}
	if len(req.URL) == 0 || len(req.URL) > maxWebhookURLBytes {
		return spec, wire.BadRequest(fmt.Sprintf("url: must be 1 to %d bytes", maxWebhookURLBytes))
	}
	u, err := url.Parse(req.URL)
	if err != nil {
		return spec, wire.BadRequest("url: not a valid URL")
	}
	spec.url = u
	if n := len(spec.secret); n < minWebhookSecretBytes || n > maxWebhookSecretBytes {
		return spec, wire.BadRequest(fmt.Sprintf("secret: must be %d to %d bytes", minWebhookSecretBytes, maxWebhookSecretBytes))
	}
	switch spec.format {
	case "":
		spec.format = webhook.FormatGitHub
	case webhook.FormatGitHub, webhook.FormatStandard:
	default:
		return spec, wire.BadRequest("format: must be github or standard")
	}
	// The size rule holds for the HMAC key too: a whsec_ secret is its base64
	// part, decoded, which is shorter than the text.
	key, err := webhook.ParseSecret(spec.format, spec.secret)
	if err != nil {
		return spec, wire.BadRequest("secret: " + err.Error())
	}
	if len(key) < minWebhookSecretBytes {
		return spec, wire.BadRequest(fmt.Sprintf("secret: the key of a whsec_ secret (its base64 part, decoded) must be at least %d bytes", minWebhookSecretBytes))
	}
	if spec.format == webhook.FormatStandard {
		if req.Header != "" || req.Prefix != "" || req.Encoding != "" {
			return spec, wire.BadRequest("header, prefix and encoding apply to the github format only")
		}
	} else if err := checkGitHubSignature(&spec, req); err != nil {
		return spec, err
	}
	if err := s.webhooks.policy.AllowURL(u); err != nil {
		if errors.Is(err, webhook.ErrDestinationNotAllowed) {
			return spec, wire.DestinationNotAllowed("url: this broker does not allow that destination")
		}
		return spec, wire.BadRequest("url: " + strings.TrimPrefix(err.Error(), "webhook url "))
	}
	return spec, nil
}

// checkGitHubSignature fills the signature header, prefix and encoding of a
// github-format spec from the request and its defaults.
func checkGitHubSignature(spec *webhookSpec, req wire.WebhookSetRequest) error {
	spec.header, spec.prefix, spec.encoding = req.Header, req.Prefix, req.Encoding
	if spec.header == "" {
		spec.header = webhook.DefaultHeader
	} else if err := webhook.ValidateHeaderName(spec.header); err != nil {
		return wire.BadRequest("header: " + strings.TrimPrefix(err.Error(), "header "))
	}
	if spec.prefix == "" {
		spec.prefix = webhook.DefaultPrefix
	}
	if len(spec.prefix) > maxWebhookPrefixBytes {
		return wire.BadRequest(fmt.Sprintf("prefix: at most %d characters", maxWebhookPrefixBytes))
	}
	for i := 0; i < len(spec.prefix); i++ {
		if c := spec.prefix[i]; c < 0x20 || c > 0x7e {
			return wire.BadRequest("prefix: printable ASCII only")
		}
	}
	switch spec.encoding {
	case "":
		spec.encoding = webhook.DefaultEncoding
	case webhook.EncodingHex, webhook.EncodingBase64:
	default:
		return wire.BadRequest("encoding: must be hex or base64")
	}
	return nil
}

// newWebhookID returns the generation id of a webhook: 16 random bytes in hex.
func newWebhookID() (string, error) {
	var b [webhookIDBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("webhook id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// limited takes a token of the limiter for the caller's login and turns a
// refusal into "rate_limited".
func limited(l *rateLimiter, caller Caller, what string) error {
	if ok, retryAfter := l.allow(limitKey{peer: caller.Login}); !ok {
		return wire.RateLimited("too many webhook "+what+": try again later", ceilSeconds(retryAfter))
	}
	return nil
}

// WebhookSet registers the webhook of the caller's session req.Session,
// replacing the one it has. The webhook becomes the session's push sink: an
// event stream that follows the session is ended with "webhook_active".
//
// The URL and the secret are sealed with the broker's key before they reach
// the store. The reply shows the URL shortened and never the secret. A broker
// without webhooks answers "webhooks_disabled".
func (s *Service) WebhookSet(caller Caller, req wire.WebhookSetRequest) (wire.WebhookReply, error) {
	if !s.webhooks.on {
		return wire.WebhookReply{}, webhooksOff()
	}
	if err := wire.ValidateSessionName(req.Session); err != nil {
		return wire.WebhookReply{}, invalidName(err)
	}
	spec, err := s.checkWebhookRequest(req)
	if err != nil {
		return wire.WebhookReply{}, err
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.WebhookReply{}, err
	}
	if err := limited(s.webhooks.sets, caller, "changes"); err != nil {
		return wire.WebhookReply{}, err
	}
	id, err := newWebhookID()
	if err != nil {
		return wire.WebhookReply{}, err
	}
	urlEnc, err := s.webhooks.key.Seal([]byte(req.URL), sealAAD(id, key, "url"))
	if err != nil {
		return wire.WebhookReply{}, fmt.Errorf("webhook set: %w", err)
	}
	secretEnc, err := s.webhooks.key.Seal(spec.secret, sealAAD(id, key, "secret"))
	if err != nil {
		return wire.WebhookReply{}, fmt.Errorf("webhook set: %w", err)
	}
	row, err := s.putWebhook(key, store.Webhook{
		Login: key.Login, Session: key.Name, ID: id, TokenHash: caller.TokenHash,
		URLEnc: urlEnc, SecretEnc: secretEnc,
		Format: spec.format, Header: spec.header, Prefix: spec.prefix, Encoding: spec.encoding,
	}, Caller{Login: caller.Login, TokenHash: caller.TokenHash})
	if errors.Is(err, store.ErrUnknownSession) {
		return wire.WebhookReply{}, unknownSession(key.Name)
	}
	if err != nil {
		return wire.WebhookReply{}, fmt.Errorf("webhook set: %w", err)
	}
	s.auditEvent(webhookSetEvent{Session: key.Peer(), Host: strings.ToLower(spec.url.Hostname()), Format: spec.format})
	s.log.Info("webhook set", "session", key.Peer(), "format", spec.format, "url", redactURL(req.URL))
	return wire.WebhookReply{Webhook: webhookInfo(row, req.URL, "")}, nil
}

// changeWebhook takes the webhook change lock of the session
// (hub.holdWebhookChange) until the returned function is called.
func (s *Service) changeWebhook(key store.SessionKey) (release func()) {
	return s.hub.holdWebhookChange(key, s.hooks.webhookWaits)
}

// putWebhook stores row as the webhook of the session and makes it the push
// sink, owned by owner, as one change of the session's webhook: no other set
// or clear of the session comes between the store write and the hub update.
// Both happen under the hold of the caller, so a hand-over cannot come
// between them either.
func (s *Service) putWebhook(key store.SessionKey, row store.Webhook, owner Caller) (store.Webhook, error) {
	defer s.changeWebhook(key)()
	stored, err := s.store.PutWebhook(row)
	if err != nil {
		return store.Webhook{}, err
	}
	if hook := s.hooks.webhookStored; hook != nil {
		hook(key)
	}
	s.hub.setWebhook(key, stored.ID, owner)
	return stored, nil
}

// deleteWebhook removes the webhook of the session and the sink of the
// generation it removed, as one change of the session's webhook. It reports
// whether there was a webhook.
func (s *Service) deleteWebhook(key store.SessionKey) (bool, error) {
	defer s.changeWebhook(key)()
	id, err := s.store.DeleteWebhook(key)
	if err != nil || id == "" {
		return false, err
	}
	if hook := s.hooks.webhookStored; hook != nil {
		hook(key)
	}
	s.hub.clearWebhook(key, id)
	return true, nil
}

// WebhookShow returns the webhook of the caller's session, with its state. The
// secret is never returned and the URL is shortened. A session without one is
// "unknown_webhook".
func (s *Service) WebhookShow(caller Caller, req wire.SessionRequest) (wire.WebhookReply, error) {
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.WebhookReply{}, err
	}
	row, err := s.store.GetWebhook(key)
	if errors.Is(err, store.ErrUnknownWebhook) {
		return wire.WebhookReply{}, unknownWebhook(key)
	}
	if err != nil {
		return wire.WebhookReply{}, fmt.Errorf("webhook show: %w", err)
	}
	rawURL, inactive := s.inspectWebhook(row)
	return wire.WebhookReply{Webhook: webhookInfo(row, rawURL, inactive)}, nil
}

// unknownWebhook is the error of a session without a webhook.
func unknownWebhook(key store.SessionKey) *wire.Error {
	return wire.UnknownWebhook(fmt.Sprintf("session %q has no webhook", key.Name))
}

// WebhookClear removes the webhook of the caller's session and its push sink.
// A session without a webhook is left as it is: clearing is idempotent.
func (s *Service) WebhookClear(caller Caller, req wire.SessionRequest) (wire.Empty, error) {
	key, err := s.session(caller, req.Session)
	if err != nil {
		return wire.Empty{}, err
	}
	deleted, err := s.deleteWebhook(key)
	if err != nil {
		return wire.Empty{}, fmt.Errorf("webhook clear: %w", err)
	}
	if deleted {
		s.auditEvent(webhookClearEvent{Session: key.Peer()})
		s.log.Info("webhook cleared", "session", key.Peer())
	}
	return wire.Empty{}, nil
}

// webhookTarget is a stored webhook opened for one POST: where it goes and how
// it is signed.
type webhookTarget struct {
	key      store.SessionKey
	url      string
	secret   []byte
	format   string
	header   string
	prefix   string
	encoding string
}

// headers returns the request headers of one delivery body: the content type,
// the user agent, the delivery id and the session, and the signature.
func (t webhookTarget) headers(body []byte, deliveryID string, now time.Time) http.Header {
	h := http.Header{}
	h.Set("Content-Type", wire.ContentTypeJSON)
	h.Set("User-Agent", "peerbus/"+version.Version)
	h.Set("X-Peerbus-Delivery", deliveryID)
	h.Set(wire.HeaderSession, t.key.Peer())
	for name, values := range webhook.Sign(t.format, t.secret, t.header, t.prefix, t.encoding, body, deliveryID, now.Unix()) {
		h[name] = values
	}
	return h
}

// openWebhook opens the sealed URL and secret of a stored webhook. An error is
// the answer of the API: "webhooks_disabled" when the key cannot open the row.
func (s *Service) openWebhook(row store.Webhook) (webhookTarget, error) {
	cannot := wire.WebhooksDisabled("this broker cannot open the webhook (its key changed): set the webhook again")
	rawURL, err := s.webhooks.key.Open(row.URLEnc, sealAAD(row.ID, row.Key(), "url"))
	if err != nil {
		return webhookTarget{}, cannot
	}
	secret, err := s.webhooks.key.Open(row.SecretEnc, sealAAD(row.ID, row.Key(), "secret"))
	if err != nil {
		return webhookTarget{}, cannot
	}
	return webhookTarget{
		key: row.Key(), url: string(rawURL), secret: secret,
		format: row.Format, header: row.Header, prefix: row.Prefix, encoding: row.Encoding,
	}, nil
}

// webhookTestPrepare is the part of webhook/test that runs under the hold of
// the caller: it loads and opens the session's webhook. Nothing goes to the
// network here; webhookTestPost does that once the hold is released.
func (s *Service) webhookTestPrepare(caller Caller, req wire.SessionRequest) (webhookTarget, error) {
	if !s.webhooks.on {
		return webhookTarget{}, webhooksOff()
	}
	key, err := s.session(caller, req.Session)
	if err != nil {
		return webhookTarget{}, err
	}
	row, err := s.store.GetWebhook(key)
	if errors.Is(err, store.ErrUnknownWebhook) {
		return webhookTarget{}, unknownWebhook(key)
	}
	if err != nil {
		return webhookTarget{}, fmt.Errorf("webhook test: %w", err)
	}
	if err := limited(s.webhooks.tests, caller, "tests"); err != nil {
		return webhookTarget{}, err
	}
	return s.openWebhook(row)
}

// webhookTestPost builds, signs and POSTs one test delivery to the webhook
// webhookTestPrepare opened, outside any hold, and reports what came back:
// the status, or the classified reason there was none. It writes nothing to
// the store, so a test never counts toward the failures of the webhook.
func (s *Service) webhookTestPost(ctx context.Context, t webhookTarget) (wire.WebhookTestReply, error) {
	now := s.now()
	body, deliveryID, err := webhook.BuildTest(t.key.Peer(), now)
	if err != nil {
		return wire.WebhookTestReply{}, fmt.Errorf("webhook test: %w", err)
	}
	status, err := s.webhooks.client.Post(ctx, t.url, t.headers(body, deliveryID, now), body)
	return wire.WebhookTestReply{Status: status, Error: webhook.ErrorClass(err, status)}, nil
}
