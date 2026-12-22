package broker

import (
	"encoding/json"
	"fmt"

	"github.com/nnemirovsky/peerbus/internal/audit"
	"github.com/nnemirovsky/peerbus/internal/store"
)

// The kinds of audit event.
const (
	auditLogin         = "login"
	auditTokenRevoke   = "token_revoke"
	auditSessionCreate = "session_create"
	auditSessionDelete = "session_delete"
	auditTopicCreate   = "topic_create"
	auditTopicDelete   = "topic_delete"
	auditPost          = "post"
	auditDeliver       = "deliver"
	auditAck           = "ack"
	auditMigrate       = "migrate"

	auditWebhookSet     = "webhook_set"
	auditWebhookClear   = "webhook_clear"
	auditWebhookDisable = "webhook_disable"

	auditOAuthGrant  = "oauth_grant"
	auditOAuthRevoke = "oauth_revoke"
)

// The ways a message reaches a session, as a deliver event names them.
const (
	// viaStream: the broker wrote the record to the session's event stream.
	viaStream = "stream"
	// viaPull: the session asked for its unread records.
	viaPull = "pull"
	// viaWebhook: the broker posted the record to the session's webhook.
	viaWebhook = "webhook"
)

// The reasons of a token_revoke and of a session_delete event. The two that
// also revoke OAuth grants are the store's words for it (store.Revoked*), so
// a token_revoke and the oauth_revoke next to it name one reason.
const (
	// reasonLogout: the holder of a token logged out.
	reasonLogout = store.RevokedLogout
	// reasonSubjectChanged: the login came back with another subject, so it
	// belongs to somebody else now.
	reasonSubjectChanged = "subject_changed"
	// reasonProviderChanged: the login was admitted again under another
	// identity provider.
	reasonProviderChanged = "provider_changed"
	// reasonRequested: the owner of a session asked for its deletion.
	reasonRequested = "requested"
	// reasonExpired: a session was not used for the session lifetime.
	reasonExpired = "expired"
	// reasonLeftOrg: the membership re-check found that the login is in no
	// allowed org any longer.
	reasonLeftOrg = store.RevokedLeftOrg
	// reasonIssuerRefused: the OIDC re-check found that the issuer refuses
	// the login's refresh token.
	reasonIssuerRefused = store.RevokedIssuerRefused
	// reasonAccountChanged: the issuer names the account differently now
	// (another subject answers for the refresh token, or the account has
	// another login).
	reasonAccountChanged = store.RevokedAccountChanged
	// reasonPolicyDenied: a claim of the account fails the OIDC policy or a
	// pin.
	reasonPolicyDenied = store.RevokedPolicyDenied
	// reasonRecheckStalled: the OIDC re-check of the login stood stalled for
	// the stall limit.
	reasonRecheckStalled = store.RevokedRecheckStalled
)

// auditable is one audit event: a struct that holds the fields of the event
// and knows the kind it is recorded under, so a call cannot pair the fields
// of one kind with the name of another.
type auditable interface {
	kind() string
}

// The fields of each kind of audit event. An event is hashed into the audit
// chain as the bytes written here, so the order of the members is fixed: it
// is the order of the struct fields.

// loginEvent records that a login was admitted and got a token.
type loginEvent struct {
	Login    string `json:"login"`
	Provider string `json:"provider"`
	Via      string `json:"via"`
}

func (loginEvent) kind() string { return auditLogin }

// tokenRevokeEvent records that tokens of a login stopped working.
type tokenRevokeEvent struct {
	Login  string `json:"login"`
	Reason string `json:"reason"`
}

func (tokenRevokeEvent) kind() string { return auditTokenRevoke }

// sessionCreateEvent records that a session was created. Session is its peer
// name.
type sessionCreateEvent struct {
	Session string `json:"session"`
}

func (sessionCreateEvent) kind() string { return auditSessionCreate }

// sessionDeleteEvent records that a session was deleted. Session is its peer
// name.
type sessionDeleteEvent struct {
	Session string `json:"session"`
	Reason  string `json:"reason"`
}

func (sessionDeleteEvent) kind() string { return auditSessionDelete }

// topicCreateEvent records that a topic came into being, wherever that
// happened. By is the peer name of the session that subscribed or posted, or
// the login of the caller that created the topic without a session.
type topicCreateEvent struct {
	Topic string `json:"topic"`
	By    string `json:"by"`
}

func (topicCreateEvent) kind() string { return auditTopicCreate }

// topicDeleteEvent records that the retention sweep deleted a topic nobody
// used any longer.
type topicDeleteEvent struct {
	Topic string `json:"topic"`
}

func (topicDeleteEvent) kind() string { return auditTopicDelete }

// postEvent records that a message was appended to a log. From is the
// authenticated sender. PayloadHash is the blake3 of the payload bytes in
// hex, so the chain commits to what was posted without holding it.
type postEvent struct {
	ID          string `json:"id"`
	LogKind     string `json:"log_kind"`
	LogName     string `json:"log_name"`
	Seq         int64  `json:"seq"`
	From        string `json:"from"`
	SigAlg      string `json:"sig_alg"`
	SigCheck    string `json:"sig_check"`
	KeyFP       string `json:"key_fp"`
	PayloadHash string `json:"payload_hash"`
}

func (postEvent) kind() string { return auditPost }

// deliverEvent records that a message was handed to a session. To is the
// peer name of that session and Via is how the record got there.
type deliverEvent struct {
	ID  string `json:"id"`
	To  string `json:"to"`
	Via string `json:"via"`
}

func (deliverEvent) kind() string { return auditDeliver }

// ackEvent records that a session acknowledged a log it reads up to Seq.
// Session is its peer name.
type ackEvent struct {
	Session string `json:"session"`
	LogKind string `json:"log_kind"`
	LogName string `json:"log_name"`
	Seq     int64  `json:"seq"`
}

func (ackEvent) kind() string { return auditAck }

// migrateEvent records that the database was converted from an older schema
// when the broker started. From and To are schema versions, and
// DroppedMessages is the number of messages of the old queue that were not
// acked and went with it.
type migrateEvent struct {
	From            int `json:"from"`
	To              int `json:"to"`
	DroppedMessages int `json:"dropped_messages"`
}

func (migrateEvent) kind() string { return auditMigrate }

// webhookSetEvent records that a session registered a webhook. Host is the
// host of its URL and nothing else: the path and the query can hold a token.
type webhookSetEvent struct {
	Session string `json:"session"`
	Host    string `json:"host"`
	Format  string `json:"format"`
}

func (webhookSetEvent) kind() string { return auditWebhookSet }

// webhookClearEvent records that a session's webhook was removed by its
// owner.
type webhookClearEvent struct {
	Session string `json:"session"`
}

func (webhookClearEvent) kind() string { return auditWebhookClear }

// webhookDisableEvent records that the broker stopped delivering to a
// session's webhook. Reason is one of the classified phrases of
// webhook.ErrorClass, or "token no longer works".
type webhookDisableEvent struct {
	Session string `json:"session"`
	Reason  string `json:"reason"`
}

func (webhookDisableEvent) kind() string { return auditWebhookDisable }

// oauthGrantEvent records that an authorization code was exchanged for a new
// grant of the MCP facade. Method is how the sign-in was proved ("github", "oidc" or
// "token"). It holds no token and no code.
type oauthGrantEvent struct {
	Login    string `json:"login"`
	ClientID string `json:"client_id"`
	Grant    string `json:"grant"`
	Method   string `json:"method"`
}

func (oauthGrantEvent) kind() string { return auditOAuthGrant }

// oauthRevokeEvent records that facade grants of a login stopped working
// for good: one grant (Grant and ClientID) or several (Grants, a count).
// Reason is the store's reason of the revocation (store.Revoked*), or, for
// the grants a hand-over deleted, the reason of its token_revoke
// (reasonSubjectChanged, reasonProviderChanged).
type oauthRevokeEvent struct {
	Login    string `json:"login"`
	Reason   string `json:"reason"`
	Grant    string `json:"grant,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Grants   int    `json:"grants,omitempty"`
}

func (oauthRevokeEvent) kind() string { return auditOAuthRevoke }

// auditGrantRevoked records the permanent revocation of one grant.
func (s *Service) auditGrantRevoked(g store.Grant, reason string) {
	s.auditEvent(oauthRevokeEvent{Login: g.Login, Reason: reason, Grant: g.ID, ClientID: g.ClientID})
	s.log.Info("oauth grant revoked", "login", g.Login, "grant", g.ID, "client_id", g.ClientID, "reason", reason)
}

// auditEvent appends one event to the audit log through the broker's single
// appender. The event is a compact JSON object: the member "event" with the
// kind of ev, then the members of ev in the order its struct declares them.
//
// A nil appender is a no-op. A failed append is logged and does not fail the
// operation: the store write it describes is already committed, in a
// transaction of its own.
func (s *Service) auditEvent(ev auditable) {
	if s.audit == nil {
		return
	}
	event, err := encodeAuditEvent(ev)
	if err != nil {
		s.log.Warn("audit event not encoded", "event", ev.kind(), "err", err)
		return
	}
	if _, err := s.audit.Append(event); err != nil {
		s.log.Warn("audit append failed", "event", ev.kind(), "err", err)
	}
}

// encodeAuditEvent returns the bytes of an audit event.
func encodeAuditEvent(ev auditable) ([]byte, error) {
	return encodeEvent(ev.kind(), ev)
}

// encodeEvent returns {"event":kind} followed by the members of fields, a
// struct. Fields without a member, nil included, leave the kind alone.
func encodeEvent(kind string, fields any) ([]byte, error) {
	head, err := json.Marshal(struct {
		Event string `json:"event"`
	}{kind})
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	if len(body) <= len(`{}`) || body[0] != '{' {
		return head, nil
	}
	// head is ours: its closing brace gives way to the members of body. No
	// capacity is computed ahead, so no sum of lengths can overflow.
	event := append(head[:len(head)-1], ',')
	return append(event, body[1:]...), nil
}

// recordHandover records what a login lost when it changed hands: in the
// audit log one token_revoke for the login and one session_delete per deleted
// session, and one line in the log of the broker. provider is the provider of
// the new holder.
func (s *Service) recordHandover(h store.Handover, provider string) {
	reason := reasonSubjectChanged
	if h.Previous.Provider != provider {
		reason = reasonProviderChanged
	}
	s.auditEvent(tokenRevokeEvent{Login: h.Previous.Login, Reason: reason})
	if h.Grants > 0 {
		s.auditEvent(oauthRevokeEvent{Login: h.Previous.Login, Reason: reason, Grants: h.Grants})
	}
	for _, session := range h.Sessions {
		s.auditEvent(sessionDeleteEvent{Session: session.Peer(), Reason: reason})
	}
	s.log.Info("login changed hands", "login", h.Previous.Login, "reason", reason,
		"tokens_deleted", h.Tokens, "grants_deleted", h.Grants, "sessions_deleted", len(h.Sessions))
}

// AuditMigration records in the audit log, through appender, that the
// database was converted from an older schema. A result that reports no
// conversion records nothing.
//
// The conversion runs before the store is open and nothing can undo it, so
// the process that starts the broker calls this as soon as the store is
// open, before it builds anything that can still fail (the identity
// provider, the service): a start that failed after the conversion would
// otherwise leave a converted database whose audit log never says so, because
// the next start finds nothing to convert. appender is the one audit writer
// the service gets afterwards.
func AuditMigration(appender *audit.Appender, res store.MigrationResult) error {
	if !res.Migrated() {
		return nil
	}
	event, err := encodeAuditEvent(migrateEvent{
		From:            res.FromVersion,
		To:              store.SchemaVersion,
		DroppedMessages: res.DroppedMessages,
	})
	if err != nil {
		return fmt.Errorf("encode the migrate audit event: %w", err)
	}
	if _, err := appender.Append(event); err != nil {
		return fmt.Errorf("append the migrate audit event: %w", err)
	}
	return nil
}

// AuditStaticSync records what store.SyncStaticTokens changed before this
// service was built. A hand-over (a login of the static configuration was
// held under another provider) is recorded as a hand-over at a login is: one
// token_revoke and one session_delete per deleted session. A grant revoked
// because its static token left the configuration or moved to another login
// is an oauth_revoke with the reason parent_gone, as the sweep records one.
func (s *Service) AuditStaticSync(sync store.StaticSync) {
	for _, h := range sync.Handovers {
		s.recordHandover(h, s.provider.Name())
	}
	for _, g := range sync.Orphaned {
		s.auditGrantRevoked(g, store.RevokedParentGone)
	}
}
