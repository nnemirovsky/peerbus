package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

const (
	// TokenPrefix starts every login token the broker issues.
	TokenPrefix = "pbt_"
	// tokenBytes is the number of random bytes in a login token.
	tokenBytes = 32
	// labelLogin is the label of a token issued by a device-flow login.
	labelLogin = "login"
)

const (
	// deviceStartLimit is how many device-flow logins may be started in one
	// deviceStartWindow, over all callers. It bounds the pending logins the
	// provider keeps in memory and the requests the broker sends upstream.
	// Whoever can reach the broker can use the limit up.
	deviceStartLimit  = 30
	deviceStartWindow = time.Minute
)

// Authenticate turns a bearer token into the caller it stands for. It runs
// on every request and on every keep-alive of an event stream, so a token
// that was revoked or an identity that was denied stops working at once.
//
// A token that is missing, unknown, revoked or expired is "unauthorized",
// and so is a token whose identity was admitted by another provider than the
// one this broker runs: switching the provider invalidates the old logins.
// An identity the provider's policy no longer serves is "forbidden".
func (s *Service) Authenticate(ctx context.Context, bearer string) (Caller, error) {
	if err := ctx.Err(); err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	if bearer == "" {
		return Caller{}, wire.Unauthorized("a bearer token is required")
	}
	return s.authenticate(identity.HashToken(bearer))
}

// recheck runs the checks of Authenticate again for a caller that passed
// them before. An event stream calls it on every keep-alive, with the hash
// of its token: the token itself is not kept for the life of the stream.
func (s *Service) recheck(caller Caller) error {
	again, err := s.authenticate(caller.TokenHash)
	if err != nil {
		return err
	}
	if again.Login != caller.Login {
		return wire.Unauthorized("the token belongs to another login now: log in again")
	}
	return nil
}

// authenticate returns the caller behind the token with the given hash, or
// the error of Authenticate that says why the token does not work.
func (s *Service) authenticate(hash string) (Caller, error) {
	token, err := s.store.LookupToken(hash)
	if errors.Is(err, store.ErrUnknownToken) {
		return Caller{}, wire.Unauthorized("unknown token")
	}
	if err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	if token.Revoked() {
		return Caller{}, wire.Unauthorized("the token was revoked")
	}
	if token.Expired(s.now()) {
		return Caller{}, wire.Unauthorized("the token has expired")
	}
	id, err := s.store.GetIdentity(token.Login)
	if errors.Is(err, store.ErrUnknownIdentity) {
		return Caller{}, wire.Unauthorized("unknown token")
	}
	if err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	if id.Provider != s.provider.Name() {
		return Caller{}, wire.Unauthorized("the token was issued under another identity provider: log in again")
	}
	err = s.provider.Allowed(identity.Identity{
		Login:    id.Login,
		Provider: id.Provider,
		Subject:  id.Subject,
		Via:      id.Via,
	})
	if errors.Is(err, identity.ErrNotAllowed) {
		return Caller{}, wire.Forbidden("this login is not allowed on this broker")
	}
	if err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	return Caller{Login: id.Login, TokenHash: hash}, nil
}

// IssueToken creates a login token for login, which must have an identity
// row, and returns it with the row that was stored. The token is "pbt_"
// followed by 32 random bytes in unpadded base64url. Only its hash is
// stored, so the returned string is the one copy there is. With a token
// lifetime configured the token expires after it; otherwise it never does.
func (s *Service) IssueToken(login, label string) (string, store.Token, error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", store.Token{}, fmt.Errorf("issue token: %w", err)
	}
	token := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	row := store.Token{Hash: identity.HashToken(token), Login: login, Label: label}
	if s.cfg.TokenTTL > 0 {
		row.Expires = s.now().Add(s.cfg.TokenTTL)
	}
	stored, err := s.store.CreateToken(row)
	if err != nil {
		return "", store.Token{}, fmt.Errorf("issue token: %w", err)
	}
	return token, stored, nil
}

// deviceFlow returns the device flow of the provider, or the error
// "unsupported" for a provider that has none.
func (s *Service) deviceFlow() (identity.DeviceFlow, error) {
	flow, ok := s.provider.(identity.DeviceFlow)
	if !ok {
		return nil, wire.Unsupported(fmt.Sprintf(
			"this broker uses the %s provider, which has no device-flow login", s.provider.Name()))
	}
	return flow, nil
}

// DeviceStart begins a device-flow login. It needs no token. The reply holds
// the code the user enters at the verification address, and the handle the
// client polls DevicePoll with. Starts are limited over all callers; past the
// limit the error is "rate_limited".
func (s *Service) DeviceStart(ctx context.Context) (wire.DeviceStartReply, error) {
	flow, err := s.deviceFlow()
	if err != nil {
		return wire.DeviceStartReply{}, err
	}
	if ok, retryAfter := s.deviceStarts.take(s.now()); !ok {
		return wire.DeviceStartReply{}, wire.RateLimited("too many logins are being started: try again later",
			ceilSeconds(retryAfter))
	}
	start, err := flow.Start(ctx)
	if err != nil {
		return wire.DeviceStartReply{}, fmt.Errorf("device start: %w", err)
	}
	return wire.DeviceStartReply{
		Handle:          start.Handle,
		UserCode:        start.UserCode,
		VerificationURI: start.VerificationURI,
		Interval:        ceilSeconds(start.Interval),
		ExpiresIn:       int(start.ExpiresIn / time.Second),
	}, nil
}

// DevicePoll asks whether the login behind a handle is complete. It needs no
// token. While the user has not approved the code the reply is "pending".
// Once the provider admits the login, the reply carries a fresh login token.
//
// A login that comes back with another subject or under another provider
// than its stored identity has changed hands. The store then deletes every
// token and session of the former holder in the transaction that records the
// new one, and the broker writes the audit rows of that hand-over and ends
// the event streams of the deleted sessions before it issues the token.
func (s *Service) DevicePoll(ctx context.Context, req wire.DevicePollRequest) (wire.DevicePollReply, error) {
	flow, err := s.deviceFlow()
	if err != nil {
		return wire.DevicePollReply{}, err
	}
	id, pending, err := flow.Poll(ctx, req.Handle)
	switch {
	case errors.Is(err, identity.ErrUnknownHandle):
		return wire.DevicePollReply{}, wire.UnknownHandle(
			"unknown handle: it was never issued, has expired, was refused or was used already")
	case errors.Is(err, identity.ErrNotAllowed):
		return wire.DevicePollReply{}, wire.NotAllowed("this login is not allowed on this broker")
	case err != nil:
		return wire.DevicePollReply{}, fmt.Errorf("device poll: %w", err)
	case pending:
		return wire.DevicePollReply{Status: wire.DeviceStatusPending}, nil
	}

	stored, handover, err := s.store.UpsertIdentity(store.Identity{
		Login:    id.Login,
		Provider: id.Provider,
		Subject:  id.Subject,
		Via:      id.Via,
	})
	if err != nil {
		return wire.DevicePollReply{}, fmt.Errorf("device poll: %w", err)
	}
	if handover != nil {
		reason := s.auditHandover(*handover, stored.Provider)
		s.log.Info("login changed hands", "login", stored.Login, "reason", reason,
			"tokens_deleted", handover.Tokens, "sessions_deleted", len(handover.Sessions))
		// The former holder's sessions are gone and so are its tokens: a
		// stream that still follows one of them ends here.
		for _, session := range handover.Sessions {
			s.hub.closeSession(session, wire.Unauthorized(
				"this login belongs to another holder now: log in again"))
		}
	}

	token, row, err := s.IssueToken(stored.Login, labelLogin)
	if err != nil {
		return wire.DevicePollReply{}, fmt.Errorf("device poll: %w", err)
	}
	s.auditEvent(auditLogin, loginEvent{Login: stored.Login, Provider: stored.Provider, Via: stored.Via})
	s.log.Info("login", "login", stored.Login, "provider", stored.Provider, "via", stored.Via)
	return wire.DevicePollReply{
		Status:    wire.DeviceStatusOK,
		Token:     token,
		Login:     stored.Login,
		ExpiresAt: timeOrNil(row.Expires),
	}, nil
}

// WhoAmI describes the caller's identity and the token it presented.
func (s *Service) WhoAmI(caller Caller) (wire.WhoAmIReply, error) {
	id, err := s.store.GetIdentity(caller.Login)
	if errors.Is(err, store.ErrUnknownIdentity) {
		return wire.WhoAmIReply{}, wire.Unauthorized("unknown token")
	}
	if err != nil {
		return wire.WhoAmIReply{}, fmt.Errorf("whoami: %w", err)
	}
	token, err := s.store.LookupToken(caller.TokenHash)
	if errors.Is(err, store.ErrUnknownToken) {
		return wire.WhoAmIReply{}, wire.Unauthorized("unknown token")
	}
	if err != nil {
		return wire.WhoAmIReply{}, fmt.Errorf("whoami: %w", err)
	}
	return wire.WhoAmIReply{
		Login:    id.Login,
		Provider: id.Provider,
		Via:      id.Via,
		Token: wire.TokenInfo{
			CreatedAt: token.Created,
			ExpiresAt: timeOrNil(token.Expires),
		},
	}, nil
}

// Logout revokes the token the caller presented.
//
// A token of the static-token configuration cannot be revoked this way: the
// configuration is authoritative and the next start of the broker would
// bring the token back, so a logout that looked successful would not last.
// The error is "unsupported" and the token keeps working until it is taken
// out of the configuration.
func (s *Service) Logout(caller Caller) error {
	token, err := s.store.LookupToken(caller.TokenHash)
	if errors.Is(err, store.ErrUnknownToken) {
		return wire.Unauthorized("unknown token")
	}
	if err != nil {
		return fmt.Errorf("logout: %w", err)
	}
	if token.Label == store.Static {
		return wire.Unsupported("a static token cannot be revoked by a logout: " +
			"it stays valid until it is removed from " + EnvStaticTokens)
	}
	if err := s.store.RevokeToken(caller.TokenHash); err != nil {
		if errors.Is(err, store.ErrUnknownToken) {
			return wire.Unauthorized("unknown token")
		}
		return fmt.Errorf("logout: %w", err)
	}
	s.auditEvent(auditTokenRevoke, tokenRevokeEvent{Login: caller.Login, Reason: reasonLogout})
	s.log.Info("logout", "login", caller.Login)
	return nil
}

// timeOrNil returns a pointer to t, or nil for the zero time. A nil time is
// how the API writes "never".
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// bucket is a token bucket: it holds at most capacity tokens and gains
// capacity tokens per window, spread evenly. It is safe for concurrent use.
type bucket struct {
	mu       sync.Mutex
	capacity float64
	window   time.Duration
	tokens   float64
	last     time.Time
}

// newBucket returns a full bucket.
func newBucket(capacity int, window time.Duration, now time.Time) *bucket {
	return &bucket{capacity: float64(capacity), window: window, tokens: float64(capacity), last: now}
}

// take removes one token. When the bucket is empty it removes nothing and
// reports how long it takes until a token is there.
func (b *bucket) take(now time.Time) (ok bool, retryAfter time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(b.capacity, b.tokens+float64(elapsed)*b.capacity/float64(b.window))
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	missing := 1 - b.tokens
	return false, time.Duration(missing * float64(b.window) / b.capacity)
}
