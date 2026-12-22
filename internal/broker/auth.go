package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/oauth"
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
	hash := identity.HashToken(bearer)
	caller, err := s.authenticate(hash)
	if err != nil && wire.IsCode(err, wire.CodeUnauthorized) && s.isFacadeToken(hash) {
		// The token was issued for /mcp only (see authenticateMCP).
		return Caller{}, errFacadeOnly()
	}
	return caller, err
}

// recheck runs the checks of Authenticate again for a caller that passed
// them before. An event stream calls it on every keep-alive, with the hash
// of its token: the token itself is not kept for the life of the stream.
func (s *Service) recheck(caller Caller) error {
	if caller.Grant != "" {
		return s.recheckGrant(caller)
	}
	again, err := s.authenticate(caller.TokenHash)
	if err != nil {
		return err
	}
	if again.Login != caller.Login {
		return wire.Unauthorized("the token belongs to another login now: log in again")
	}
	return nil
}

// hold checks the caller again, as recheck does, and from then until release
// is called no login changes hands: a hand-over (see DevicePoll) waits for
// every held caller. The work of a request runs between the two.
//
// A Caller is the answer to "who is behind this token" at the moment
// Authenticate ran, and a request can take a while from there to its work: a
// client decides when the last byte of a body arrives. Were the login handed
// to another holder in between, the work would run for the former holder
// under a name that is somebody else's now, on the sessions the new holder
// made under it. With the check and the work under one hold, the caller is
// the holder for all of the work, or the request is refused.
//
// A hold is short: it covers the calls to the store of one operation, never
// the reading of a request or the writing of a reply.
func (s *Service) hold(caller Caller) (release func(), err error) {
	s.holders.RLock()
	if err := s.recheck(caller); err != nil {
		s.holders.RUnlock()
		return nil, err
	}
	return s.holders.RUnlock, nil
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
		return Caller{}, foreignProvider("token", "log in again")
	}
	err = s.provider.Allowed(providerIdentity(id))
	if errors.Is(err, identity.ErrForeign) {
		// Another issuer of the same provider: nothing is revoked, and
		// running the first issuer again makes the token work again.
		return Caller{}, foreignProvider("token", "log in again")
	}
	if errors.Is(err, identity.ErrNotAllowed) {
		return Caller{}, wire.Forbidden("this login is not allowed on this broker")
	}
	if err != nil {
		return Caller{}, fmt.Errorf("authenticate: %w", err)
	}
	return Caller{Login: id.Login, TokenHash: hash}, nil
}

// foreignProvider is the "unauthorized" answer for a credential (a token or a
// grant) that another identity provider, or another issuer of the same one,
// issued: nothing is revoked, and the operator's old setting makes it work
// again. again says what the holder does.
func foreignProvider(credential, again string) error {
	return wire.Unauthorized("the " + credential + " was issued under another identity provider: " + again)
}

// checkAccount is the part of grantUsable that needs the broker and not the
// store: the identity row a grant or a code belongs to was admitted by the
// provider this broker runs ("unauthorized" otherwise, as for a login token),
// and that provider's policy still serves it ("forbidden" otherwise). It
// asks nobody. The token endpoint passes it to the store as the check of a
// transaction.
func (s *Service) checkAccount(id store.Identity) error {
	if id.Provider != s.provider.Name() {
		return foreignProvider("grant", "sign in again")
	}
	err := s.provider.Allowed(providerIdentity(id))
	if errors.Is(err, identity.ErrForeign) {
		return foreignProvider("grant", "sign in again")
	}
	if errors.Is(err, identity.ErrNotAllowed) {
		return wire.Forbidden("this login is not allowed on this broker")
	}
	if err != nil {
		return fmt.Errorf("check account: %w", err)
	}
	return nil
}

// grantUsable is the one check of whether a grant of the MCP facade may be
// used: the facade is on, the grant is not revoked and not expired, its
// resource is the current "<public URL>/mcp", the identity row of its login
// is held by the grant's account, the parent token (when it has one) is
// alive, the identity row's provider is the broker's and the provider's
// policy admits the login. It reads the store and makes no call. The errors
// are the ones a login token's check gives: "unauthorized" for what is gone
// or lasting, "forbidden" for a policy that denies the login.
func (s *Service) grantUsable(g store.Grant) error {
	if !s.cfg.OAuthEnabled() {
		return wire.Unauthorized("unknown token")
	}
	if !g.Live(s.now()) {
		return wire.Unauthorized("the grant was revoked or has expired")
	}
	if g.Resource != oauth.Resource(s.cfg.PublicURL) {
		return wire.Unauthorized("the grant was issued for another resource: sign in again")
	}
	id, err := s.store.GrantAccount(g)
	if errors.Is(err, store.ErrGrantRefused) {
		return wire.Unauthorized("the account of the grant changed: sign in again")
	}
	if err != nil {
		return fmt.Errorf("grant usable: %w", err)
	}
	return s.checkAccount(id)
}

// providerIdentity returns a stored identity as the identity provider takes
// it: the four members that say who it is and how it was admitted.
func providerIdentity(row store.Identity) identity.Identity {
	return identity.Identity{Login: row.Login, Provider: row.Provider, Subject: row.Subject, Via: row.Via}
}

// storeIdentity is the identity row that id names: the login, the account
// that holds it and how it was admitted.
func storeIdentity(id identity.Identity) store.Identity {
	return store.Identity{Login: id.Login, Provider: id.Provider, Subject: id.Subject, Via: id.Via}
}

// randomID returns prefix followed by n random bytes in unpadded base64url:
// the form of every token, code and id the broker makes up.
func randomID(prefix string, n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// newToken makes a login token and the row that stores it: "pbt_" followed
// by 32 random bytes in unpadded base64url, and its hash. Only the hash is
// stored, so the returned string is the one copy there is. With a token
// lifetime configured the token expires after it; otherwise it never does.
func (s *Service) newToken(login, label string) (string, store.Token, error) {
	token, err := randomID(TokenPrefix, tokenBytes)
	if err != nil {
		return "", store.Token{}, err
	}
	row := store.Token{Hash: identity.HashToken(token), Login: login, Label: label}
	if s.cfg.TokenTTL > 0 {
		row.Expires = s.now().Add(s.cfg.TokenTTL)
	}
	return token, row, nil
}

// IssueToken creates a login token (see newToken) for login, which must have
// an identity row, and returns it with the row that was stored. The token is
// for whoever holds the login at that moment; a login that has just been
// admitted gets its token from admit, in the transaction that records it.
func (s *Service) IssueToken(login, label string) (string, store.Token, error) {
	token, row, err := s.newToken(login, label)
	if err != nil {
		return "", store.Token{}, fmt.Errorf("issue token: %w", err)
	}
	stored, err := s.store.CreateToken(row)
	if err != nil {
		return "", store.Token{}, fmt.Errorf("issue token: %w", err)
	}
	return token, stored, nil
}

// admission is what admit recorded: the identity as stored and, by the
// credential asked for, the login token (its plain value and row) or the code
// row as stored.
type admission struct {
	Identity store.Identity
	Token    string
	Row      store.Token
	Code     store.Code
}

// admit records the login the provider admitted and issues its credential,
// and returns the credential with the identity row as stored.
//
// The credential is a login token (code nil) or the authorization code row
// code of the OAuth facade; the store records it in the transaction that
// records the identity, so it belongs to exactly the holder that was
// recorded: a second login of the same name with another subject, running
// next to this one, comes before both or after both. admit is the one caller
// of Store.Login and Store.LoginWithCode.
//
// A login that comes back with another subject or under another provider
// than its stored identity has changed hands. The same transaction then
// deletes every token, grant, code and session of the former holder, and
// admit writes the audit rows of the hand-over and ends the event streams of
// the deleted sessions. All of that happens with every caller shut out (see
// hold): no request that was let in for the former holder is still at work
// when the login is somebody else's, and none is let in until the streams are
// ended.
func (s *Service) admit(id identity.Identity, code *store.Code) (admission, error) {
	var (
		out admission
		row store.Token
	)
	if code == nil {
		// Made before the callers are shut out: nothing that can wait runs there.
		var err error
		out.Token, row, err = s.newToken(id.Login, labelLogin)
		if err != nil {
			return admission{}, err
		}
	}
	// Sealed before the callers are shut out, like the token: nothing that can
	// wait runs under the lock.
	refresh, err := s.sealRefresh(id)
	if err != nil {
		return admission{}, err
	}
	s.holders.Lock()
	defer s.holders.Unlock()
	in := store.Identity{Login: id.Login, Provider: id.Provider, Subject: id.Subject, Via: id.Via}
	var handover *store.Handover
	if code != nil {
		out.Identity, out.Code, handover, err = s.store.LoginWithCode(in, *code, refresh, s.oidc.protect())
	} else {
		out.Identity, out.Row, handover, err = s.store.Login(in, row, refresh, s.oidc.protect())
	}
	if errors.Is(err, store.ErrNameHeld) {
		if holder, gerr := s.store.GetIdentity(id.Login); gerr == nil {
			s.logNameHeld(id.Login, holder.Subject, id.Subject)
		}
		return admission{}, store.ErrNameHeld
	}
	if err != nil {
		return admission{}, err
	}
	if handover != nil {
		s.recordHandover(*handover, out.Identity.Provider)
		// The former holder's sessions are gone and so are its tokens: a
		// stream that still follows one of them ends here.
		for _, session := range handover.Sessions {
			s.closeSession(session, wire.Unauthorized(
				"this login belongs to another holder now: log in again"))
		}
	}
	return out, nil
}

// deviceFlow returns the device flow of the provider, or the error
// "unsupported" for a provider that has none.
func (s *Service) deviceFlow() (identity.DeviceFlow, error) {
	flow, ok := identity.DeviceFlowOf(s.provider)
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
// Once the provider admits the login, the reply carries a fresh login token:
// see admit, which also deals with a login that changed hands.
//
// The poll runs on a context the caller's going away does not cancel (detach),
// bounded to devicePollTimeout: once the provider granted the login the handle
// is spent, so a poll cut short between the grant and the identification would
// lose a login the user approved. The shutdown of the server still ends it.
func (s *Service) DevicePoll(ctx context.Context, req wire.DevicePollRequest) (wire.DevicePollReply, error) {
	flow, err := s.deviceFlow()
	if err != nil {
		return wire.DevicePollReply{}, err
	}
	pctx, cancel := detach(ctx, devicePollTimeout)
	defer cancel()
	id, pending, err := flow.Poll(pctx, req.Handle)
	switch {
	case errors.Is(err, identity.ErrUnknownHandle):
		return wire.DevicePollReply{}, wire.UnknownHandle(
			"unknown handle: it was never issued, has expired, was refused or was used already")
	case errors.Is(err, identity.ErrNotAllowed):
		s.logNotAllowed(err)
		return wire.DevicePollReply{}, wire.NotAllowed("this login is not allowed on this broker")
	case err != nil:
		return wire.DevicePollReply{}, fmt.Errorf("device poll: %w", err)
	case pending:
		return wire.DevicePollReply{Status: wire.DeviceStatusPending}, nil
	}

	adm, err := s.admit(id, nil)
	if errors.Is(err, store.ErrNameHeld) {
		return wire.DevicePollReply{}, wire.NotAllowed("this login is not allowed on this broker")
	}
	if err != nil {
		return wire.DevicePollReply{}, fmt.Errorf("device poll: %w", err)
	}
	s.recordLogin(adm.Identity)
	return wire.DevicePollReply{
		Status:    wire.DeviceStatusOK,
		Token:     adm.Token,
		Login:     adm.Identity.Login,
		ExpiresAt: timeOrNil(adm.Row.Expires),
	}, nil
}

// recordLogin writes the audit event and the log line of an admitted login.
func (s *Service) recordLogin(stored store.Identity) {
	s.auditEvent(loginEvent{Login: stored.Login, Provider: stored.Provider, Via: stored.Via})
	s.log.Info("login", "login", stored.Login, "provider", stored.Provider, "via", stored.Via)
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
	grants, err := s.store.RevokeToken(caller.TokenHash)
	if err != nil {
		if errors.Is(err, store.ErrUnknownToken) {
			return wire.Unauthorized("unknown token")
		}
		return fmt.Errorf("logout: %w", err)
	}
	s.auditEvent(tokenRevokeEvent{Login: caller.Login, Reason: reasonLogout})
	if grants > 0 {
		s.auditEvent(oauthRevokeEvent{Login: caller.Login, Reason: reasonLogout, Grants: grants})
	}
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
