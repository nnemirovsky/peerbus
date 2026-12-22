package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nnemirovsky/peerbus/internal/framing"
	"github.com/nnemirovsky/peerbus/internal/identity"
	"github.com/nnemirovsky/peerbus/internal/keys"
	"github.com/nnemirovsky/peerbus/internal/oidc"
	"github.com/nnemirovsky/peerbus/internal/seal"
	"github.com/nnemirovsky/peerbus/internal/store"
	"github.com/nnemirovsky/peerbus/internal/wire"
)

// OIDCRecheckOn reports whether the accounts of an OIDC broker are re-checked
// with the refresh tokens it stores. It is on unless DisableOIDCRecheck is set.
func (c Config) OIDCRecheckOn() bool { return !c.DisableOIDCRecheck }

// OIDCPolicy returns the access policy of the OIDC provider. A pin that is no
// "claim=value" entry, or names a claim twice, is left out here and refused by
// checkOIDC, so a Config that passed LoadConfig always parses.
func (c Config) OIDCPolicy() identity.OIDCPolicy {
	pins, _ := parsePins(c.OIDCRequiredClaims)
	return identity.OIDCPolicy{
		AllowedUsers:   c.OIDCAllowedUsers,
		DeniedUsers:    c.OIDCDeniedUsers,
		AllowedGroups:  c.OIDCAllowedGroups,
		AllowedDomains: c.OIDCAllowedDomains,
		Required:       pins,
		LoginClaim:     c.OIDCLoginClaim,
		GroupsClaim:    c.OIDCGroupsClaim,
	}
}

// parsePins reads the "claim=value" entries of PEERBUS_OIDC_REQUIRED_CLAIMS.
// The error never repeats an entry: its value is a pin the operator chose, but
// the entry may be mistyped into something that is not.
func parsePins(entries []string) (map[string]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	pins := make(map[string]string, len(entries))
	for _, entry := range entries {
		claim, value, ok := strings.Cut(entry, "=")
		if !ok || claim == "" || value == "" {
			return nil, errors.New("an entry is no claim=value pin")
		}
		if _, dup := pins[claim]; dup {
			return nil, errors.New("a claim is pinned twice")
		}
		pins[claim] = value
	}
	return pins, nil
}

// OIDCRedirectURL returns the callback of the browser login, which the
// operator registers at the issuer: the public URL and wire.PathOIDCCallback.
// It is empty without a public URL, and then there is no browser login.
func (c Config) OIDCRedirectURL() string {
	if c.PublicURL == "" {
		return ""
	}
	return strings.TrimSuffix(c.PublicURL, "/") + wire.PathOIDCCallback
}

// OIDCScopeList returns the scopes asked for after openid: the configured
// ones, or profile and email.
func (c Config) OIDCScopeList() []string {
	if len(c.OIDCScopes) == 0 {
		return []string{"profile", "email"}
	}
	return append([]string(nil), c.OIDCScopes...)
}

// OIDCAuthValues returns the extra parameters of the authorization request.
func (c Config) OIDCAuthValues() (url.Values, error) {
	values, err := oidc.ParseAuthParams(c.OIDCAuthParams)
	if err != nil {
		return nil, fmt.Errorf("broker config: %s: %w", EnvOIDCAuthParams, err)
	}
	return values, nil
}

// OIDCSealKey returns the key that seals the stored refresh tokens: nil when
// the re-check is off, an error when it is on and the key is missing or bad.
// The error names the variable and never repeats the value.
func (c Config) OIDCSealKey() (*seal.Key, error) {
	if !c.OIDCRecheckOn() {
		return nil, nil
	}
	if c.OIDCKey == "" {
		return nil, fmt.Errorf("broker config: %s is required while the oidc re-check is on: it seals the "+
			"issuer's refresh tokens at rest (set it to 32 random bytes in base64, or set %s=off)",
			EnvOIDCKey, EnvOIDCRecheck)
	}
	key, err := seal.ParseKey(c.OIDCKey)
	if err != nil {
		return nil, fmt.Errorf("broker config: %s: %w", EnvOIDCKey, err)
	}
	return key, nil
}

// checkOIDC refuses an OIDC configuration that cannot work. No error repeats
// a value.
func (c Config) checkOIDC() error {
	if c.OIDCClientID == "" {
		return fmt.Errorf("broker config: %s needs %s, the client id of the broker at the issuer",
			EnvOIDCIssuer, EnvOIDCClientID)
	}
	if err := oidc.ValidIssuer(c.OIDCIssuer); err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvOIDCIssuer, err)
	}
	for _, s := range c.OIDCScopes {
		if !oidc.ValidScopeToken(s) {
			return fmt.Errorf("broker config: %s: a scope is no scope token", EnvOIDCScopes)
		}
	}
	if _, err := c.OIDCAuthValues(); err != nil {
		return err
	}
	if _, err := parsePins(c.OIDCRequiredClaims); err != nil {
		return fmt.Errorf("broker config: %s: %w", EnvOIDCRequiredClaims, err)
	}
	if err := c.OIDCPolicy().Validate(); err != nil {
		return fmt.Errorf("broker config: the oidc access rules (%s, %s, %s, %s, %s, %s, %s): %w",
			EnvOIDCAllowedUsers, EnvOIDCDeniedUsers, EnvOIDCAllowedGroups, EnvOIDCAllowedDomains,
			EnvOIDCRequiredClaims, EnvOIDCLoginClaim, EnvOIDCGroupsClaim, err)
	}
	if c.StaticKeys != "" {
		// Only the syntax: an OIDC broker has no login list to compare with.
		if _, err := keys.ParseStatic(c.StaticKeys); err != nil {
			return fmt.Errorf("broker config: %s: %w", EnvStaticKeys, err)
		}
	}
	if !c.OIDCRecheckOn() && c.TokenTTL <= 0 {
		return fmt.Errorf("broker config: %s=off needs %s: without the re-check the lifetime of a login token "+
			"is the only bound on the access of an account the issuer disabled", EnvOIDCRecheck, EnvTokenTTL)
	}
	if _, err := c.OIDCSealKey(); err != nil {
		return err
	}
	return nil
}

// ProviderWarnings lists the settings that do nothing on the provider the
// configuration selects: a variable of another provider, or the OIDC key
// while the re-check is off. A shared environment file keeps working, so none
// is fatal. Each warning names variables, never values.
func (c Config) ProviderWarnings() []string {
	name, err := c.Provider()
	if err != nil {
		return nil
	}
	var warnings []string
	if name != identity.ProviderOIDC {
		return ignoredWarning(warnings, name, []setting{
			{EnvOIDCClientID, c.OIDCClientID != ""},
			{EnvOIDCClientSecret, c.OIDCClientSecret != ""},
			{EnvOIDCScopes, len(c.OIDCScopes) > 0},
			{EnvOIDCAuthParams, c.OIDCAuthParams != ""},
			{EnvOIDCLoginClaim, c.OIDCLoginClaim != ""},
			{EnvOIDCGroupsClaim, c.OIDCGroupsClaim != ""},
			{EnvOIDCAllowedUsers, len(c.OIDCAllowedUsers) > 0},
			{EnvOIDCDeniedUsers, len(c.OIDCDeniedUsers) > 0},
			{EnvOIDCAllowedGroups, len(c.OIDCAllowedGroups) > 0},
			{EnvOIDCAllowedDomains, len(c.OIDCAllowedDomains) > 0},
			{EnvOIDCRequiredClaims, len(c.OIDCRequiredClaims) > 0},
			{EnvOIDCKey, c.OIDCKey != ""},
		})
	}
	warnings = ignoredWarning(warnings, name, []setting{
		{EnvGitHubAllowedOrgs, len(c.GitHubAllowedOrgs) > 0},
		{EnvGitHubAllowedUsers, len(c.GitHubAllowedUsers) > 0},
		{EnvGitHubDeniedUsers, len(c.GitHubDeniedUsers) > 0},
		{EnvGitHubOrgToken, c.GitHubOrgToken != ""},
		{EnvGitHubURL, c.GitHubURL != ""},
		{EnvGitHubAPIURL, c.GitHubAPIURL != ""},
	})
	if !c.OIDCRecheckOn() {
		warnings = append(warnings, "the oidc re-check is off: no refresh token is stored, so an account the issuer "+
			"disables keeps its access until its tokens expire ("+EnvTokenTTL+")")
		if c.OIDCKey != "" {
			warnings = append(warnings, EnvOIDCKey+" is set but the re-check is off, so nothing is sealed with it")
		}
	}
	return warnings
}

// setting is a variable and whether the configuration sets it.
type setting struct {
	env string
	set bool
}

// ignoredWarning appends to warnings one line that names the variables of
// settings that are set and that the provider name ignores. It appends
// nothing when none is set.
func ignoredWarning(warnings []string, provider string, settings []setting) []string {
	var named []string
	for _, v := range settings {
		if v.set {
			named = append(named, v.env)
		}
	}
	if len(named) == 0 {
		return warnings
	}
	return append(warnings, fmt.Sprintf("%s set but this broker runs the %s provider, which ignores them",
		strings.Join(named, ", "), provider))
}

// oidcState is what a service keeps for an OIDC provider: the key that seals
// the stored refresh tokens and the issuer whose accounts own their login
// names.
type oidcState struct {
	// key seals the refresh tokens. It is nil while the re-check is off.
	key *seal.Key
	// issuer is the issuer of the provider, "" for another provider, and host
	// the host of its address, which the pages name.
	issuer string
	host   string
	// issParam is set when the issuer says it sends the iss parameter with
	// every authorization response (RFC 9207), so a callback without it is
	// refused.
	issParam bool
	// scopes are the scopes the broker asks the issuer for, separated by
	// spaces, which the choose page names.
	scopes string
}

// owns reports whether subject is of an account of the issuer the broker runs.
func (o oidcState) owns(subject string) bool {
	return o.issuer != "" && identity.OwnsOIDCSubject(o.issuer, subject)
}

// protect returns the NameRule of the logins this broker admits: on an OIDC
// broker the accounts of its issuer keep their names (see store.NameRule).
func (o oidcState) protect() store.NameRule {
	if o.issuer == "" {
		return store.NameRule{}
	}
	return store.NameRule{Protect: identity.OIDCSubjectPrefix(o.issuer)}
}

// newOIDCState builds the OIDC state of a service from its provider and
// configuration. It is the zero state for any other provider.
func newOIDCState(cfg Config, provider identity.Provider) (oidcState, error) {
	p, ok := provider.(*identity.OIDC)
	if !ok {
		return oidcState{}, nil
	}
	key, err := cfg.OIDCSealKey()
	if err != nil {
		return oidcState{}, err
	}
	st := oidcState{
		key: key, issuer: p.Issuer(), issParam: p.Discovery().IssParameter(),
		scopes: strings.Join(p.Scopes(), " "),
	}
	if u, err := url.Parse(st.issuer); err == nil {
		st.host = u.Host
	}
	return st, nil
}

// refreshAAD is the additional data a refresh token is sealed under: its
// generation, the provider and the subject, so a row never opens for another
// account or another generation.
func refreshAAD(generation, provider, subject string) []byte {
	return []byte("peerbus-oidc-refresh|" + generation + "|" + provider + "|" + subject)
}

// refreshGenerationBytes is the size of a generation id.
const refreshGenerationBytes = 16

// sealRefresh seals the refresh token an identity carries under a new
// generation. It returns nil for an identity without one.
func (s *Service) sealRefresh(id identity.Identity) (*store.SealedRefresh, error) {
	if id.Upstream == nil || id.Upstream.RefreshToken == "" {
		return nil, nil
	}
	if s.oidc.key == nil {
		return nil, errors.New("seal refresh token: this broker has no key for it")
	}
	generation, err := randomID("", refreshGenerationBytes)
	if err != nil {
		return nil, fmt.Errorf("seal refresh token: %w", err)
	}
	sealed, err := s.oidc.key.Seal([]byte(id.Upstream.RefreshToken), refreshAAD(generation, id.Provider, id.Subject))
	if err != nil {
		return nil, fmt.Errorf("seal refresh token: %w", err)
	}
	return &store.SealedRefresh{ID: generation, Sealed: sealed}, nil
}

// openRefresh opens a stored refresh token. The error never holds the token.
func (s *Service) openRefresh(row store.RefreshRow) (string, error) {
	if s.oidc.key == nil {
		return "", seal.ErrOpen
	}
	plain, err := s.oidc.key.Open(row.Sealed, refreshAAD(row.ID, row.Provider, row.Subject))
	if err != nil {
		return "", seal.ErrOpen
	}
	return string(plain), nil
}

// UnopenableRefresh counts the stored refresh tokens of the current issuer
// that the broker's key does not open (a key that was rotated or replaced):
// those logins are not re-checked until they log in again. The broker logs it
// at start. With the re-check off the broker has no key and opens nothing, so
// there is nothing to count.
func (s *Service) UnopenableRefresh() (int, error) {
	if s.provider.Name() != identity.ProviderOIDC || !s.cfg.OIDCRecheckOn() {
		return 0, nil
	}
	rows, err := s.store.ListRefresh(identity.ProviderOIDC)
	if err != nil {
		return 0, fmt.Errorf("count the stored refresh tokens: %w", err)
	}
	n := 0
	for _, row := range rows {
		if !s.oidc.owns(row.Subject) {
			continue
		}
		if _, err := s.openRefresh(row); err != nil {
			n++
		}
	}
	return n, nil
}

// logNotAllowed logs why the provider refused a login. A refusal for a login
// claim that is no peer login names the claim and the value through
// framing.Field: the value is the issuer's, and may hold anything. Any other
// refusal is logged by the provider with its login.
func (s *Service) logNotAllowed(err error) {
	var lce *identity.LoginClaimError
	switch {
	case errors.As(err, &lce):
		s.log.Warn("login refused: the login claim is no peer login: set PEERBUS_OIDC_LOGIN_CLAIM to a claim that is",
			"claim", framing.Field(lce.Claim), "value", framing.Field(lce.Value))
	case errors.Is(err, identity.ErrNoRefreshToken):
		s.log.Warn("login refused: the issuer sent no refresh token: set PEERBUS_OIDC_AUTH_PARAMS to the issuer's own" +
			" parameter for offline access, or turn the re-check off")
	}
}

// logNameHeld logs a login refused because another account of the issuer
// holds its name: the login and a short hash of each subject, which an
// operator can match with `peerbus token list`, never a token.
func (s *Service) logNameHeld(login, holderSubject, newcomerSubject string) {
	s.log.Warn("login refused: the name is held by another account of the issuer; "+
		"release it with `peerbus token revoke --login` to let the newcomer have it",
		"login", framing.Field(login), "holder", shortHash(holderSubject), "newcomer", shortHash(newcomerSubject))
}

// shortHash returns the first eight hex digits of the hash of a subject.
func shortHash(subject string) string {
	return identity.HashToken(subject)[:8]
}

// StallLimit is how long a login whose refresh answer was lost stays stalled
// (not asked again) before its tokens and grants end (recheck_stalled).
const StallLimit = 24 * time.Hour

// stalledLogin is a login whose re-check stands stalled, and when its access
// ends if it does not log in again.
type stalledLogin struct {
	login string
	since time.Time
	ends  time.Time
}

// recheckRound collects what one round of RecheckRefresh found out that needs
// a warning, so each kind of trouble is one log line however many logins it
// concerns.
type recheckRound struct {
	unopenable int
	undecided  map[string]int
	stalled    []stalledLogin
}

// undecide counts a login whose answer decided nothing, under the kind of the
// answer.
func (r *recheckRound) undecide(kind string) {
	if r.undecided == nil {
		r.undecided = make(map[string]int)
	}
	r.undecided[kind]++
}

// warn writes the round's warnings: one line per kind of undecided answer,
// one for the rows the key does not open and one per stalled login. The
// kinds are fixed texts (a status and a known error code at most), never a
// reply of the issuer.
func (r *recheckRound) warn(log *slog.Logger, host string) {
	kinds := make([]string, 0, len(r.undecided))
	for kind := range r.undecided {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	for _, kind := range kinds {
		log.Warn("oidc re-check: an answer decided nothing, the logins it concerns keep their access",
			"issuer", host, "reason", kind, "logins", r.undecided[kind])
	}
	if r.unopenable > 0 {
		log.Warn("oidc re-check: stored refresh tokens do not open with the key and are skipped: "+
			"those logins are not re-checked until they log in again", "issuer", host, "logins", r.unopenable)
	}
	for _, st := range r.stalled {
		log.Warn("oidc re-check: the refresh answer of a login was lost and the issuer is not asked again: "+
			"its tokens and grants end then unless it logs in again",
			"issuer", host, "login", st.login, "since", st.since.UTC().Format(time.RFC3339),
			"ends", st.ends.UTC().Format(time.RFC3339))
	}
}

// RecheckRefresh asks the issuer, with the refresh token each OIDC login
// stored, whether the account still holds, and revokes the ones it does not.
// It does nothing for another provider or with the re-check off.
//
// Each stored row of the current issuer is asked about in turn, with no hold
// and no lock of the broker held while the issuer is called. A verdict is
// applied to the account (provider and subject) and the refresh generation it
// was decided about: a login or a hand-over in between makes it stale, and a
// stale verdict changes nothing.
//
//   - Confirmed: the identity's via and check time move, and a rotated
//     refresh token is stored under a new generation.
//   - Revoke: the login's tokens, grants and stored token end for the reason
//     (token_revoke, and oauth_revoke when grants ended). Only a verdict
//     account_changed releases the login name. An invalid_grant is not a
//     revocation when the request before it got no answer: the issuer may
//     have rotated the token without us hearing, so the row is stalled, not
//     asked again, and revoked as recheck_stalled once it has been stalled
//     for the stall limit. An answer that lacks nothing but the groups claim
//     is a policy_denied when an earlier answer about the same login carried
//     that claim: the account is in no group any more.
//   - Undecided: nothing is revoked and a warning says so once per round and
//     kind. The rotated token of any 200 answer is stored all the same, with
//     the stored via and check time, because the issuer spent the old one,
//     and any 200 clears the unanswered mark. A request that got no answer
//     marks the row unanswered.
//
// The error joins the failures of the store.
func (s *Service) RecheckRefresh(ctx context.Context) error {
	checker, ok := s.provider.(identity.RefreshChecker)
	if !ok || !s.cfg.OIDCRecheckOn() {
		return nil
	}
	rows, err := s.store.ListRefresh(s.provider.Name())
	if err != nil {
		return fmt.Errorf("oidc re-check: %w", err)
	}
	var round recheckRound
	var errs []error
	for _, row := range rows {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if err := s.recheckRow(ctx, checker, row, &round); err != nil {
			errs = append(errs, err)
		}
	}
	round.warn(s.log, s.oidc.host)
	return errors.Join(errs...)
}

// recheckRow re-checks one stored refresh token.
func (s *Service) recheckRow(ctx context.Context, checker identity.RefreshChecker, row store.RefreshRow, round *recheckRound) error {
	if !s.oidc.owns(row.Subject) {
		// An account of another issuer is refused on every use, and its token
		// must not go to this one.
		return nil
	}
	id := identity.Identity{Login: row.Login, Provider: row.Provider, Subject: row.Subject, Via: row.Via}
	if row.State == store.RefreshStalled {
		if s.now().Sub(row.StateAt) >= s.stallLimit {
			return s.revokeRechecked(id, row, reasonRecheckStalled)
		}
		round.stalled = append(round.stalled, stalledLogin{login: row.Login, since: row.StateAt, ends: row.StateAt.Add(s.stallLimit)})
		return nil
	}
	token, err := s.openRefresh(row)
	if err != nil {
		round.unopenable++
		return nil
	}
	return s.applyRecheck(id, row, checker.CheckRefresh(ctx, id, token), round)
}

// applyRecheck applies the verdict about row to the store.
func (s *Service) applyRecheck(id identity.Identity, row store.RefreshRow, result identity.RefreshResult, round *recheckRound) error {
	if result.Verdict == identity.Undecided && result.LacksGroups != "" && result.LacksGroups == row.GroupsClaim {
		// An earlier answer about this login carried the groups claim, so the
		// issuer sends it on a refresh and leaves it out for an account with
		// no group.
		result.Verdict, result.Reason = identity.Revoke, identity.ReasonPolicyDenied
	}
	switch result.Verdict {
	case identity.Confirmed:
		return s.storeRotation(id, row, result.Rotated,
			store.RefreshUpdate{Via: result.Via, Checked: true, State: store.RefreshNormal, GroupsClaim: result.SentGroups})
	case identity.Revoke:
		if result.Reason == identity.ReasonIssuerRefused && row.State == store.RefreshUnanswered {
			// The request before this one got no answer, so the token may
			// have been rotated and lost: this is no proof that the account
			// is gone.
			if err := s.storeRotation(id, row, nil, store.RefreshUpdate{State: store.RefreshStalled}); err != nil {
				return err
			}
			now := s.now()
			round.stalled = append(round.stalled, stalledLogin{login: row.Login, since: now, ends: now.Add(s.stallLimit)})
			return nil
		}
		// The provider's reasons are the store's words (pinned by a test).
		return s.revokeRechecked(id, row, result.Reason)
	}
	var err error
	switch {
	case result.Rotated != nil || result.Answered:
		// A 200 that decides nothing still stores the token it rotated to and
		// clears unanswered: the token the row then holds is the live one, so
		// a later invalid_grant is the issuer's word again. It revokes
		// nothing.
		err = s.storeRotation(id, row, result.Rotated,
			store.RefreshUpdate{State: store.RefreshNormal, GroupsClaim: result.SentGroups})
	case result.NoAnswer:
		err = s.storeRotation(id, row, nil, store.RefreshUpdate{State: store.RefreshUnanswered})
	}
	round.undecide(undecidedKind(result))
	return err
}

// undecidedKind names why an answer decided nothing. It is the provider's own
// fixed text (a status and a known error code at most), never a reply.
func undecidedKind(result identity.RefreshResult) string {
	switch {
	case result.NoAnswer:
		return "the request got no answer"
	case result.Err != nil:
		return framing.Field(result.Err.Error())
	}
	return "no decision"
}

// storeRotation writes what a re-check found out about row. A rotated token
// is sealed under a new generation first. A row that moved on meanwhile (a
// login, a hand-over) is not an error. A write that fails after the issuer
// rotated the token leaves the old generation stored, which the issuer
// refuses at the next round: the login is then revoked (it fails closed) and
// logs in again. The log line says so.
func (s *Service) storeRotation(id identity.Identity, row store.RefreshRow, rotated *identity.Upstream, u store.RefreshUpdate) error {
	if rotated != nil {
		next, err := s.sealRefresh(identity.Identity{Provider: id.Provider, Subject: id.Subject, Upstream: rotated})
		if err != nil {
			s.log.Error("oidc re-check: the rotated refresh token was not sealed, so the stored one is stale: "+
				"the next round revokes the login if the issuer rotates tokens", "login", row.Login)
		} else {
			u.Next = next
		}
	}
	err := s.store.RotateRefresh(row, u, s.now())
	if err == nil || errors.Is(err, store.ErrStale) || errors.Is(err, store.ErrUnknownIdentity) {
		return nil
	}
	s.log.Error("oidc re-check: the answer was not stored, so a rotated refresh token is lost: "+
		"the next round revokes the login if the issuer rotates tokens", "login", row.Login, "err", err)
	return fmt.Errorf("oidc re-check: %w", err)
}

// revokeRechecked revokes the login of row for reason, if it still is the
// account and the generation the re-check decided about, and records it in
// the audit log.
func (s *Service) revokeRechecked(id identity.Identity, row store.RefreshRow, reason string) error {
	result, err := s.store.RevokeTokensOf(storeIdentity(id), reason, row.ID)
	if errors.Is(err, store.ErrUnknownIdentity) || errors.Is(err, store.ErrStale) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("oidc re-check: %w", err)
	}
	s.auditEvent(tokenRevokeEvent{Login: id.Login, Reason: reason})
	s.log.Info("tokens revoked", "login", id.Login, "reason", reason, "tokens", result.Tokens,
		"issuer", s.oidc.host, "name_released", result.Released)
	if result.Grants > 0 {
		s.auditEvent(oauthRevokeEvent{Login: id.Login, Reason: reason, Grants: result.Grants})
		s.log.Info("oauth grants revoked", "login", id.Login, "reason", reason, "grants", result.Grants)
	}
	return nil
}
