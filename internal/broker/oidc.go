package broker

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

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
		var named []string
		for _, v := range []struct {
			env string
			set bool
		}{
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
		} {
			if v.set {
				named = append(named, v.env)
			}
		}
		if len(named) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s set but this broker runs the %s provider, which ignores them",
				strings.Join(named, ", "), name))
		}
		return warnings
	}
	var named []string
	for _, v := range []struct {
		env string
		set bool
	}{
		{EnvGitHubAllowedOrgs, len(c.GitHubAllowedOrgs) > 0},
		{EnvGitHubAllowedUsers, len(c.GitHubAllowedUsers) > 0},
		{EnvGitHubDeniedUsers, len(c.GitHubDeniedUsers) > 0},
		{EnvGitHubOrgToken, c.GitHubOrgToken != ""},
		{EnvGitHubURL, c.GitHubURL != ""},
		{EnvGitHubAPIURL, c.GitHubAPIURL != ""},
	} {
		if v.set {
			named = append(named, v.env)
		}
	}
	if len(named) > 0 {
		warnings = append(warnings, fmt.Sprintf("%s set but this broker runs the oidc provider, which ignores them",
			strings.Join(named, ", ")))
	}
	if !c.OIDCRecheckOn() {
		warnings = append(warnings, "the oidc re-check is off: no refresh token is stored, so an account the issuer "+
			"disables keeps its access until its tokens expire ("+EnvTokenTTL+")")
		if c.OIDCKey != "" {
			warnings = append(warnings, EnvOIDCKey+" is set but the re-check is off, so nothing is sealed with it")
		}
	}
	return warnings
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
}

// protect returns the NameRule of the logins this broker admits: on an OIDC
// broker the accounts of its issuer keep their names (see store.NameRule).
func (o oidcState) protect() store.NameRule {
	if o.issuer == "" {
		return store.NameRule{}
	}
	return store.NameRule{Protect: o.issuer + "#"}
}

// newOIDCState builds the OIDC state of a service from its provider and
// configuration. It is the zero state for any other provider.
func newOIDCState(cfg Config, provider identity.Provider) (oidcState, error) {
	if provider.Name() != identity.ProviderOIDC {
		return oidcState{}, nil
	}
	key, err := cfg.OIDCSealKey()
	if err != nil {
		return oidcState{}, err
	}
	var st oidcState
	st.key = key
	if p, ok := provider.(interface{ Issuer() string }); ok {
		st.issuer = p.Issuer()
		if u, err := url.Parse(st.issuer); err == nil {
			st.host = u.Host
		}
	}
	if p, ok := provider.(interface{ Discovery() *oidc.Discovery }); ok {
		st.issParam = p.Discovery().IssParameter()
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
// at start.
func (s *Service) UnopenableRefresh() (int, error) {
	if s.provider.Name() != identity.ProviderOIDC {
		return 0, nil
	}
	rows, err := s.store.ListRefresh(identity.ProviderOIDC)
	if err != nil {
		return 0, fmt.Errorf("count the stored refresh tokens: %w", err)
	}
	n := 0
	for _, row := range rows {
		if s.oidc.issuer != "" && !strings.HasPrefix(row.Subject, s.oidc.issuer+"#") {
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
	if errors.As(err, &lce) {
		s.log.Warn("login refused: the login claim is no peer login",
			"claim", framing.Field(lce.Claim), "value", framing.Field(lce.Value))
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
