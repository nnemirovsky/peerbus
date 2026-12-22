package store

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The grants, codes, tokens and clients of the MCP OAuth facade. The store
// never sees a code or a token, only its hash, and never makes one: the
// broker passes the hashes, the lifetimes and the caps in.

// Why a grant was revoked (Grant.RevokedReason).
const (
	// RevokedClient is a revocation by the client (RFC 7009).
	RevokedClient = "client"
	// RevokedLogout is the logout of the login token a grant was pasted from.
	RevokedLogout = "logout"
	// RevokedRefreshReuse is a rotated refresh token presented again after
	// the grace.
	RevokedRefreshReuse = "refresh_reuse"
	// RevokedCodeReuse is a used code presented again with its own bindings.
	RevokedCodeReuse = "code_reuse"
	// RevokedOperator is `peerbus token revoke`.
	RevokedOperator = "operator"
	// RevokedLeftOrg is the re-check of the GitHub membership.
	RevokedLeftOrg = "left_org"
	// RevokedSuperseded is a grant beyond MaxGrants revoking the oldest.
	RevokedSuperseded = "superseded"
	// RevokedParentGone is the sweeper finding the login token a grant was
	// pasted from gone or revoked without a logout having revoked the grant:
	// the token expired and was pruned, or a static token left the
	// configuration.
	RevokedParentGone = "parent_gone"
)

// The kinds of a grant's token (GrantToken.Kind).
const (
	// KindAccess is an access token.
	KindAccess = "access"
	// KindRefresh is a refresh token.
	KindRefresh = "refresh"
)

// Refusals of the OAuth store calls. ErrGrantInvalid, ErrBindingMismatch,
// ErrResourceMismatch, ErrCodeReused and ErrGrantRefused name the step of the
// token endpoint that refused (see ExchangeCode and Refresh).
var (
	// ErrUnknownClient is returned when no client row has the id.
	ErrUnknownClient = errors.New("store: unknown oauth client")
	// ErrUnknownGrant is returned when no grant row has the id.
	ErrUnknownGrant = errors.New("store: unknown oauth grant")
	// ErrClientLimit is returned by RegisterClient at the cap when no client
	// can be evicted.
	ErrClientLimit = errors.New("store: oauth client limit reached")
	// ErrGrantInvalid is a code that is unknown or expired, or a refresh
	// token that is unknown, not a refresh token, revoked, expired, of a
	// revoked or expired grant, or rotated moments ago (inside the grace).
	ErrGrantInvalid = errors.New("store: oauth code or token invalid")
	// ErrBindingMismatch is a client id, redirect URI or verifier that is not
	// the one the code or the grant was made for. Nothing changed.
	ErrBindingMismatch = errors.New("store: oauth request does not match the code or grant")
	// ErrResourceMismatch is a resource that is not the code's or the
	// grant's. Nothing changed.
	ErrResourceMismatch = errors.New("store: oauth resource does not match")
	// ErrCodeReused is a used code presented again with its own bindings. The
	// grant made from it was revoked, and the revoked grant is returned with
	// the error.
	ErrCodeReused = errors.New("store: oauth code already used")
	// ErrTokenReused is a rotated refresh token presented again after the
	// grace. Its grant was revoked, and the revoked grant is returned with
	// the error.
	ErrTokenReused = errors.New("store: oauth refresh token already used")
	// ErrGrantRefused is a code or grant whose account does not pass: the
	// identity row is gone or held by another subject, the parent token is
	// gone, revoked or expired, the resource is not the current one, or the
	// broker's check refused it. Nothing changed.
	ErrGrantRefused = errors.New("store: oauth grant refused")
)

// Client is one OAuth client registered by dynamic client registration.
type Client struct {
	ID              string
	Name            string
	RedirectURIs    []string
	ApplicationType string
	Created         time.Time
	// LastUsed is the latest authorization request or code exchange of the
	// client, zero before the first.
	LastUsed time.Time
	// Exchanged is whether a code of the client was ever exchanged.
	Exchanged bool
}

// Code is one authorization code row.
type Code struct {
	Hash        string
	ClientID    string
	ClientName  string
	RedirectURI string
	// Challenge is the PKCE S256 challenge the code is bound to.
	Challenge string
	Resource  string
	Scope     string
	Login     string
	Provider  string
	Subject   string
	// Parent is the hash of the login token the code was pasted from, empty
	// for a GitHub sign-in.
	Parent string
	// Method is "github", "oidc" or "token".
	Method  string
	Created time.Time
	Expires time.Time
	// Used is when the code was exchanged, zero while it is not.
	Used time.Time
	// GrantID is the grant made from the code once it is used.
	GrantID string
}

// Grant is one refresh family.
type Grant struct {
	ID         string
	ClientID   string
	ClientName string
	Login      string
	Provider   string
	Subject    string
	// Parent is the hash of the login token the grant was pasted from.
	Parent   string
	Resource string
	Scope    string
	Method   string
	Created  time.Time
	// Expires is the expiry of the current refresh token, capped by the
	// token TTL.
	Expires time.Time
	// Revoked is when the grant was revoked, zero while it is active.
	Revoked       time.Time
	RevokedReason string
}

// Live reports whether the grant is neither revoked nor expired at now.
func (g Grant) Live(now time.Time) bool {
	return g.Revoked.IsZero() && now.Before(g.Expires)
}

// GrantToken is the row of an access or refresh token of a grant.
type GrantToken struct {
	Hash    string
	GrantID string
	// Kind is KindAccess or KindRefresh.
	Kind    string
	Created time.Time
	Expires time.Time
	// Used is when a refresh token was rotated, zero while it was not.
	Used    time.Time
	Revoked time.Time
}

// Expired reports whether the token's lifetime has ended at now.
func (t GrantToken) Expired(now time.Time) bool { return !now.Before(t.Expires) }

const clientColumns = `id, name, redirect_uris, application_type, created, last_used, exchanged`

func scanClient(row scanner) (Client, error) {
	var c Client
	var uris string
	var created, lastUsed, exchanged int64
	if err := row.Scan(&c.ID, &c.Name, &uris, &c.ApplicationType, &created, &lastUsed, &exchanged); err != nil {
		return Client{}, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return Client{}, fmt.Errorf("redirect uris of client %q: %w", c.ID, err)
	}
	c.Created = fromNanos(created)
	c.LastUsed = fromNanos(lastUsed)
	c.Exchanged = exchanged != 0
	return c, nil
}

const codeColumns = `hash, client_id, client_name, redirect_uri, code_challenge, resource, scope,
	login, provider, subject, parent, method, created, expires, used, grant_id`

func scanCode(row scanner) (Code, error) {
	var c Code
	var created, expires, used int64
	err := row.Scan(&c.Hash, &c.ClientID, &c.ClientName, &c.RedirectURI, &c.Challenge, &c.Resource, &c.Scope,
		&c.Login, &c.Provider, &c.Subject, &c.Parent, &c.Method, &created, &expires, &used, &c.GrantID)
	if err != nil {
		return Code{}, err
	}
	c.Created = fromNanos(created)
	c.Expires = fromNanos(expires)
	c.Used = fromNanos(used)
	return c, nil
}

const grantColumns = `id, client_id, client_name, login, provider, subject, parent, resource, scope, method,
	created, expires, revoked, revoked_reason`

func scanGrant(row scanner) (Grant, error) {
	var g Grant
	var created, expires, revoked int64
	err := row.Scan(&g.ID, &g.ClientID, &g.ClientName, &g.Login, &g.Provider, &g.Subject, &g.Parent,
		&g.Resource, &g.Scope, &g.Method, &created, &expires, &revoked, &g.RevokedReason)
	if err != nil {
		return Grant{}, err
	}
	g.Created = fromNanos(created)
	g.Expires = fromNanos(expires)
	g.Revoked = fromNanos(revoked)
	return g, nil
}

const grantTokenColumns = `hash, grant_id, kind, created, expires, used, revoked`

func scanGrantToken(row scanner) (GrantToken, error) {
	var t GrantToken
	var created, expires, used, revoked int64
	if err := row.Scan(&t.Hash, &t.GrantID, &t.Kind, &created, &expires, &used, &revoked); err != nil {
		return GrantToken{}, err
	}
	t.Created = fromNanos(created)
	t.Expires = fromNanos(expires)
	t.Used = fromNanos(used)
	t.Revoked = fromNanos(revoked)
	return t, nil
}

// clientUsedOrder is the order of eviction: the least recently used client,
// a client that was never used counting from its registration.
const clientUsedOrder = `CASE WHEN last_used = 0 THEN created ELSE last_used END ASC, created ASC, rowid ASC`

// RegisterClient stores a client registered by DCR. The Created time is the
// store's current time; the LastUsed and Exchanged fields of the argument are
// ignored. A client id that is already stored is an error.
//
// With maxClients above 0 and that many clients stored, the least recently
// used client that has no unexpired code and no live grant is deleted in the
// same transaction. ErrClientLimit when every client has one.
func (s *Store) RegisterClient(c Client, maxClients int) (Client, error) {
	if err := s.ready(); err != nil {
		return Client{}, err
	}
	if c.ID == "" || len(c.RedirectURIs) == 0 {
		return Client{}, fmt.Errorf("register client: id and redirect uris are required")
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return Client{}, fmt.Errorf("register client: %w", err)
	}
	now := toNanos(s.now())
	var stored Client
	err = withTx(s.db, func(tx *sql.Tx) error {
		if maxClients > 0 {
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM oauth_clients`).Scan(&n); err != nil {
				return err
			}
			if n >= maxClients {
				if err := evictClient(tx, now); err != nil {
					return err
				}
			}
		}
		var err error
		stored, err = scanClient(tx.QueryRow(`
			INSERT INTO oauth_clients (id, name, redirect_uris, application_type, created, last_used, exchanged)
			VALUES (?, ?, ?, ?, ?, 0, 0)
			RETURNING `+clientColumns,
			c.ID, c.Name, string(uris), c.ApplicationType, now))
		return err
	})
	if errors.Is(err, ErrClientLimit) {
		return Client{}, err
	}
	if err != nil {
		return Client{}, fmt.Errorf("register client: %w", err)
	}
	return stored, nil
}

// evictClient deletes the least recently used client with no unexpired code
// and no live grant, or returns ErrClientLimit.
func evictClient(tx *sql.Tx, now int64) error {
	res, err := tx.Exec(`
		DELETE FROM oauth_clients WHERE id = (
			SELECT id FROM oauth_clients c
			WHERE `+clientIdle("c.id")+`
			ORDER BY `+clientUsedOrder+` LIMIT 1)`, now, now)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrClientLimit
	}
	return nil
}

// clientIdle is the condition "the client has no unexpired code and no live
// grant". It takes the current time twice.
func clientIdle(id string) string {
	return `NOT EXISTS (SELECT 1 FROM oauth_codes k WHERE k.client_id = ` + id + ` AND k.expires > ?)
		AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.client_id = ` + id + ` AND g.revoked = 0 AND g.expires > ?)`
}

// GetClient returns the client with the id, or ErrUnknownClient.
func (s *Store) GetClient(id string) (Client, error) {
	if err := s.ready(); err != nil {
		return Client{}, err
	}
	c, err := scanClient(s.db.QueryRow(`SELECT `+clientColumns+` FROM oauth_clients WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrUnknownClient
	}
	if err != nil {
		return Client{}, fmt.Errorf("get client: %w", err)
	}
	return c, nil
}

// TouchClient records that an authorization request named the client, or,
// with exchanged, that a code of it was exchanged. A client that is not
// stored (a metadata document client, an evicted one) changes nothing.
func (s *Store) TouchClient(id string, exchanged bool) error {
	if err := s.ready(); err != nil {
		return err
	}
	query := `UPDATE oauth_clients SET last_used = ? WHERE id = ?`
	if exchanged {
		query = `UPDATE oauth_clients SET last_used = ?, exchanged = 1 WHERE id = ?`
	}
	if _, err := s.db.Exec(query, toNanos(s.now()), id); err != nil {
		return fmt.Errorf("touch client: %w", err)
	}
	return nil
}

// insertCode writes a code row for the account named in c and returns it as
// stored. Created is the store's time.
func insertCode(tx *sql.Tx, c Code, now int64) (Code, error) {
	return scanCode(tx.QueryRow(`
		INSERT INTO oauth_codes (hash, client_id, client_name, redirect_uri, code_challenge, resource, scope,
			login, provider, subject, parent, method, created, expires, used, grant_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '')
		RETURNING `+codeColumns,
		c.Hash, c.ClientID, c.ClientName, c.RedirectURI, c.Challenge, c.Resource, c.Scope,
		c.Login, c.Provider, c.Subject, c.Parent, c.Method, now, toNanos(c.Expires)))
}

func checkCode(c Code) error {
	if c.Hash == "" || c.ClientID == "" || c.Challenge == "" || c.Method == "" || c.Expires.IsZero() {
		return fmt.Errorf("code: hash, client id, challenge, method and expiry are required")
	}
	return nil
}

// LoginWithCode records a login as UpsertIdentity does and stores the
// authorization code of its sign-in, in one transaction, as Login does for a
// token. The Login, Provider and Subject of code are ignored: the code
// belongs to the account the identity row holds when the transaction ends,
// and a hand-over in it deletes the former holder's codes and grants. The
// refresh row and the name rule are those of Login.
func (s *Store) LoginWithCode(id Identity, code Code, refresh *SealedRefresh, names NameRule) (Identity, Code, *Handover, error) {
	if err := s.ready(); err != nil {
		return Identity{}, Code{}, nil, err
	}
	if id.Login == "" || id.Provider == "" {
		return Identity{}, Code{}, nil, fmt.Errorf("login with code: login and provider are required")
	}
	if err := checkCode(code); err != nil {
		return Identity{}, Code{}, nil, fmt.Errorf("login with code: %w", err)
	}
	if err := checkSealed(refresh); err != nil {
		return Identity{}, Code{}, nil, fmt.Errorf("login with code: %w", err)
	}
	now := toNanos(s.now())
	var (
		stored   Identity
		row      Code
		handover *Handover
	)
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		stored, handover, err = loginTx(tx, id, names, refresh, now)
		if err != nil {
			return err
		}
		code.Login, code.Provider, code.Subject = stored.Login, stored.Provider, stored.Subject
		row, err = insertCode(tx, code, now)
		return err
	})
	if err != nil {
		return Identity{}, Code{}, nil, fmt.Errorf("login %q with code: %w", id.Login, err)
	}
	return stored, row, handover, nil
}

// IssueCode stores an authorization code for the account that holds login
// now, read from the identity row in the same transaction: the code carries
// that row's provider and subject. ErrUnknownIdentity when the login has no
// row, when code.Provider or code.Subject is set and the row has another, or
// when code.Parent is set and no unrevoked, unexpired token of the login has
// that hash (a token pasted for one holder never yields a code for the next).
func (s *Store) IssueCode(login string, code Code) (Code, error) {
	if err := s.ready(); err != nil {
		return Code{}, err
	}
	if login == "" {
		return Code{}, fmt.Errorf("issue code: login is required")
	}
	if err := checkCode(code); err != nil {
		return Code{}, fmt.Errorf("issue code: %w", err)
	}
	now := toNanos(s.now())
	var row Code
	err := withTx(s.db, func(tx *sql.Tx) error {
		id, err := scanIdentity(tx.QueryRow(`SELECT `+identityColumns+` FROM identities WHERE login = ?`, login))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownIdentity
		}
		if err != nil {
			return err
		}
		if (code.Provider != "" && code.Provider != id.Provider) || (code.Subject != "" && code.Subject != id.Subject) {
			return ErrUnknownIdentity
		}
		if code.Parent != "" {
			alive, err := parentAlive(tx, code.Parent, login, now)
			if err != nil {
				return err
			}
			if !alive {
				return ErrUnknownIdentity
			}
		}
		code.Login, code.Provider, code.Subject = id.Login, id.Provider, id.Subject
		row, err = insertCode(tx, code, now)
		return err
	})
	if errors.Is(err, ErrUnknownIdentity) {
		return Code{}, err
	}
	if err != nil {
		return Code{}, fmt.Errorf("issue code: %w", err)
	}
	return row, nil
}

// GetCode returns the code row with the hash, or ErrGrantInvalid. Nothing of
// the broker calls it (the token endpoint goes through ExchangeCode): it is
// how the tests of the broker and of the commands read a code row.
func (s *Store) GetCode(hash string) (Code, error) {
	if err := s.ready(); err != nil {
		return Code{}, err
	}
	c, err := scanCode(s.db.QueryRow(`SELECT `+codeColumns+` FROM oauth_codes WHERE hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return Code{}, ErrGrantInvalid
	}
	if err != nil {
		return Code{}, fmt.Errorf("get code: %w", err)
	}
	return c, nil
}

// CountCodes returns how many authorization codes, used or not, the login
// has. Like GetCode it is for the tests of other packages.
func (s *Store) CountCodes(login string) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM oauth_codes WHERE login = ?`, login).Scan(&n); err != nil {
		return 0, fmt.Errorf("count codes: %w", err)
	}
	return n, nil
}

// DeleteCode deletes the authorization code with the hash, used or not, and
// reports whether there was one. The broker uses it when a sign-in finished
// after its pending authorization was gone: the code was stored, but nobody
// can be handed it.
func (s *Store) DeleteCode(hash string) (bool, error) {
	if err := s.ready(); err != nil {
		return false, err
	}
	res, err := s.db.Exec(`DELETE FROM oauth_codes WHERE hash = ?`, hash)
	if err != nil {
		return false, fmt.Errorf("delete code: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete code: %w", err)
	}
	return n > 0, nil
}

// accountHolds checks, inside the transaction, the account part of a grant's
// use: the identity row of login has the provider and subject, and a parent
// token, when set, exists unrevoked and unexpired. It returns the identity
// row, or ErrGrantRefused.
func accountHolds(tx *sql.Tx, login, provider, subject, parent string, now int64) (Identity, error) {
	id, err := scanIdentity(tx.QueryRow(`SELECT `+identityColumns+` FROM identities WHERE login = ?`, login))
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrGrantRefused
	}
	if err != nil {
		return Identity{}, err
	}
	if id.Provider != provider || id.Subject != subject {
		return Identity{}, ErrGrantRefused
	}
	if parent != "" {
		alive, err := parentAlive(tx, parent, login, now)
		if err != nil {
			return Identity{}, err
		}
		if !alive {
			return Identity{}, ErrGrantRefused
		}
	}
	return id, nil
}

// parentAlive reports whether the login token with the hash parent is a
// token of login that is neither revoked nor expired at now.
func parentAlive(tx *sql.Tx, parent, login string, now int64) (bool, error) {
	var one int
	err := tx.QueryRow(`
		SELECT 1 FROM tokens
		WHERE hash = ? AND login = ? AND revoked = 0 AND (expires = 0 OR expires > ?)`,
		parent, login, now).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// refuse wraps a refusal of the broker's check with ErrGrantRefused.
func refuse(err error) error {
	return fmt.Errorf("%w: %w", ErrGrantRefused, err)
}

// revokeGrant revokes an active grant and its tokens. It reports whether the
// grant was active (and so changed).
func revokeGrant(tx *sql.Tx, id, reason string, now int64) (bool, error) {
	n, err := execCount(tx, `
		UPDATE oauth_grants SET revoked = ?, revoked_reason = ? WHERE id = ? AND revoked = 0`,
		now, reason, id)
	if err != nil || n == 0 {
		return false, err
	}
	_, err = tx.Exec(`UPDATE oauth_tokens SET revoked = ? WHERE grant_id = ? AND revoked = 0`, now, id)
	return true, err
}

// revokeGrantsWhere revokes the active grants that match the condition (over
// the columns of oauth_grants, with args) and returns how many.
func revokeGrantsWhere(tx *sql.Tx, reason string, now int64, cond string, args ...any) (int, error) {
	ids, err := queryStrings(tx, `SELECT id FROM oauth_grants WHERE revoked = 0 AND `+cond, args...)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, err := revokeGrant(tx, id, reason, now); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func getGrant(q queryer, id string) (Grant, error) {
	g, err := scanGrant(q.QueryRow(`SELECT `+grantColumns+` FROM oauth_grants WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, ErrUnknownGrant
	}
	return g, err
}

// grantExpiry is the expiry of a grant whose newest refresh token is issued
// at now: refreshTTL later, never past tokenTTL after the grant's creation
// (tokenTTL 0 sets no cap).
func grantExpiry(created, now int64, refreshTTL, tokenTTL time.Duration) int64 {
	expires := now + int64(refreshTTL)
	if tokenTTL > 0 && created+int64(tokenTTL) < expires {
		expires = created + int64(tokenTTL)
	}
	return expires
}

func insertGrantToken(tx *sql.Tx, hash, grantID, kind string, now, expires int64) error {
	_, err := tx.Exec(`
		INSERT INTO oauth_tokens (hash, grant_id, kind, created, expires, used, revoked)
		VALUES (?, ?, ?, ?, ?, 0, 0)`, hash, grantID, kind, now, expires)
	return err
}

// CodeExchange is the token endpoint's request to ExchangeCode, with what the
// broker made for it.
type CodeExchange struct {
	// CodeHash is the hash of the presented code.
	CodeHash string
	// ClientID is the request's client id.
	ClientID string
	// RedirectURI is the request's redirect URI, empty when not sent.
	RedirectURI string
	// Challenge is S256 of the request's verifier.
	Challenge string
	// Resource is the request's resource, empty when not sent.
	Resource string
	// CurrentResource is the resource of the broker now. When set, a code of
	// another resource is refused (ErrGrantRefused).
	CurrentResource string
	// GrantID, AccessHash and RefreshHash name the rows made for the grant.
	GrantID     string
	AccessHash  string
	RefreshHash string
	// FamilyHash is the hash of the family secret that every refresh token
	// of the grant carries (see Refresh).
	FamilyHash string
	// AccessTTL and RefreshTTL are the lifetimes of the two tokens.
	AccessTTL  time.Duration
	RefreshTTL time.Duration
	// TokenTTL caps the grant's life from its creation, 0 for no cap.
	TokenTTL time.Duration
	// MaxGrants is the number of live grants a login keeps, 0 for no cap.
	MaxGrants int
}

// ExchangeCode exchanges an authorization code for a new grant with one
// access and one refresh token, in one transaction, in the order of the token
// endpoint:
//
//  1. the code exists and has not expired, else ErrGrantInvalid;
//  2. the client id, the redirect URI (when sent), the verifier and the
//     resource (when sent) are the code's, else ErrBindingMismatch or
//     ErrResourceMismatch, and nothing changes;
//  3. the code is unused, else the grant made from it is revoked (reason
//     RevokedCodeReuse) and ErrCodeReused is returned with that grant. Only a
//     request that passed step 2 gets here;
//  4. the account holds (the identity row has the code's provider and
//     subject, the parent token is alive) and check admits the identity, else
//     ErrGrantRefused and the code stays unused;
//  5. the code is marked used and the grant and its tokens are created.
//     When the login then has more than MaxGrants live grants, the oldest is
//     revoked (RevokedSuperseded) and returned, as stored, with the new grant.
func (s *Store) ExchangeCode(ex CodeExchange, check func(Identity) error) (Grant, []Grant, error) {
	if err := s.ready(); err != nil {
		return Grant{}, nil, err
	}
	if ex.CodeHash == "" || ex.GrantID == "" || ex.AccessHash == "" || ex.RefreshHash == "" || ex.FamilyHash == "" ||
		ex.RefreshTTL <= 0 || ex.AccessTTL <= 0 {
		return Grant{}, nil, fmt.Errorf("exchange code: code hash, grant id, token and family hashes and lifetimes are required")
	}
	now := toNanos(s.now())
	var (
		grant      Grant
		superseded []Grant
		outcome    error
	)
	err := withTx(s.db, func(tx *sql.Tx) error {
		code, err := scanCode(tx.QueryRow(`SELECT `+codeColumns+` FROM oauth_codes WHERE hash = ?`, ex.CodeHash))
		if errors.Is(err, sql.ErrNoRows) {
			outcome = ErrGrantInvalid
			return nil
		}
		if err != nil {
			return err
		}
		if toNanos(code.Expires) <= now {
			outcome = ErrGrantInvalid
			return nil
		}
		if err := checkBindings(code, ex); err != nil {
			outcome = err
			return nil
		}
		outcome, err = exchangeChecked(tx, code, ex, check, now, &grant, &superseded)
		return err
	})
	if err != nil {
		return Grant{}, nil, fmt.Errorf("exchange code: %w", err)
	}
	if outcome != nil {
		return grant, nil, outcome
	}
	return grant, superseded, nil
}

// exchangeChecked is steps 3 to 5 of ExchangeCode, for a code that passed
// steps 1 and 2. It returns the refusal, or nil after the exchange, with
// grant set to the new grant (or to the revoked one with ErrCodeReused) and
// superseded to the grants the cap revoked.
func exchangeChecked(tx *sql.Tx, code Code, ex CodeExchange, check func(Identity) error, now int64,
	grant *Grant, superseded *[]Grant,
) (refusal error, err error) {
	if !code.Used.IsZero() {
		revoked, err := revokeGrant(tx, code.GrantID, RevokedCodeReuse, now)
		if err != nil {
			return nil, err
		}
		if !revoked {
			return ErrGrantInvalid, nil
		}
		*grant, err = getGrant(tx, code.GrantID)
		if err != nil {
			return nil, err
		}
		return ErrCodeReused, nil
	}
	if ex.CurrentResource != "" && code.Resource != ex.CurrentResource {
		return ErrGrantRefused, nil
	}
	identity, err := accountHolds(tx, code.Login, code.Provider, code.Subject, code.Parent, now)
	if errors.Is(err, ErrGrantRefused) {
		return err, nil
	}
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(identity); err != nil {
			return refuse(err), nil
		}
	}
	expires := grantExpiry(now, now, ex.RefreshTTL, ex.TokenTTL)
	accessExpires := min(now+int64(ex.AccessTTL), expires)
	*grant, err = scanGrant(tx.QueryRow(`
		INSERT INTO oauth_grants (id, client_id, client_name, login, provider, subject, parent, resource,
			scope, method, created, expires, revoked, revoked_reason, family)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)
		RETURNING `+grantColumns,
		ex.GrantID, code.ClientID, code.ClientName, code.Login, code.Provider, code.Subject, code.Parent,
		code.Resource, code.Scope, code.Method, now, expires, ex.FamilyHash))
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE oauth_codes SET used = ?, grant_id = ? WHERE hash = ?`,
		now, ex.GrantID, ex.CodeHash); err != nil {
		return nil, err
	}
	if err := insertGrantToken(tx, ex.AccessHash, ex.GrantID, KindAccess, now, accessExpires); err != nil {
		return nil, err
	}
	if err := insertGrantToken(tx, ex.RefreshHash, ex.GrantID, KindRefresh, now, expires); err != nil {
		return nil, err
	}
	*superseded, err = capGrants(tx, code.Login, ex.MaxGrants, now)
	return nil, err
}

// checkBindings is step 2 of the exchange. The challenge is compared in
// constant time.
func checkBindings(code Code, ex CodeExchange) error {
	challengeOK := subtle.ConstantTimeCompare([]byte(code.Challenge), []byte(ex.Challenge)) == 1
	if code.ClientID != ex.ClientID || !challengeOK ||
		(ex.RedirectURI != "" && code.RedirectURI != ex.RedirectURI) {
		return ErrBindingMismatch
	}
	if ex.Resource != "" && code.Resource != ex.Resource {
		return ErrResourceMismatch
	}
	return nil
}

// capGrants revokes the oldest live grants of login beyond limit and returns
// them as revoked.
func capGrants(tx *sql.Tx, login string, limit int, now int64) ([]Grant, error) {
	if limit <= 0 {
		return nil, nil
	}
	ids, err := queryStrings(tx, `
		SELECT id FROM oauth_grants WHERE login = ? AND revoked = 0 AND expires > ?
		ORDER BY created ASC, rowid ASC`, login, now)
	if err != nil {
		return nil, err
	}
	var out []Grant
	for len(ids) > limit {
		if _, err := revokeGrant(tx, ids[0], RevokedSuperseded, now); err != nil {
			return nil, err
		}
		g, err := getGrant(tx, ids[0])
		if err != nil {
			return nil, err
		}
		out = append(out, g)
		ids = ids[1:]
	}
	return out, nil
}

// RefreshExchange is the token endpoint's refresh request to Refresh, with
// what the broker made for it.
type RefreshExchange struct {
	// RefreshHash is the hash of the presented refresh token.
	RefreshHash string
	// FamilyHash is the hash of the family secret the presented token
	// carries, empty when it carries none.
	FamilyHash string
	// ClientID is the request's client id.
	ClientID string
	// Resource is the request's resource, empty when not sent.
	Resource string
	// CurrentResource is the resource of the broker now. When set, a grant of
	// another resource is refused (ErrGrantRefused).
	CurrentResource string
	// AccessHash and NewRefreshHash name the rows made for the rotation.
	AccessHash     string
	NewRefreshHash string
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	// TokenTTL caps the grant's life from its creation, 0 for no cap.
	TokenTTL time.Duration
	// Grace is how long after its rotation a refresh token presented again
	// revokes nothing.
	Grace time.Duration
	// KeepRefresh and KeepAccess bound the rotated refresh rows and the live
	// access rows a grant keeps, 0 for no bound.
	KeepRefresh int
	KeepAccess  int
}

// Refresh rotates a refresh token in one transaction:
//
//  1. the token exists and is a refresh token, else ErrGrantInvalid. A
//     token with no row whose family hash is a grant's is a rotated token of
//     that grant whose row was deleted (KeepRefresh, or the sweep of expired
//     rows): it goes on to step 2 and is reuse at step 3 whenever it is
//     presented, since when it was rotated is not known any more;
//  2. the grant's client id (and resource, when sent) are the request's, else
//     ErrBindingMismatch or ErrResourceMismatch, and nothing is revoked: the
//     presenter is not the client;
//  3. a token rotated already is ErrGrantInvalid inside the grace and, later,
//     reuse: the grant is revoked (RevokedRefreshReuse) and ErrTokenReused
//     returned with that grant;
//  4. a revoked or expired token or grant, or a grant TokenTTL after its
//     creation (a TokenTTL lowered since its last rotation), is
//     ErrGrantInvalid; an account that
//     does not hold, a parent token that is gone or another resource is
//     ErrGrantRefused;
//  5. check refuses the identity: ErrGrantRefused and nothing changes, so the
//     grant works again once what check refused is lifted;
//  6. the token is marked used, a new access and a new refresh token are
//     inserted, the grant's expiry moves to the new refresh token's, and the
//     grant's rotated refresh rows and live access rows beyond the newest
//     KeepRefresh and KeepAccess are deleted.
func (s *Store) Refresh(r RefreshExchange, check func(Identity) error) (Grant, error) {
	if err := s.ready(); err != nil {
		return Grant{}, err
	}
	if r.RefreshHash == "" || r.AccessHash == "" || r.NewRefreshHash == "" || r.RefreshTTL <= 0 || r.AccessTTL <= 0 {
		return Grant{}, fmt.Errorf("refresh: token hashes and lifetimes are required")
	}
	now := toNanos(s.now())
	var (
		grant   Grant
		outcome error
	)
	err := withTx(s.db, func(tx *sql.Tx) error {
		token, err := scanGrantToken(tx.QueryRow(
			`SELECT `+grantTokenColumns+` FROM oauth_tokens WHERE hash = ?`, r.RefreshHash))
		if errors.Is(err, sql.ErrNoRows) {
			token, err = prunedRefreshToken(tx, r.RefreshHash, r.FamilyHash)
		}
		if errors.Is(err, sql.ErrNoRows) || (err == nil && token.Kind != KindRefresh) {
			outcome = ErrGrantInvalid
			return nil
		}
		if err != nil {
			return err
		}
		grant, err = getGrant(tx, token.GrantID)
		if errors.Is(err, ErrUnknownGrant) {
			outcome = ErrGrantInvalid
			return nil
		}
		if err != nil {
			return err
		}
		if grant.ClientID != r.ClientID {
			outcome = ErrBindingMismatch
			return nil
		}
		if r.Resource != "" && grant.Resource != r.Resource {
			outcome = ErrResourceMismatch
			return nil
		}
		outcome, err = refreshChecked(tx, token, &grant, r, check, now)
		return err
	})
	if err != nil {
		return Grant{}, fmt.Errorf("refresh: %w", err)
	}
	// The grant goes back with a rotation and with ErrTokenReused (the grant
	// that was revoked), never with another refusal.
	if outcome != nil && !errors.Is(outcome, ErrTokenReused) {
		grant = Grant{}
	}
	return grant, outcome
}

// prunedRefreshToken stands in for the row of a refresh token that has none:
// when familyHash is the family of a grant, the token is one of that grant's
// rotated tokens whose row was deleted, and it is returned as a refresh token
// of the grant rotated at the Unix epoch, so that step 3 of Refresh takes it
// for reuse past any grace. Otherwise it is sql.ErrNoRows.
func prunedRefreshToken(tx *sql.Tx, hash, familyHash string) (GrantToken, error) {
	if familyHash == "" {
		return GrantToken{}, sql.ErrNoRows
	}
	var grantID string
	if err := tx.QueryRow(`SELECT id FROM oauth_grants WHERE family = ?`, familyHash).Scan(&grantID); err != nil {
		return GrantToken{}, err
	}
	return GrantToken{Hash: hash, GrantID: grantID, Kind: KindRefresh, Used: time.Unix(0, 1)}, nil
}

// refreshChecked is steps 3 to 6 of Refresh. It returns the refusal, or nil
// after the rotation, with grant updated to the rotated grant (or to the
// revoked one with ErrTokenReused).
func refreshChecked(tx *sql.Tx, token GrantToken, grant *Grant, r RefreshExchange,
	check func(Identity) error, now int64,
) (refusal error, err error) {
	if !token.Used.IsZero() {
		if now < toNanos(token.Used)+int64(r.Grace) {
			return ErrGrantInvalid, nil
		}
		revoked, err := revokeGrant(tx, grant.ID, RevokedRefreshReuse, now)
		if err != nil {
			return nil, err
		}
		if !revoked {
			return ErrGrantInvalid, nil
		}
		*grant, err = getGrant(tx, grant.ID)
		return ErrTokenReused, err
	}
	if !token.Revoked.IsZero() || token.Expired(time.Unix(0, now)) || !grant.Live(time.Unix(0, now)) {
		return ErrGrantInvalid, nil
	}
	// A TokenTTL lowered since the last rotation can put the end of the grant
	// in the past: the grant is over, and no pair that is born expired is
	// handed out.
	expires := grantExpiry(toNanos(grant.Created), now, r.RefreshTTL, r.TokenTTL)
	if expires <= now {
		return ErrGrantInvalid, nil
	}
	if r.CurrentResource != "" && grant.Resource != r.CurrentResource {
		return ErrGrantRefused, nil
	}
	identity, err := accountHolds(tx, grant.Login, grant.Provider, grant.Subject, grant.Parent, now)
	if errors.Is(err, ErrGrantRefused) {
		return err, nil
	}
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(identity); err != nil {
			return refuse(err), nil
		}
	}
	accessExpires := min(now+int64(r.AccessTTL), expires)
	if _, err := tx.Exec(`UPDATE oauth_tokens SET used = ? WHERE hash = ?`, now, token.Hash); err != nil {
		return nil, err
	}
	if err := insertGrantToken(tx, r.AccessHash, grant.ID, KindAccess, now, accessExpires); err != nil {
		return nil, err
	}
	if err := insertGrantToken(tx, r.NewRefreshHash, grant.ID, KindRefresh, now, expires); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE oauth_grants SET expires = ? WHERE id = ?`, expires, grant.ID); err != nil {
		return nil, err
	}
	if r.KeepRefresh > 0 {
		if _, err := tx.Exec(`
			DELETE FROM oauth_tokens
			WHERE grant_id = ? AND kind = ? AND used <> 0 AND hash NOT IN (
				SELECT hash FROM oauth_tokens WHERE grant_id = ? AND kind = ? AND used <> 0
				ORDER BY used DESC, rowid DESC LIMIT ?)`,
			grant.ID, KindRefresh, grant.ID, KindRefresh, r.KeepRefresh); err != nil {
			return nil, err
		}
	}
	if r.KeepAccess > 0 {
		if _, err := tx.Exec(`
			DELETE FROM oauth_tokens
			WHERE grant_id = ? AND kind = ? AND revoked = 0 AND expires > ? AND hash NOT IN (
				SELECT hash FROM oauth_tokens WHERE grant_id = ? AND kind = ? AND revoked = 0 AND expires > ?
				ORDER BY created DESC, rowid DESC LIMIT ?)`,
			grant.ID, KindAccess, now, grant.ID, KindAccess, now, r.KeepAccess); err != nil {
			return nil, err
		}
	}
	*grant, err = getGrant(tx, grant.ID)
	return nil, err
}

// LookupFacadeToken returns the token row with the hash and the grant it
// belongs to, or ErrUnknownToken. A revoked or expired token is returned as
// it is: the caller decides.
func (s *Store) LookupFacadeToken(hash string) (GrantToken, Grant, error) {
	if err := s.ready(); err != nil {
		return GrantToken{}, Grant{}, err
	}
	var (
		token GrantToken
		grant Grant
	)
	err := withReadTx(s.db, func(tx *sql.Tx) error {
		var err error
		token, err = scanGrantToken(tx.QueryRow(
			`SELECT `+grantTokenColumns+` FROM oauth_tokens WHERE hash = ?`, hash))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownToken
		}
		if err != nil {
			return err
		}
		grant, err = getGrant(tx, token.GrantID)
		if errors.Is(err, ErrUnknownGrant) {
			return ErrUnknownToken
		}
		return err
	})
	if errors.Is(err, ErrUnknownToken) {
		return GrantToken{}, Grant{}, err
	}
	if err != nil {
		return GrantToken{}, Grant{}, fmt.Errorf("lookup facade token: %w", err)
	}
	return token, grant, nil
}

// GetGrant returns the grant with the id, or ErrUnknownGrant.
func (s *Store) GetGrant(id string) (Grant, error) {
	if err := s.ready(); err != nil {
		return Grant{}, err
	}
	g, err := getGrant(s.db, id)
	if errors.Is(err, ErrUnknownGrant) {
		return Grant{}, err
	}
	if err != nil {
		return Grant{}, fmt.Errorf("get grant: %w", err)
	}
	return g, nil
}

// GrantAccount is the account part of the use of a grant, in one read
// transaction: the identity row of its login has the grant's provider and
// subject, and its parent token, when set, exists unrevoked and unexpired. It
// returns the identity row for the broker's own checks (the provider, the
// policy), or ErrGrantRefused.
func (s *Store) GrantAccount(g Grant) (Identity, error) {
	if err := s.ready(); err != nil {
		return Identity{}, err
	}
	var id Identity
	now := toNanos(s.now())
	err := withReadTx(s.db, func(tx *sql.Tx) error {
		var err error
		id, err = accountHolds(tx, g.Login, g.Provider, g.Subject, g.Parent, now)
		return err
	})
	if errors.Is(err, ErrGrantRefused) {
		return Identity{}, err
	}
	if err != nil {
		return Identity{}, fmt.Errorf("grant account: %w", err)
	}
	return id, nil
}

// RevokeGrant revokes the grant and its tokens with the reason. It reports
// whether the grant was active: a grant that is unknown or already revoked
// changes nothing and reports false.
func (s *Store) RevokeGrant(id, reason string) (bool, error) {
	if err := s.ready(); err != nil {
		return false, err
	}
	var revoked bool
	now := toNanos(s.now())
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		revoked, err = revokeGrant(tx, id, reason, now)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("revoke grant: %w", err)
	}
	return revoked, nil
}

// ListGrants returns the live grants of login (not revoked, not expired),
// oldest first.
func (s *Store) ListGrants(login string) ([]Grant, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanGrant, `
		SELECT `+grantColumns+` FROM oauth_grants
		WHERE login = ? AND revoked = 0 AND expires > ?
		ORDER BY created ASC, rowid ASC`, login, toNanos(s.now()))
	if err != nil {
		return nil, fmt.Errorf("list grants: %w", err)
	}
	return out, nil
}

// deleteOAuthOf deletes the codes, grants and grant tokens of login, and
// returns the number of grants that were not revoked.
func deleteOAuthOf(tx *sql.Tx, login string) (int, error) {
	var grants int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM oauth_grants WHERE login = ? AND revoked = 0`, login).Scan(&grants); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`
		DELETE FROM oauth_tokens WHERE grant_id IN (SELECT id FROM oauth_grants WHERE login = ?)`, login); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM oauth_grants WHERE login = ?`, login); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM oauth_codes WHERE login = ?`, login); err != nil {
		return 0, err
	}
	return grants, nil
}

// Pruned reports what PruneOAuth deleted and revoked.
type Pruned struct {
	Codes  int
	Grants int
	// Tokens counts the grant tokens deleted, those of the deleted grants
	// included.
	Tokens  int
	Clients int
	// Orphaned are the grants revoked because the login token they were
	// pasted from is gone or revoked (reason RevokedParentGone).
	Orphaned []Grant
}

// Retention of the OAuth rows, from the moment each one ended.
const (
	codeRetention        = time.Hour
	grantRetention       = 24 * time.Hour
	refreshRetention     = 24 * time.Hour
	unexchangedClientAge = 24 * time.Hour
	idleClientRetention  = 365 * 24 * time.Hour
)

// PruneOAuth removes what the OAuth tables no longer need, in one
// transaction:
//
//   - grants whose parent token row is gone, revoked or another login's are
//     revoked (parent_gone);
//   - codes an hour after their expiry;
//   - grants revoked or expired more than 24 hours ago, with their tokens;
//   - access tokens that expired, refresh tokens that expired more than 24
//     hours ago, and tokens whose grant is gone;
//   - DCR clients that never had a code exchanged and are older than 24
//     hours, and clients with no unexpired code and no live grant that were
//     not used for 365 days.
func (s *Store) PruneOAuth(now time.Time) (Pruned, error) {
	if err := s.ready(); err != nil {
		return Pruned{}, err
	}
	n := toNanos(now)
	var out Pruned
	err := withTx(s.db, func(tx *sql.Tx) error {
		orphans, err := queryAll(tx, scanGrant, `
			SELECT `+grantColumns+` FROM oauth_grants g
			WHERE g.revoked = 0 AND g.parent <> '' AND NOT EXISTS (
				SELECT 1 FROM tokens t WHERE t.hash = g.parent AND t.login = g.login AND t.revoked = 0)
			ORDER BY g.created ASC, g.rowid ASC`)
		if err != nil {
			return err
		}
		for _, g := range orphans {
			if _, err := revokeGrant(tx, g.ID, RevokedParentGone, n); err != nil {
				return err
			}
			g.Revoked, g.RevokedReason = now.UTC(), RevokedParentGone
			out.Orphaned = append(out.Orphaned, g)
		}
		if out.Codes, err = execCount(tx, `DELETE FROM oauth_codes WHERE expires <= ?`,
			n-int64(codeRetention)); err != nil {
			return err
		}
		if out.Tokens, err = execCount(tx, `
			DELETE FROM oauth_tokens WHERE grant_id IN (
				SELECT id FROM oauth_grants
				WHERE (revoked <> 0 AND revoked <= ?) OR expires <= ?)`,
			n-int64(grantRetention), n-int64(grantRetention)); err != nil {
			return err
		}
		if out.Grants, err = execCount(tx, `
			DELETE FROM oauth_grants WHERE (revoked <> 0 AND revoked <= ?) OR expires <= ?`,
			n-int64(grantRetention), n-int64(grantRetention)); err != nil {
			return err
		}
		others, err := execCount(tx, `
			DELETE FROM oauth_tokens
			WHERE (kind = ? AND expires <= ?) OR (kind = ? AND expires <= ?)
			   OR grant_id NOT IN (SELECT id FROM oauth_grants)`,
			KindAccess, n, KindRefresh, n-int64(refreshRetention))
		if err != nil {
			return err
		}
		out.Tokens += others
		out.Clients, err = execCount(tx, `
			DELETE FROM oauth_clients WHERE id IN (
				SELECT id FROM oauth_clients c
				WHERE `+clientIdle("c.id")+`
				  AND ((c.exchanged = 0 AND c.created <= ?)
				    OR (CASE WHEN c.last_used = 0 THEN c.created ELSE c.last_used END <= ?)))`,
			n, n, n-int64(unexchangedClientAge), n-int64(idleClientRetention))
		return err
	})
	if err != nil {
		return Pruned{}, fmt.Errorf("prune oauth: %w", err)
	}
	return out, nil
}
