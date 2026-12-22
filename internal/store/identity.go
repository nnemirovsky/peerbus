package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Static is the provider and the via of an identity, and the label of a
// token, that come from the static-token configuration. SyncStaticTokens owns
// those rows; RevokeTokensFor leaves such tokens alone. A static token goes
// away with the configuration entry, or when its login changes hands (see
// Handover).
const Static = "static"

// revokedRetention is how long a revoked token row is kept before
// PruneTokens deletes it.
const revokedRetention = 24 * time.Hour

// ErrUnknownIdentity is returned when no identity row exists for a login.
var ErrUnknownIdentity = errors.New("store: unknown identity")

// ErrUnknownToken is returned when no token row exists for a hash.
var ErrUnknownToken = errors.New("store: unknown token")

// Identity is one authenticated identity. Login is the key and is stored as
// given: the caller lowercases a login once, where it enters the system.
type Identity struct {
	Login string
	// Provider is the identity provider that admitted the login.
	Provider string
	// Subject is the login's stable id at the provider. A login that comes
	// back with another subject belongs to someone else.
	Subject string
	// Via records how the login was admitted: "static", "user",
	// "org:<name>", "group:<name>" or "domain:<name>".
	Via string
	// FirstSeen is when the row was created. It never changes while the login
	// stays with its holder.
	FirstSeen time.Time
	// LastLogin is the time of the latest UpsertIdentity.
	LastLogin time.Time
	// CheckedAt is when the admission was last confirmed.
	CheckedAt time.Time
}

// Token is one login token row. The store never sees a token itself, only
// its hash.
type Token struct {
	Hash  string
	Login string
	// Label says where the token comes from. Static marks a token from the
	// static-token configuration.
	Label   string
	Created time.Time
	// Expires is the zero time for a token that never expires.
	Expires time.Time
	// RevokedAt is the zero time for a token that is not revoked.
	RevokedAt time.Time
}

// Revoked reports whether the token has been revoked.
func (t Token) Revoked() bool { return !t.RevokedAt.IsZero() }

// Expired reports whether the token's lifetime has ended at now.
func (t Token) Expired(now time.Time) bool {
	return !t.Expires.IsZero() && !now.Before(t.Expires)
}

const identityColumns = `login, provider, subject, via, first_seen, last_login, checked_at`

func scanIdentity(row scanner) (Identity, error) {
	var id Identity
	var firstSeen, lastLogin, checkedAt int64
	if err := row.Scan(&id.Login, &id.Provider, &id.Subject, &id.Via, &firstSeen, &lastLogin, &checkedAt); err != nil {
		return Identity{}, err
	}
	id.FirstSeen = fromNanos(firstSeen)
	id.LastLogin = fromNanos(lastLogin)
	id.CheckedAt = fromNanos(checkedAt)
	return id, nil
}

const tokenColumns = `hash, login, label, created, expires, revoked`

func scanToken(row scanner) (Token, error) {
	var t Token
	var created, expires, revoked int64
	if err := row.Scan(&t.Hash, &t.Login, &t.Label, &created, &expires, &revoked); err != nil {
		return Token{}, err
	}
	t.Created = fromNanos(created)
	t.Expires = fromNanos(expires)
	t.RevokedAt = fromNanos(revoked)
	return t, nil
}

// Handover reports what a login lost when it changed hands. A login changes
// hands when it is recorded with another provider or another subject than
// its identity row holds: whoever held it before is somebody else, so the
// row, every token of the login (static ones included) and every session of
// the login (with its cursors, its inbox and the messages in that inbox) are
// deleted in the transaction that records the new holder, with the stored
// refresh token of the login and the release of its name (see NameRule).
type Handover struct {
	// Previous is the identity row of the former holder.
	Previous Identity
	// Tokens is the number of token rows deleted.
	Tokens int
	// Grants is the number of OAuth grants that were not revoked and are
	// deleted with their tokens and the login's authorization codes.
	Grants int
	// Sessions are the deleted sessions, ordered by name.
	Sessions []DeletedSession
}

// handOver clears the way for a holder of login with the given provider and
// subject. It returns nil when the login is new or stays with its holder,
// and otherwise deletes what the former holder had: see Handover.
func handOver(tx *sql.Tx, login, provider, subject string) (*Handover, error) {
	previous, err := scanIdentity(tx.QueryRow(
		`SELECT `+identityColumns+` FROM identities WHERE login = ?`, login))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if previous.Provider == provider && previous.Subject == subject {
		return nil, nil
	}
	tokens, err := execCount(tx, `DELETE FROM tokens WHERE login = ?`, login)
	if err != nil {
		return nil, err
	}
	grants, err := deleteOAuthOf(tx, login)
	if err != nil {
		return nil, err
	}
	sessions, err := deleteSessionsOf(tx, login)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM oidc_refresh WHERE login = ?`, login); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM oidc_released WHERE login = ?`, login); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM identities WHERE login = ?`, login); err != nil {
		return nil, err
	}
	return &Handover{Previous: previous, Tokens: tokens, Grants: grants, Sessions: sessions}, nil
}

// UpsertIdentity records a login. A new row gets the store's current time as
// FirstSeen, LastLogin and CheckedAt. A row of the same holder (same provider
// and subject) keeps its FirstSeen and takes the given via with a fresh
// LastLogin and CheckedAt. The time fields of the argument are ignored. It
// returns the row as stored.
//
// A row with another provider or subject means the login changed hands. The
// same transaction then deletes the former holder's tokens and sessions and
// starts a new row; the returned Handover says what was deleted. It is nil
// in every other case.
//
// A login that ends with a token for its holder is Login, not this call
// followed by CreateToken: between the two the login can change hands again.
func (s *Store) UpsertIdentity(id Identity) (Identity, *Handover, error) {
	if err := s.ready(); err != nil {
		return Identity{}, nil, err
	}
	if id.Login == "" || id.Provider == "" {
		return Identity{}, nil, fmt.Errorf("upsert identity: login and provider are required")
	}
	now := toNanos(s.now())
	var stored Identity
	var handover *Handover
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		stored, handover, err = upsertIdentity(tx, id, now)
		return err
	})
	if err != nil {
		return Identity{}, nil, fmt.Errorf("upsert identity: %w", err)
	}
	return stored, handover, nil
}

// upsertIdentity is UpsertIdentity inside the caller's transaction.
func upsertIdentity(tx *sql.Tx, id Identity, now int64) (Identity, *Handover, error) {
	handover, err := handOver(tx, id.Login, id.Provider, id.Subject)
	if err != nil {
		return Identity{}, nil, err
	}
	stored, err := scanIdentity(tx.QueryRow(`
		INSERT INTO identities (login, provider, subject, via, first_seen, last_login, checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(login) DO UPDATE SET
			via = excluded.via, last_login = excluded.last_login, checked_at = excluded.checked_at
		RETURNING `+identityColumns,
		id.Login, id.Provider, id.Subject, id.Via, now, now, now))
	if err != nil {
		return Identity{}, nil, err
	}
	return stored, handover, nil
}

// Login records a login as UpsertIdentity does and stores a token for it as
// CreateToken does, in one transaction. t.Login is ignored: the token belongs
// to id.Login.
//
// The two must not be two transactions. A token is created for a login, and
// who holds that login is what the identity row says at that moment: were the
// login handed to another holder between the row and the token, the token
// would be one of the new holder's, in the hands of the former one. Inside
// one transaction the token is created for exactly the holder the row was
// just written for, and a hand-over that follows deletes it with the rest.
//
// The login's refresh row after the transaction is exactly refresh: nil
// deletes an older one, so a login that stores none never leaves the row of
// an earlier login behind. With names.Protect set, a login name held by
// another account of the protected issuer is ErrNameHeld and nothing is
// written (see NameRule).
func (s *Store) Login(id Identity, t Token, refresh *SealedRefresh, names NameRule) (Identity, Token, *Handover, error) {
	if err := s.ready(); err != nil {
		return Identity{}, Token{}, nil, err
	}
	if id.Login == "" || id.Provider == "" || t.Hash == "" {
		return Identity{}, Token{}, nil, fmt.Errorf("login: login, provider and token hash are required")
	}
	if err := checkSealed(refresh); err != nil {
		return Identity{}, Token{}, nil, fmt.Errorf("login: %w", err)
	}
	t.Login = id.Login
	now := toNanos(s.now())
	var (
		stored   Identity
		token    Token
		handover *Handover
	)
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		stored, handover, err = loginTx(tx, id, names, refresh, now)
		if err != nil {
			return err
		}
		token, err = insertToken(tx, t, now)
		return err
	})
	if err != nil {
		return Identity{}, Token{}, nil, fmt.Errorf("login %q: %w", id.Login, err)
	}
	return stored, token, handover, nil
}

// GetIdentity returns the identity row of login, or ErrUnknownIdentity.
func (s *Store) GetIdentity(login string) (Identity, error) {
	if err := s.ready(); err != nil {
		return Identity{}, err
	}
	id, err := scanIdentity(s.db.QueryRow(
		`SELECT `+identityColumns+` FROM identities WHERE login = ?`, login))
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, ErrUnknownIdentity
	}
	if err != nil {
		return Identity{}, fmt.Errorf("get identity: %w", err)
	}
	return id, nil
}

// ListIdentities returns the identities admitted by provider, ordered by
// login.
func (s *Store) ListIdentities(provider string) ([]Identity, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanIdentity,
		`SELECT `+identityColumns+` FROM identities WHERE provider = ? ORDER BY login ASC`, provider)
	if err != nil {
		return nil, fmt.Errorf("list identities: %w", err)
	}
	return out, nil
}

// SetIdentityChecked records that the admission of id was confirmed at the
// given time, through id.Via (which may differ from the stored one, for
// example after a move to another allowed org). It changes the row of
// id.Login only while that row is still id's holder (the same provider and
// subject): a check of one account is never recorded for the next holder of
// its name. ErrUnknownIdentity when the login has no row or another holder.
func (s *Store) SetIdentityChecked(id Identity, at time.Time) error {
	if err := s.ready(); err != nil {
		return err
	}
	n, err := execCount(s.db, `
		UPDATE identities SET via = ?, checked_at = ?
		WHERE login = ? AND provider = ? AND subject = ?`,
		id.Via, toNanos(at), id.Login, id.Provider, id.Subject)
	if err != nil {
		return fmt.Errorf("set identity checked: %w", err)
	}
	if n == 0 {
		return ErrUnknownIdentity
	}
	return nil
}

// CreateToken stores a token hash for a login that has an identity row
// (ErrUnknownIdentity otherwise). Created is the store's current time; the
// Created and RevokedAt fields of the argument are ignored. A hash that is
// already stored is an error. It returns the row as stored.
//
// The token is for whoever holds the login when CreateToken runs. A caller
// that has just admitted somebody under that login uses Login, which does
// both in one transaction.
func (s *Store) CreateToken(t Token) (Token, error) {
	if err := s.ready(); err != nil {
		return Token{}, err
	}
	if t.Hash == "" || t.Login == "" {
		return Token{}, fmt.Errorf("create token: hash and login are required")
	}
	now := toNanos(s.now())
	var stored Token
	err := withTx(s.db, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRow(`SELECT 1 FROM identities WHERE login = ?`, t.Login).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownIdentity
		}
		if err != nil {
			return err
		}
		stored, err = insertToken(tx, t, now)
		return err
	})
	if err != nil {
		return Token{}, fmt.Errorf("create token: %w", err)
	}
	return stored, nil
}

// insertToken writes the row of a new token and returns it as stored.
func insertToken(tx *sql.Tx, t Token, now int64) (Token, error) {
	return scanToken(tx.QueryRow(`
		INSERT INTO tokens (hash, login, label, created, expires, revoked)
		VALUES (?, ?, ?, ?, ?, 0)
		RETURNING `+tokenColumns,
		t.Hash, t.Login, t.Label, now, toNanos(t.Expires)))
}

// LookupToken returns the token row for hash, or ErrUnknownToken. A revoked
// or expired token is returned as it is: the caller decides with
// Token.Revoked and Token.Expired.
func (s *Store) LookupToken(hash string) (Token, error) {
	if err := s.ready(); err != nil {
		return Token{}, err
	}
	t, err := scanToken(s.db.QueryRow(`SELECT `+tokenColumns+` FROM tokens WHERE hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrUnknownToken
	}
	if err != nil {
		return Token{}, fmt.Errorf("lookup token: %w", err)
	}
	return t, nil
}

// RevokeToken revokes the token with the given hash, whatever its label, and
// in the same transaction the OAuth grants that were pasted from it (reason
// RevokedLogout). Revoking a token that is already revoked keeps the first
// revocation time. It returns the number of grants it revoked.
// ErrUnknownToken when the hash has no row.
func (s *Store) RevokeToken(hash string) (grants int, err error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	now := toNanos(s.now())
	err = withTx(s.db, func(tx *sql.Tx) error {
		n, err := execCount(tx, `
			UPDATE tokens SET revoked = CASE WHEN revoked = 0 THEN ? ELSE revoked END
			WHERE hash = ?`, now, hash)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrUnknownToken
		}
		grants, err = revokeGrantsWhere(tx, RevokedLogout, now, `parent = ?`, hash)
		return err
	})
	if errors.Is(err, ErrUnknownToken) {
		return 0, err
	}
	if err != nil {
		return 0, fmt.Errorf("revoke token: %w", err)
	}
	return grants, nil
}

// Revocation reports what RevokeTokensFor and RevokeTokensOf revoked.
type Revocation struct {
	// Tokens is the number of login tokens revoked.
	Tokens int
	// SkippedStatic is the number of static tokens left alone (RevokeTokensFor
	// only).
	SkippedStatic int
	// Grants is the number of OAuth grants revoked.
	Grants int
	// Codes is the number of unused authorization codes deleted.
	Codes int
	// Refresh is the number of stored refresh tokens deleted.
	Refresh int
	// Released reports that the login name of an OIDC holder was released:
	// another account of the issuer may take it over at its next login.
	Released bool
}

// revokeAccount revokes the login's tokens (the static ones left alone), its
// active grants with the reason, and deletes its unused codes and its stored
// refresh token.
func revokeAccount(tx *sql.Tx, login, reason string, now int64) (Revocation, error) {
	var r Revocation
	var err error
	r.Tokens, err = execCount(tx, `
		UPDATE tokens SET revoked = ?
		WHERE login = ? AND revoked = 0 AND label <> ?`, now, login, Static)
	if err != nil {
		return Revocation{}, err
	}
	if r.Grants, err = revokeGrantsWhere(tx, reason, now, `login = ?`, login); err != nil {
		return Revocation{}, err
	}
	if r.Codes, err = execCount(tx, `DELETE FROM oauth_codes WHERE login = ? AND used = 0`, login); err != nil {
		return Revocation{}, err
	}
	r.Refresh, err = execCount(tx, `DELETE FROM oidc_refresh WHERE login = ?`, login)
	return r, err
}

// RevokeTokensFor revokes every token of login that is not revoked yet,
// except the ones labelled Static: those follow the static-token
// configuration. It also revokes the login's OAuth grants (reason
// RevokedOperator), deletes its unused authorization codes and its stored
// refresh token, releases its name when it is an OIDC identity (see
// NameRule), and reports the counts, with the number of static tokens it
// skipped.
func (s *Store) RevokeTokensFor(login string) (Revocation, error) {
	if err := s.ready(); err != nil {
		return Revocation{}, err
	}
	var r Revocation
	now := toNanos(s.now())
	err := withTx(s.db, func(tx *sql.Tx) error {
		var err error
		r, err = revokeAccount(tx, login, RevokedOperator, now)
		if err != nil {
			return err
		}
		if r.Released, err = releaseName(tx, login, now); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT COUNT(*) FROM tokens WHERE login = ? AND label = ?`,
			login, Static).Scan(&r.SkippedStatic)
	})
	if err != nil {
		return Revocation{}, fmt.Errorf("revoke tokens for %q: %w", login, err)
	}
	return r, nil
}

// RevokeTokensOf revokes the tokens of id.Login as RevokeTokensFor does, the
// static ones left alone, and its OAuth grants (with reason) and unused codes
// and stored refresh token with them, but only while the login is still held
// by id (the same provider and subject), checked in the same transaction. A
// decision taken about one account (a re-check that found it gone) never
// reaches the next holder of its name, and a code approved just before it
// cannot be exchanged after it. ErrUnknownIdentity when the login has no row
// or another holder; nothing is revoked then.
//
// A generation names the stored refresh token the decision was taken with:
// unless the login's refresh row still has it, nothing happens (ErrStale),
// because a login in between proved the account again. An empty generation
// asks for no such check (the GitHub re-check has no refresh row). The
// reason RevokedAccountChanged also releases the name of an OIDC holder (see
// NameRule), and no other reason does.
func (s *Store) RevokeTokensOf(id Identity, reason, generation string) (Revocation, error) {
	if err := s.ready(); err != nil {
		return Revocation{}, err
	}
	var r Revocation
	now := toNanos(s.now())
	err := withTx(s.db, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRow(`SELECT 1 FROM identities WHERE login = ? AND provider = ? AND subject = ?`,
			id.Login, id.Provider, id.Subject).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownIdentity
		}
		if err != nil {
			return err
		}
		if generation != "" {
			err = tx.QueryRow(`
				SELECT 1 FROM oidc_refresh WHERE login = ? AND provider = ? AND subject = ? AND id = ?`,
				id.Login, id.Provider, id.Subject, generation).Scan(&one)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStale
			}
			if err != nil {
				return err
			}
		}
		if r, err = revokeAccount(tx, id.Login, reason, now); err != nil {
			return err
		}
		if reason == RevokedAccountChanged {
			r.Released, err = releaseName(tx, id.Login, now)
		}
		return err
	})
	if errors.Is(err, ErrUnknownIdentity) || errors.Is(err, ErrStale) {
		return Revocation{}, err
	}
	if err != nil {
		return Revocation{}, fmt.Errorf("revoke tokens of %q: %w", id.Login, err)
	}
	return r, nil
}

// ListTokens returns every token row of login, revoked and expired ones
// included, oldest first.
func (s *Store) ListTokens(login string) ([]Token, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanToken,
		`SELECT `+tokenColumns+` FROM tokens WHERE login = ? ORDER BY created ASC, hash ASC`, login)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	return out, nil
}

// PruneTokens deletes the tokens that expired at or before now and the ones
// revoked more than 24 hours before now. It returns the number of rows
// deleted.
func (s *Store) PruneTokens(now time.Time) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	n, err := execCount(s.db, `
		DELETE FROM tokens
		WHERE (expires <> 0 AND expires <= ?) OR (revoked <> 0 AND revoked < ?)`,
		toNanos(now), toNanos(now.Add(-revokedRetention)))
	if err != nil {
		return 0, fmt.Errorf("prune tokens: %w", err)
	}
	return n, nil
}

// SyncStaticTokens makes the static rows match the configuration, given as a
// map from login to token hash. The configuration is authoritative, and the
// whole sync is one transaction:
//
//   - every configured login gets an identity row with provider, subject and
//     via set for the static provider (subject = the login), so a fresh
//     database authenticates;
//   - a configured hash that is missing is inserted with the label Static,
//     and one that is present becomes a live static token of its configured
//     login again (revoked is cleared);
//   - a token labelled Static whose hash is not configured is deleted;
//   - the OAuth grants pasted from a token that is deleted, or that moves to
//     another login, are revoked (RevokedParentGone) and the unused codes
//     pasted from it are deleted, in the same transaction: a grant never
//     outlives its token, even when the token comes back later.
//
// A configured login whose identity row came from another provider changes
// hands here: the tokens and the sessions of its former holder are deleted
// before the static row is written. The hand-overs are returned ordered by
// login.
func (s *Store) SyncStaticTokens(tokens map[string]string) (StaticSync, error) {
	if err := s.ready(); err != nil {
		return StaticSync{}, err
	}
	logins := make([]string, 0, len(tokens))
	owner := make(map[string]string, len(tokens))
	for login, hash := range tokens {
		if login == "" || hash == "" {
			return StaticSync{}, fmt.Errorf("sync static tokens: empty login or token hash")
		}
		logins = append(logins, login)
	}
	sort.Strings(logins)
	for _, login := range logins {
		hash := tokens[login]
		if other, dup := owner[hash]; dup {
			return StaticSync{}, fmt.Errorf("sync static tokens: logins %q and %q share one token", other, login)
		}
		owner[hash] = login
	}

	now := toNanos(s.now())
	var out StaticSync
	err := withTx(s.db, func(tx *sql.Tx) error {
		for _, login := range logins {
			handover, err := syncStaticLogin(tx, login, tokens[login], now, &out.Orphaned)
			if err != nil {
				return err
			}
			if handover != nil {
				out.Handovers = append(out.Handovers, *handover)
			}
		}
		return deleteUnconfiguredStatic(tx, owner, now, &out.Orphaned)
	})
	if err != nil {
		return StaticSync{}, fmt.Errorf("sync static tokens: %w", err)
	}
	return out, nil
}

// StaticSync is what SyncStaticTokens changed besides the configured rows.
type StaticSync struct {
	// Handovers are the hand-overs, ordered by login.
	Handovers []Handover
	// Orphaned are the grants revoked because the static token they were
	// pasted from was deleted or moved to another login (reason
	// RevokedParentGone), as stored.
	Orphaned []Grant
}

// orphanPasted revokes the active grants pasted from the login token hash
// whose login is not keep (all of them for an empty keep) with the reason
// RevokedParentGone, appends them to orphaned, and deletes the unused codes
// pasted from it that are not keep's.
func orphanPasted(tx *sql.Tx, hash, keep string, now int64, orphaned *[]Grant) error {
	ids, err := queryStrings(tx, `
		SELECT id FROM oauth_grants WHERE revoked = 0 AND parent = ? AND login <> ?
		ORDER BY created ASC, rowid ASC`, hash, keep)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := revokeGrant(tx, id, RevokedParentGone, now); err != nil {
			return err
		}
		g, err := getGrant(tx, id)
		if err != nil {
			return err
		}
		*orphaned = append(*orphaned, g)
	}
	_, err = tx.Exec(`DELETE FROM oauth_codes WHERE parent = ? AND login <> ? AND used = 0`, hash, keep)
	return err
}

// syncStaticLogin writes the identity row and the token row of one configured
// login, after taking the login over from a holder another provider admitted.
// A hash that belonged to another login orphans what was pasted from it.
func syncStaticLogin(tx *sql.Tx, login, hash string, now int64, orphaned *[]Grant) (*Handover, error) {
	handover, err := handOver(tx, login, Static, login)
	if err != nil {
		return nil, err
	}
	if err := orphanPasted(tx, hash, login, now, orphaned); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`
		INSERT INTO identities (login, provider, subject, via, first_seen, last_login, checked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(login) DO UPDATE SET via = excluded.via, checked_at = excluded.checked_at`,
		login, Static, login, Static, now, now, now); err != nil {
		return nil, err
	}
	_, err = tx.Exec(`
		INSERT INTO tokens (hash, login, label, created, expires, revoked)
		VALUES (?, ?, ?, ?, 0, 0)
		ON CONFLICT(hash) DO UPDATE SET
			login = excluded.login, label = excluded.label, expires = 0, revoked = 0`,
		hash, login, Static, now)
	if err != nil {
		return nil, err
	}
	return handover, nil
}

// deleteUnconfiguredStatic deletes the static tokens whose hash is not a key
// of configured, and orphans what was pasted from them.
func deleteUnconfiguredStatic(tx *sql.Tx, configured map[string]string, now int64, orphaned *[]Grant) error {
	hashes, err := queryStrings(tx, `SELECT hash FROM tokens WHERE label = ?`, Static)
	if err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, ok := configured[hash]; ok {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM tokens WHERE hash = ?`, hash); err != nil {
			return err
		}
		if err := orphanPasted(tx, hash, "", now, orphaned); err != nil {
			return err
		}
	}
	return nil
}
