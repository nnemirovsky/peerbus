package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProviderOIDC is the provider name of an identity an OpenID Connect issuer
// admitted. The store knows it for the one rule of the login names that
// belongs to it (see NameRule and the release of a name).
const ProviderOIDC = "oidc"

// Why a grant was revoked by the re-check of an OIDC login (Grant.RevokedReason
// and the reason of RevokeTokensOf).
const (
	// RevokedIssuerRefused is the issuer refusing the stored refresh token.
	RevokedIssuerRefused = "issuer_refused"
	// RevokedAccountChanged is the issuer naming the account differently: the
	// name is released with it.
	RevokedAccountChanged = "account_changed"
	// RevokedPolicyDenied is a claim of the account that fails the policy.
	RevokedPolicyDenied = "policy_denied"
	// RevokedRecheckStalled is a login whose re-check stood stalled for the
	// stall limit.
	RevokedRecheckStalled = "recheck_stalled"
)

// The states of a stored refresh token (RefreshRow.State).
const (
	// RefreshNormal is a token whose last use got an answer.
	RefreshNormal = ""
	// RefreshUnanswered marks a refresh request that got no answer: the
	// issuer may have rotated the token.
	RefreshUnanswered = "unanswered"
	// RefreshStalled marks an invalid_grant after an unanswered request. The
	// row is not refreshed again.
	RefreshStalled = "stalled"
)

// ErrStale is returned by a call that names a refresh generation which the
// row no longer has: the login moved on (a new login, a rotation) while the
// caller decided about the older one. Nothing was changed.
var ErrStale = errors.New("store: stale refresh generation")

// ErrNameHeld is returned by Login and LoginWithCode when the login name is
// held by another account of the protected issuer (see NameRule). Nothing
// was written.
var ErrNameHeld = errors.New("store: login name held by another account")

// SealedRefresh is an issuer's refresh token as the broker sealed it. The
// store never sees the token itself. ID is the generation, a value the broker
// picked and bound into the seal.
type SealedRefresh struct {
	ID     string
	Sealed []byte
}

// NameRule is the rule of Login and LoginWithCode for a login name that is
// held by another account. Protect is the prefix of the subjects whose holder
// is never handed over at login (an OIDC broker passes "<issuer>#"); empty
// means the hand-over of any holder.
type NameRule struct {
	Protect string
}

// RefreshRow is a stored refresh token with the identity it belongs to.
type RefreshRow struct {
	Login    string
	Provider string
	Subject  string
	// ID is the generation of the stored token.
	ID     string
	Sealed []byte
	// Via is the identity row's via.
	Via     string
	Created time.Time
	// Refreshed is when the row last got an answer from the issuer, zero
	// while it never did.
	Refreshed time.Time
	// State is one of RefreshNormal, RefreshUnanswered and RefreshStalled.
	State string
	// StateAt is when the row entered its state, zero in the normal state.
	StateAt time.Time
	// GroupsClaim is the name of the groups claim that an earlier re-check
	// answer about this login carried, empty while none did. A new login
	// starts empty.
	GroupsClaim string
}

// RefreshUpdate is a change of a stored refresh token (RotateRefresh).
type RefreshUpdate struct {
	// Next is the rotated token under a new generation, nil to keep the
	// stored one.
	Next *SealedRefresh
	// Via and Checked: the identity's via and check time move only when
	// Checked is set.
	Via     string
	Checked bool
	// State is the state the row ends in.
	State string
	// GroupsClaim is the name of the groups claim the answer carried, empty
	// to keep what is recorded.
	GroupsClaim string
}

func checkSealed(r *SealedRefresh) error {
	if r != nil && (r.ID == "" || len(r.Sealed) == 0) {
		return errors.New("refresh token: generation and sealed value are required")
	}
	return nil
}

// loginTx is the part of Login and LoginWithCode that records the account:
// the name rule, the identity row, the release of a name and the refresh row,
// which after it is exactly refresh (nil: none).
func loginTx(tx *sql.Tx, id Identity, names NameRule, refresh *SealedRefresh, now int64) (Identity, *Handover, error) {
	if names.Protect != "" {
		if err := checkNameHeld(tx, id, names); err != nil {
			return Identity{}, nil, err
		}
	}
	stored, handover, err := upsertIdentity(tx, id, now)
	if err != nil {
		return Identity{}, nil, err
	}
	if _, err := tx.Exec(`DELETE FROM oidc_released WHERE login = ? AND subject = ?`,
		stored.Login, stored.Subject); err != nil {
		return Identity{}, nil, err
	}
	if _, err := tx.Exec(`DELETE FROM oidc_refresh WHERE login = ?`, stored.Login); err != nil {
		return Identity{}, nil, err
	}
	if refresh != nil {
		if _, err := tx.Exec(`
			INSERT INTO oidc_refresh (login, provider, subject, id, sealed, created)
			VALUES (?, ?, ?, ?, ?, ?)`,
			stored.Login, stored.Provider, stored.Subject, refresh.ID, refresh.Sealed, now); err != nil {
			return Identity{}, nil, err
		}
	}
	return stored, handover, nil
}

// checkNameHeld is ErrNameHeld when the login's row is another account of
// the protected issuer that was not released.
func checkNameHeld(tx *sql.Tx, id Identity, names NameRule) error {
	var subject string
	err := tx.QueryRow(`SELECT subject FROM identities WHERE login = ? AND provider = ?`,
		id.Login, id.Provider).Scan(&subject)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if subject == id.Subject || !strings.HasPrefix(subject, names.Protect) {
		return nil
	}
	var one int
	err = tx.QueryRow(`SELECT 1 FROM oidc_released WHERE login = ? AND subject = ?`,
		id.Login, subject).Scan(&one)
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNameHeld
	}
	return err
}

// releaseName lets another account of an OIDC issuer take login over, if the
// row of login is an OIDC identity.
func releaseName(tx *sql.Tx, login string, now int64) (bool, error) {
	var subject string
	err := tx.QueryRow(`SELECT subject FROM identities WHERE login = ? AND provider = ?`,
		login, ProviderOIDC).Scan(&subject)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(`
		INSERT INTO oidc_released (login, subject, released) VALUES (?, ?, ?)
		ON CONFLICT(login) DO UPDATE SET subject = excluded.subject, released = excluded.released`,
		login, subject, now)
	return err == nil, err
}

const refreshColumns = `r.login, r.provider, r.subject, r.id, r.sealed, i.via, r.created, r.refreshed, r.state, r.state_at, COALESCE(g.claim, '')`

func scanRefresh(row scanner) (RefreshRow, error) {
	var r RefreshRow
	var created, refreshed, stateAt int64
	if err := row.Scan(&r.Login, &r.Provider, &r.Subject, &r.ID, &r.Sealed, &r.Via,
		&created, &refreshed, &r.State, &stateAt, &r.GroupsClaim); err != nil {
		return RefreshRow{}, err
	}
	r.Created = fromNanos(created)
	r.Refreshed = fromNanos(refreshed)
	r.StateAt = fromNanos(stateAt)
	return r, nil
}

// ListRefresh returns the stored refresh tokens of the logins that provider
// admitted, ordered by login. A row whose identity row has another provider
// or subject is left out.
func (s *Store) ListRefresh(provider string) ([]RefreshRow, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanRefresh, `
		SELECT `+refreshColumns+` FROM oidc_refresh r
		JOIN identities i ON i.login = r.login AND i.provider = r.provider AND i.subject = r.subject
		LEFT JOIN oidc_groups_seen g ON g.login = r.login
		WHERE r.provider = ? ORDER BY r.login ASC`, provider)
	if err != nil {
		return nil, fmt.Errorf("list refresh: %w", err)
	}
	return out, nil
}

// RotateRefresh applies a re-check's answer about row at the given time, in
// one transaction: the identity row must still have row's provider and
// subject (ErrUnknownIdentity) and the refresh row row's generation
// (ErrStale), or nothing changes. The new generation is written when
// u.Next is set; the time of the last answer moves with it and with every
// answer that ends the unanswered state; the state is u.State, and its time
// is kept while the state stays the same; u.GroupsClaim is recorded when it is
// set; the identity's via and check time
// move only when u.Checked is set.
func (s *Store) RotateRefresh(row RefreshRow, u RefreshUpdate, at time.Time) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkSealed(u.Next); err != nil {
		return fmt.Errorf("rotate refresh: %w", err)
	}
	n := toNanos(at)
	err := withTx(s.db, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRow(`SELECT 1 FROM identities WHERE login = ? AND provider = ? AND subject = ?`,
			row.Login, row.Provider, row.Subject).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUnknownIdentity
		}
		if err != nil {
			return err
		}
		var nextID string
		var nextSealed []byte
		if u.Next != nil {
			nextID, nextSealed = u.Next.ID, u.Next.Sealed
		}
		answered := u.Next != nil || u.State == RefreshNormal
		changed, err := execCount(tx, `
			UPDATE oidc_refresh SET
				id = CASE WHEN ? <> '' THEN ? ELSE id END,
				sealed = CASE WHEN ? <> '' THEN ? ELSE sealed END,
				refreshed = CASE WHEN ? THEN ? ELSE refreshed END,
				state_at = CASE WHEN ? = '' THEN 0 WHEN state = ? THEN state_at ELSE ? END,
				state = ?
			WHERE login = ? AND provider = ? AND subject = ? AND id = ?`,
			nextID, nextID, nextID, nextSealed, answered, n, u.State, u.State, n, u.State,
			row.Login, row.Provider, row.Subject, row.ID)
		if err != nil {
			return err
		}
		if changed == 0 {
			return ErrStale
		}
		if u.GroupsClaim != "" {
			if _, err := tx.Exec(`
				INSERT INTO oidc_groups_seen (login, claim) VALUES (?, ?)
				ON CONFLICT(login) DO UPDATE SET claim = excluded.claim`, row.Login, u.GroupsClaim); err != nil {
				return err
			}
		}
		if !u.Checked {
			return nil
		}
		_, err = tx.Exec(`
			UPDATE identities SET via = ?, checked_at = ?
			WHERE login = ? AND provider = ? AND subject = ?`,
			u.Via, n, row.Login, row.Provider, row.Subject)
		return err
	})
	if errors.Is(err, ErrUnknownIdentity) || errors.Is(err, ErrStale) {
		return err
	}
	if err != nil {
		return fmt.Errorf("rotate refresh: %w", err)
	}
	return nil
}

// PruneRefresh deletes the stored refresh tokens of the logins that have no
// login token that is neither revoked nor expired, no live grant and no
// unused unexpired authorization code at now: the broker does not keep an
// issuer's session alive for nobody. It returns the number of rows deleted.
func (s *Store) PruneRefresh(now time.Time) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	n := toNanos(now)
	deleted, err := execCount(s.db, `
		DELETE FROM oidc_refresh WHERE
			NOT EXISTS (SELECT 1 FROM tokens t WHERE t.login = oidc_refresh.login
				AND t.revoked = 0 AND (t.expires = 0 OR t.expires > ?))
			AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.login = oidc_refresh.login
				AND g.revoked = 0 AND g.expires > ?)
			AND NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.login = oidc_refresh.login
				AND c.used = 0 AND c.expires > ?)`, n, n, n)
	if err != nil {
		return 0, fmt.Errorf("prune refresh: %w", err)
	}
	return deleted, nil
}
