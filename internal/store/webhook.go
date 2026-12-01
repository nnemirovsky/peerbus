package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrUnknownWebhook is returned when a session has no webhook.
var ErrUnknownWebhook = errors.New("store: unknown webhook")

// Webhook is the stored webhook of one session. URLEnc and SecretEnc are
// sealed by the broker; the store keeps them as given.
type Webhook struct {
	Login   string
	Session string
	// ID is random and new on every set: the generation of the webhook.
	ID string
	// TokenHash is the hash of the token that set the webhook.
	TokenHash string
	URLEnc    []byte
	SecretEnc []byte
	// Format is "github" or "standard".
	Format   string
	Header   string
	Prefix   string
	Encoding string
	// Created is when the session first had a webhook of this row, Updated the
	// latest set.
	Created time.Time
	Updated time.Time
	// Failures counts consecutive failed deliveries; FirstFailure is when the
	// run began.
	Failures     int
	FirstFailure time.Time
	LastOK       time.Time
	// LastError is the classified reason of the latest failure.
	LastError string
	// Disabled is when the webhook was disabled; zero while it is not.
	Disabled       time.Time
	DisabledReason string
}

// Key returns the key of the webhook's session.
func (w Webhook) Key() SessionKey { return SessionKey{Login: w.Login, Name: w.Session} }

const webhookColumns = `login, session, id, token_hash, url_enc, secret_enc, format, header, prefix, encoding,
	created, updated, failures, first_failure, last_ok, last_error, disabled, disabled_reason`

func scanWebhook(row scanner) (Webhook, error) {
	var w Webhook
	var created, updated, firstFailure, lastOK, disabled int64
	err := row.Scan(&w.Login, &w.Session, &w.ID, &w.TokenHash, &w.URLEnc, &w.SecretEnc,
		&w.Format, &w.Header, &w.Prefix, &w.Encoding, &created, &updated,
		&w.Failures, &firstFailure, &lastOK, &w.LastError, &disabled, &w.DisabledReason)
	if err != nil {
		return Webhook{}, err
	}
	w.Created = fromNanos(created)
	w.Updated = fromNanos(updated)
	w.FirstFailure = fromNanos(firstFailure)
	w.LastOK = fromNanos(lastOK)
	w.Disabled = fromNanos(disabled)
	return w, nil
}

// PutWebhook stores w as the webhook of its session, replacing the one it had.
// The row is new in every way that counts: the failures, the last error, the
// last success and the disabled state are cleared, and only Created is kept
// from the row it replaces. The caller supplies the id, the token hash and
// the sealed values; the times of w are ignored and the store's clock is used.
// A missing session is ErrUnknownSession. The stored row is returned.
func (s *Store) PutWebhook(w Webhook) (Webhook, error) {
	if err := s.ready(); err != nil {
		return Webhook{}, err
	}
	now := toNanos(s.now())
	var stored Webhook
	err := withTx(s.db, func(tx *sql.Tx) error {
		if _, err := lookupSession(tx, w.Key()); err != nil {
			return err
		}
		_, err := tx.Exec(`
			INSERT INTO webhooks (login, session, id, token_hash, url_enc, secret_enc,
				format, header, prefix, encoding, created, updated)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(login, session) DO UPDATE SET
				id = excluded.id, token_hash = excluded.token_hash,
				url_enc = excluded.url_enc, secret_enc = excluded.secret_enc,
				format = excluded.format, header = excluded.header,
				prefix = excluded.prefix, encoding = excluded.encoding,
				updated = excluded.updated, failures = 0, first_failure = 0,
				last_ok = 0, last_error = '', disabled = 0, disabled_reason = ''`,
			w.Login, w.Session, w.ID, w.TokenHash, w.URLEnc, w.SecretEnc,
			w.Format, w.Header, w.Prefix, w.Encoding, now, now)
		if err != nil {
			return err
		}
		stored, err = scanWebhook(tx.QueryRow(`SELECT `+webhookColumns+` FROM webhooks WHERE login = ? AND session = ?`,
			w.Login, w.Session))
		return err
	})
	if err != nil {
		return Webhook{}, fmt.Errorf("put webhook of %q: %w", w.Key().Peer(), err)
	}
	return stored, nil
}

// GetWebhook returns the webhook of the session of key, or ErrUnknownWebhook.
func (s *Store) GetWebhook(key SessionKey) (Webhook, error) {
	if err := s.ready(); err != nil {
		return Webhook{}, err
	}
	w, err := scanWebhook(s.db.QueryRow(`SELECT `+webhookColumns+` FROM webhooks WHERE login = ? AND session = ?`,
		key.Login, key.Name))
	return w, webhookErr("get", key.Peer(), err)
}

// GetWebhookByID returns the webhook with the given generation id, or
// ErrUnknownWebhook when no row has it any more.
func (s *Store) GetWebhookByID(id string) (Webhook, error) {
	if err := s.ready(); err != nil {
		return Webhook{}, err
	}
	w, err := scanWebhook(s.db.QueryRow(`SELECT `+webhookColumns+` FROM webhooks WHERE id = ?`, id))
	return w, webhookErr("get", id, err)
}

func webhookErr(op, what string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrUnknownWebhook
	default:
		return fmt.Errorf("%s webhook %q: %w", op, what, err)
	}
}

// DeleteWebhook removes the webhook of the session of key. It returns the
// generation id of the row it removed, or "" when there was none.
func (s *Store) DeleteWebhook(key SessionKey) (string, error) {
	if err := s.ready(); err != nil {
		return "", err
	}
	var id string
	err := s.db.QueryRow(`DELETE FROM webhooks WHERE login = ? AND session = ? RETURNING id`,
		key.Login, key.Name).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("delete webhook of %q: %w", key.Peer(), err)
	}
	return id, nil
}

// ListWebhooks returns every webhook ordered by login and session.
func (s *Store) ListWebhooks() ([]Webhook, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	out, err := queryAll(s.db, scanWebhook, `SELECT `+webhookColumns+` FROM webhooks ORDER BY login, session`)
	if err != nil {
		return nil, fmt.Errorf("list webhooks: %w", err)
	}
	return out, nil
}

// RecordWebhookSuccess records a delivery the webhook with the given
// generation id accepted: it clears the failure run and the last error and
// stamps the time. For a row that is gone (replaced, deleted, handed over)
// nothing changes.
func (s *Store) RecordWebhookSuccess(id string) error {
	if err := s.ready(); err != nil {
		return err
	}
	_, err := s.db.Exec(`
		UPDATE webhooks SET failures = 0, first_failure = 0, last_error = '', last_ok = ?
		WHERE id = ?`, toNanos(s.now()), id)
	if err != nil {
		return fmt.Errorf("record webhook success: %w", err)
	}
	return nil
}

// RecordWebhookFailure counts a failed delivery on the webhook with the given
// generation id, starts the failure run when it is the first and keeps class
// as the last error. It returns the run as it stands afterwards: the failures
// in a row and when the run began. A row that is gone is ErrUnknownWebhook
// and nothing changes.
func (s *Store) RecordWebhookFailure(id, class string) (failures int, first time.Time, err error) {
	if err := s.ready(); err != nil {
		return 0, time.Time{}, err
	}
	var firstNanos int64
	err = s.db.QueryRow(`
		UPDATE webhooks SET
			first_failure = CASE WHEN failures = 0 THEN ? ELSE first_failure END,
			failures = failures + 1, last_error = ?
		WHERE id = ?
		RETURNING failures, first_failure`, toNanos(s.now()), class, id).Scan(&failures, &firstNanos)
	if err != nil {
		return 0, time.Time{}, webhookErr("record a failure of", id, err)
	}
	return failures, fromNanos(firstNanos), nil
}

// DisableWebhook marks the webhook with the given generation id disabled, with
// a reason, now. It reports whether this call disabled it: a row that is gone
// is left alone, so a late disable of a replaced webhook cannot touch its
// successor, and a row that is disabled already keeps its first time and
// reason, and is reported as false.
func (s *Store) DisableWebhook(id, reason string) (bool, error) {
	if err := s.ready(); err != nil {
		return false, err
	}
	n, err := execCount(s.db, `
		UPDATE webhooks SET disabled = ?, disabled_reason = ? WHERE id = ? AND disabled = 0`,
		toNanos(s.now()), reason, id)
	if err != nil {
		return false, fmt.Errorf("disable webhook: %w", err)
	}
	return n > 0, nil
}

// Rewinds returns, per log id, how often the cursor of the session of key was
// placed again below the head. A log without a row is not in the map, which
// reads as 0.
func (s *Store) Rewinds(key SessionKey) (map[int64]int64, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	type row struct{ log, n int64 }
	rows, err := queryAll(s.db, func(r scanner) (row, error) {
		var v row
		return v, r.Scan(&v.log, &v.n)
	}, `SELECT log_id, rewinds FROM placements WHERE login = ? AND session = ? AND rewinds > 0`,
		key.Login, key.Name)
	if err != nil {
		return nil, fmt.Errorf("rewinds: %w", err)
	}
	out := make(map[int64]int64, len(rows))
	for _, r := range rows {
		out[r.log] = r.n
	}
	return out, nil
}

// notePlacement records that the cursor of key on the log was placed at
// cursor, for Rewinds. subscribed says the session already had a cursor on
// the log. The first cursor is no rewind (0); one that existed without a row,
// from a database older than the table, counts as 1 when it is placed below
// the head; a later placement below the head adds one; one at the head
// changes nothing.
func notePlacement(tx *sql.Tx, key SessionKey, l Log, cursor int64, subscribed bool) error {
	below := cursor < l.Head
	first := int64(0)
	if subscribed && below {
		first = 1
	}
	add := int64(0)
	if below {
		add = 1
	}
	_, err := tx.Exec(`
		INSERT INTO placements (login, session, log_id, rewinds) VALUES (?, ?, ?, ?)
		ON CONFLICT(login, session, log_id) DO UPDATE SET rewinds = rewinds + ?`,
		key.Login, key.Name, l.ID, first, add)
	return err
}
