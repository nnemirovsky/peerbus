package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/nnemirovsky/peerbus/internal/wire"
)

// ErrIDConflict is returned by Append when the message id is already stored
// with another payload.
var ErrIDConflict = errors.New("store: message id is in use with another payload")

// ErrUnknownMessage is returned when no message has the given id.
var ErrUnknownMessage = errors.New("store: unknown message")

// MessageRow is one stored message.
type MessageRow struct {
	// ID is the message id, unique across the store.
	ID string
	// Log names the log the message belongs to. For Append it is the
	// destination.
	Log wire.LogRef
	// LogID is the row id of that log. The store sets it.
	LogID int64
	// Seq is the position in the log, starting at 1. The store sets it.
	Seq int64
	// Sender is the authenticated peer name of the sender.
	Sender string
	// Payload is the sender's exact payload text. It is stored and returned
	// byte for byte.
	Payload []byte
	// SigAlg and SigValue are empty for an unsigned message.
	SigAlg   string
	SigValue string
	// SigCheck is one of the wire.SigCheck* values. Append stores
	// wire.SigCheckNone for an empty one.
	SigCheck string
	// KeyFP is the fingerprint of the key of a verified signature.
	KeyFP string
	// Received is when the store accepted the message. The store sets it.
	Received time.Time
}

// Size is what the message counts against the byte budget of a page of
// Unread: the bytes of its payload and of its signature, the two parts whose
// size the sender chooses. The rest of a row is short names and numbers.
func (m MessageRow) Size() int {
	return len(m.Payload) + len(m.SigValue)
}

// AppendResult reports what Append did.
type AppendResult struct {
	// LogID is the row id of the log that holds the message.
	LogID int64
	// Seq is the position of the message in that log.
	Seq int64
	// Duplicate is set when the id was already stored with the same payload:
	// nothing was written and LogID and Seq are those of the stored message.
	Duplicate bool
	// TopicCreated is set when the append created the topic log.
	TopicCreated bool
}

// messageColumns selects a MessageRow from messages m joined with logs l.
const messageColumns = `m.id, m.log_id, l.kind, l.name, m.seq, m.sender, m.payload,
	m.sig_alg, m.sig_value, m.sig_check, m.key_fp, m.received`

func scanMessage(row scanner) (MessageRow, error) {
	var m MessageRow
	var kind string
	var received int64
	if err := row.Scan(&m.ID, &m.LogID, &kind, &m.Log.Name, &m.Seq, &m.Sender, &m.Payload,
		&m.SigAlg, &m.SigValue, &m.SigCheck, &m.KeyFP, &received); err != nil {
		return MessageRow{}, err
	}
	m.Log.Kind = wire.Kind(kind)
	m.Received = fromNanos(received)
	return m, nil
}

// Append adds a message to the log named by row.Log, in one transaction, and
// stamps it with the next seq of that log and the current time. The LogID,
// Seq and Received fields of the argument are ignored.
//
// Message ids are unique across the store. An id that is already stored with
// the same payload bytes is a duplicate: nothing is written and the result
// carries the stored position with Duplicate set. The same id with another
// payload is ErrIDConflict.
//
// A topic log that does not exist is created when createTopic is set, inside
// the same transaction, so a concurrent retention sweep cannot delete the
// topic between its creation and the first message. Without createTopic a
// missing topic is ErrUnknownLog, and a missing inbox always is: the
// recipient session does not exist.
func (s *Store) Append(row MessageRow, createTopic bool) (AppendResult, error) {
	if err := s.ready(); err != nil {
		return AppendResult{}, err
	}
	if row.ID == "" || row.Sender == "" || len(row.Payload) == 0 {
		return AppendResult{}, fmt.Errorf("append: id, sender and payload are required")
	}
	if row.SigCheck == "" {
		row.SigCheck = wire.SigCheckNone
	}
	now := toNanos(s.now())
	var res AppendResult
	err := withTx(s.db, func(tx *sql.Tx) error {
		stored, err := lookupDuplicate(tx, row)
		if err != nil || stored.Duplicate {
			res = stored
			return err
		}
		l, created, err := resolveLog(tx, row.Log, createTopic, row.Sender, now)
		if err != nil {
			return err
		}
		seq := l.Head + 1
		if _, err := tx.Exec(`
			INSERT INTO messages (id, log_id, seq, sender, payload, sig_alg, sig_value, sig_check, key_fp, received)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.ID, l.ID, seq, row.Sender, row.Payload, row.SigAlg, row.SigValue, row.SigCheck, row.KeyFP, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE logs SET head = ?, last_activity = ? WHERE id = ?`, seq, now, l.ID); err != nil {
			return err
		}
		res = AppendResult{LogID: l.ID, Seq: seq, TopicCreated: created}
		return nil
	})
	if err != nil {
		return AppendResult{}, fmt.Errorf("append %q: %w", row.ID, err)
	}
	return res, nil
}

// lookupDuplicate looks for a stored message with the id of row. It returns
// the stored position with Duplicate set when the payload bytes and the
// signature (algorithm and value) match, ErrIDConflict when either differs,
// and a zero result when the id is free.
func lookupDuplicate(tx *sql.Tx, row MessageRow) (AppendResult, error) {
	var res AppendResult
	var payload []byte
	var sigAlg, sigValue string
	err := tx.QueryRow(`SELECT log_id, seq, payload, sig_alg, sig_value FROM messages WHERE id = ?`, row.ID).
		Scan(&res.LogID, &res.Seq, &payload, &sigAlg, &sigValue)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return AppendResult{}, nil
	case err != nil:
		return AppendResult{}, err
	case !bytes.Equal(payload, row.Payload) || sigAlg != row.SigAlg || sigValue != row.SigValue:
		return AppendResult{}, ErrIDConflict
	}
	res.Duplicate = true
	return res, nil
}

// GetMessage returns the message with the given id, or ErrUnknownMessage.
func (s *Store) GetMessage(id string) (MessageRow, error) {
	if err := s.ready(); err != nil {
		return MessageRow{}, err
	}
	m, err := scanMessage(s.db.QueryRow(`
		SELECT `+messageColumns+`
		FROM messages m JOIN logs l ON l.id = m.log_id
		WHERE m.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return MessageRow{}, ErrUnknownMessage
	}
	if err != nil {
		return MessageRow{}, fmt.Errorf("get message: %w", err)
	}
	return m, nil
}
