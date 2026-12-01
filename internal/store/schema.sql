-- peerbus durable store schema, version 2 (PRAGMA user_version = 2).
--
-- Applied once: by Open to a fresh database, and by Migrate after it has
-- dropped the v1 queue tables. See migrations.go. The v2 tables are created
-- without IF NOT EXISTS on purpose, so a database that already holds a table
-- of the same name is refused instead of being taken over. The tables that
-- joined version 2 later are in schema_added.sql.
--
-- Times are unix nanoseconds. A zero time means "not set".

-- One row per authenticated identity. login is stored lowercase. provider is
-- the identity provider that admitted it ("static" or "github"), subject its
-- stable id at that provider, via how it was admitted ("static", "user",
-- "org:<name>").
CREATE TABLE identities (
    login      TEXT PRIMARY KEY,
    provider   TEXT NOT NULL,
    subject    TEXT NOT NULL,
    via        TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_login INTEGER NOT NULL,
    checked_at INTEGER NOT NULL
);

-- Login tokens. Only the SHA-256 hex of a token is stored. expires = 0 means
-- the token never expires; revoked = 0 means it is not revoked, any other
-- value is the time of the revocation.
CREATE TABLE tokens (
    hash    TEXT PRIMARY KEY,
    login   TEXT NOT NULL,
    label   TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);

-- Durable sessions, owned by a login.
CREATE TABLE sessions (
    login     TEXT NOT NULL,
    name      TEXT NOT NULL,
    created   INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (login, name)
);

-- Every message is appended to exactly one log: a topic log, the inbox of a
-- session (kind "direct", name = the recipient peer name) or the built-in
-- broadcast log "*". head is the seq of the newest message ever appended
-- under the name of the log: a log created under a name that was used before
-- starts from the head the removed one had (retired_logs). last_activity is
-- set by a post and by a subscribe.
CREATE TABLE logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL,
    name          TEXT NOT NULL,
    created       INTEGER NOT NULL,
    created_by    TEXT NOT NULL,
    last_activity INTEGER NOT NULL,
    head          INTEGER NOT NULL DEFAULT 0,
    UNIQUE (kind, name)
);

-- Messages. payload is the sender's exact payload text, stored verbatim and
-- never re-encoded. seq is head + 1 of the log at the append: it starts at 1
-- for a name that is new and increases by 1 per message. sender is the
-- authenticated peer name. sig_alg and sig_value are empty for an unsigned
-- message.
CREATE TABLE messages (
    id        TEXT PRIMARY KEY,
    log_id    INTEGER NOT NULL,
    seq       INTEGER NOT NULL,
    sender    TEXT NOT NULL,
    payload   BLOB NOT NULL,
    sig_alg   TEXT NOT NULL DEFAULT '',
    sig_value TEXT NOT NULL DEFAULT '',
    sig_check TEXT NOT NULL DEFAULT 'none',
    key_fp    TEXT NOT NULL DEFAULT '',
    received  INTEGER NOT NULL,
    UNIQUE (log_id, seq)
);

CREATE INDEX idx_messages_received ON messages (received);

-- One read cursor per session per log it reads. cursor is the seq of the
-- last message the session has acked in that log.
CREATE TABLE subscriptions (
    login   TEXT NOT NULL,
    session TEXT NOT NULL,
    log_id  INTEGER NOT NULL,
    cursor  INTEGER NOT NULL,
    created INTEGER NOT NULL,
    PRIMARY KEY (login, session, log_id)
);

CREATE INDEX idx_subscriptions_log ON subscriptions (log_id);

-- Append-only audit log, unchanged from v1. The blake3 hash chain itself
-- lives in internal/audit; this table only gives it a durable shape:
--
--   seq       : monotonic chain position (0 = genesis).
--   prev_hash : hex hash of the previous row (genesis = blake3("")).
--   hash      : hex blake3(prev_hash || canonical_event).
--   event     : opaque canonical event blob.
--   ts        : unix nanos at append.
CREATE TABLE IF NOT EXISTS audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    seq       INTEGER NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL,
    event     BLOB NOT NULL,
    ts        INTEGER NOT NULL
);
