-- Tables added to schema version 2 after databases of that version existed.
--
-- Every statement here is CREATE TABLE IF NOT EXISTS, or CREATE INDEX IF NOT
-- EXISTS on a table of this file, and Open runs this file on every database
-- at version 2 (createSchema runs it for a new one, right after
-- schema.sql). A database made by a build that did not know these
-- tables gets them empty, which is the state they have in a database where
-- no log was removed and no cursor placed yet. Nothing here may change or
-- read an existing table: that would be a migration, and needs a version.

-- The seq a log had reached when it was removed, under the name it had. A
-- log that is created under that name again starts from this head, and the
-- row goes into the new log (insertLog). So the numbering of a name never
-- starts over, and a pair (log name, seq) names one message for good: an ack
-- or a floor a client still holds for the removed log cannot point at a
-- message of the new one. A log that never held a message leaves no row.
CREATE TABLE IF NOT EXISTS retired_logs (
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    head INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
);

-- A replay that is under way: the cursor of a session on a log was placed
-- below the head (a new subscription to a topic that holds messages, or a
-- subscribe that named a position). handed is the seq up to which the log
-- was handed to the session since, and upto the head at the placement, where
-- the replay ends. An ack beyond handed is one for a delivery from before the
-- cursor was placed: it is not applied, or it would move the cursor past
-- messages the placement asked for again. The row goes when the replay was
-- handed out up to upto, with the subscription, and with the session.
CREATE TABLE IF NOT EXISTS replays (
    login   TEXT NOT NULL,
    session TEXT NOT NULL,
    log_id  INTEGER NOT NULL,
    upto    INTEGER NOT NULL,
    handed  INTEGER NOT NULL,
    PRIMARY KEY (login, session, log_id)
);

-- The one webhook of a session: where the broker pushes the session's
-- messages. id is random and new on every set, so a late result for a webhook
-- that was replaced or handed over lands on no row. url_enc and secret_enc
-- are sealed by the broker's key; the store never sees them in the clear.
-- disabled is when the webhook was disabled, 0 while it is not.
CREATE TABLE IF NOT EXISTS webhooks (
    login           TEXT NOT NULL,
    session         TEXT NOT NULL,
    id              TEXT NOT NULL UNIQUE,
    token_hash      TEXT NOT NULL,
    url_enc         BLOB NOT NULL,
    secret_enc      BLOB NOT NULL,
    format          TEXT NOT NULL,
    header          TEXT NOT NULL DEFAULT '',
    prefix          TEXT NOT NULL DEFAULT '',
    encoding        TEXT NOT NULL DEFAULT '',
    created         INTEGER NOT NULL,
    updated         INTEGER NOT NULL,
    failures        INTEGER NOT NULL DEFAULT 0,
    first_failure   INTEGER NOT NULL DEFAULT 0,
    last_ok         INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT NOT NULL DEFAULT '',
    disabled        INTEGER NOT NULL DEFAULT 0,
    disabled_reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (login, session)
);

-- How often the cursor of a session on a log was placed again below the head
-- (a rewind, or a new subscription after an unsubscribe). The first cursor of
-- a session on a log is no rewind. No row reads as 0.
CREATE TABLE IF NOT EXISTS placements (
    login    TEXT NOT NULL,
    session  TEXT NOT NULL,
    log_id   INTEGER NOT NULL,
    rewinds  INTEGER NOT NULL,
    PRIMARY KEY (login, session, log_id)
);

-- OAuth clients of the MCP facade registered by DCR. redirect_uris is a JSON
-- array. last_used is set by an authorization request and a code exchange,
-- exchanged is 1 once a code of the client was exchanged.
CREATE TABLE IF NOT EXISTS oauth_clients (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL DEFAULT '',
    redirect_uris    TEXT NOT NULL,
    application_type TEXT NOT NULL DEFAULT '',
    created          INTEGER NOT NULL,
    last_used        INTEGER NOT NULL DEFAULT 0,
    exchanged        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oauth_clients_last_used ON oauth_clients (last_used);

-- Authorization codes, by hash. used is 0 until the exchange. parent is the
-- hash of the login token the code was pasted from, '' for a GitHub sign-in.
-- grant_id is the grant made from the code once it is used.
CREATE TABLE IF NOT EXISTS oauth_codes (
    hash           TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    client_name    TEXT NOT NULL DEFAULT '',
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    login          TEXT NOT NULL,
    provider       TEXT NOT NULL,
    subject        TEXT NOT NULL,
    parent         TEXT NOT NULL DEFAULT '',
    method         TEXT NOT NULL,
    created        INTEGER NOT NULL,
    expires        INTEGER NOT NULL,
    used           INTEGER NOT NULL DEFAULT 0,
    grant_id       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_login ON oauth_codes (login);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_client ON oauth_codes (client_id);

-- A grant: one refresh family. revoked is 0 while active. expires is the
-- expiry of its current refresh token, capped by the token TTL. family is the
-- hash of the family secret every refresh token of the grant carries, so a
-- rotated token whose row is gone is still known as one of the grant's.
CREATE TABLE IF NOT EXISTS oauth_grants (
    id             TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    client_name    TEXT NOT NULL DEFAULT '',
    login          TEXT NOT NULL,
    provider       TEXT NOT NULL,
    subject        TEXT NOT NULL,
    parent         TEXT NOT NULL DEFAULT '',
    resource       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    method         TEXT NOT NULL,
    created        INTEGER NOT NULL,
    expires        INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    revoked_reason TEXT NOT NULL DEFAULT '',
    family         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_family ON oauth_grants (family);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_login ON oauth_grants (login);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_parent ON oauth_grants (parent);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_client ON oauth_grants (client_id);

-- Access and refresh tokens of the grants, by hash. used is when a refresh
-- token was rotated.
CREATE TABLE IF NOT EXISTS oauth_tokens (
    hash     TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    kind     TEXT NOT NULL,
    created  INTEGER NOT NULL,
    expires  INTEGER NOT NULL,
    used     INTEGER NOT NULL DEFAULT 0,
    revoked  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant ON oauth_tokens (grant_id);

-- The issuer's refresh token of an OIDC login, sealed by the broker. One row
-- per login, written with the identity (Login, LoginWithCode) and deleted
-- with it on a hand-over. id is the generation: a new login or a rotation
-- writes a new one, and the broker binds it, with the provider and the
-- subject, into the additional data of the seal, so a row never opens for
-- another account.
-- state: '' (normal), 'unanswered' (the last refresh request got no answer),
-- 'stalled' (invalid_grant after an unanswered request: not refreshed again;
-- revoked as recheck_stalled once state_at is 24 hours old).
CREATE TABLE IF NOT EXISTS oidc_refresh (
    login     TEXT PRIMARY KEY,
    provider  TEXT NOT NULL,
    subject   TEXT NOT NULL,
    id        TEXT NOT NULL,
    sealed    BLOB NOT NULL,
    created   INTEGER NOT NULL,
    refreshed INTEGER NOT NULL DEFAULT 0,
    state     TEXT NOT NULL DEFAULT '',
    state_at  INTEGER NOT NULL DEFAULT 0
);

-- The groups claim a re-check answer about a stored refresh token carried.
-- Since such an answer the issuer is known to send the claim of that name on a
-- refresh of this login, so an answer without it means an account with no
-- group. The row goes with the refresh token (ON DELETE CASCADE): a new login
-- starts without it, or an issuer that stops sending the claim on a refresh
-- would end every login again at each round.
CREATE TABLE IF NOT EXISTS oidc_groups_seen (
    login TEXT PRIMARY KEY REFERENCES oidc_refresh(login) ON DELETE CASCADE,
    claim TEXT NOT NULL
);

-- A login name whose holder was released (the operator's token revoke, or a
-- re-check that found the issuer gives the holder another name): the next
-- login of another subject of the same issuer may take it over. Deleted when
-- the name changes hands or the released subject logs in again.
CREATE TABLE IF NOT EXISTS oidc_released (
    login    TEXT PRIMARY KEY,
    subject  TEXT NOT NULL,
    released INTEGER NOT NULL
);
