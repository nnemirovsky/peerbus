-- Tables added to schema version 2 after databases of that version existed.
--
-- Every statement here is CREATE TABLE IF NOT EXISTS, and Open runs this file
-- on every database at version 2 (createSchema runs it for a new one, right
-- after schema.sql). A database made by a build that did not know these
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
