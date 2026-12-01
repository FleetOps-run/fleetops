-- Terminal session recording (session recording spec). A session and its
-- chunks go when the start audit row is pruned.
CREATE TABLE ee_exec_sessions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id          INTEGER NOT NULL UNIQUE REFERENCES audit_log(id) ON DELETE CASCADE,
    user_id           INTEGER,
    environment_id    INTEGER,
    target_type       TEXT    NOT NULL,
    target_id         TEXT    NOT NULL,
    container         TEXT,
    command           TEXT    NOT NULL,
    cols              INTEGER NOT NULL,
    rows              INTEGER NOT NULL,
    started_at        INTEGER NOT NULL,
    ended_at          INTEGER,
    exit_code         INTEGER,
    out_bytes         INTEGER NOT NULL DEFAULT 0,
    text_bytes        INTEGER NOT NULL DEFAULT 0,
    chunks            INTEGER NOT NULL DEFAULT 0,
    status            TEXT,
    transcript_status TEXT
);
CREATE INDEX ee_exec_sessions_open ON ee_exec_sessions(ended_at) WHERE ended_at IS NULL;

CREATE TABLE ee_exec_chunks (
    session_id INTEGER NOT NULL REFERENCES ee_exec_sessions(id) ON DELETE CASCADE,
    seq        INTEGER NOT NULL,
    events     TEXT    NOT NULL,
    PRIMARY KEY (session_id, seq)
);

-- Summary-only sinks skip `exec.transcript` rows.
ALTER TABLE ee_audit_sinks ADD COLUMN include_transcripts INTEGER NOT NULL DEFAULT 1;
