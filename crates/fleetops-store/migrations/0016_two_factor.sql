-- Two-factor sign-in with an authenticator app (TOTP, RFC 6238), which
-- each user turns on for themselves.

-- The shared secret, sealed. enabled_at stays null while the user is
-- setting it up; last_step is the newest 30-second step a code was
-- accepted for, so a code works once.
CREATE TABLE user_totp (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret     TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    enabled_at INTEGER,
    last_step  INTEGER NOT NULL DEFAULT 0
);

-- Single-use codes for when the authenticator is lost; only hashes kept.
CREATE TABLE user_recovery_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT    NOT NULL,
    used_at   INTEGER
);
CREATE INDEX user_recovery_codes_user ON user_recovery_codes(user_id);

-- A sign-in whose password was right, waiting for its code.
CREATE TABLE login_challenges (
    token_hash    TEXT    PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    lifetime_secs INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0
);
