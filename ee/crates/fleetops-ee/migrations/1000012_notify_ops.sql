-- Operations alerts (notifications): rules that send when an agent goes
-- offline, a scheduled backup fails, or a stack deploy fails. A rule is
-- either about CVEs or about operations; an operations rule ignores the
-- severity and image filters.
ALTER TABLE ee_notify_rules ADD COLUMN kind TEXT NOT NULL DEFAULT 'cve' CHECK (kind IN ('cve', 'ops'));
-- JSON list of operations events: "agent_offline", "backup_failed", "deploy_failed".
ALTER TABLE ee_notify_rules ADD COLUMN events TEXT NOT NULL DEFAULT '[]';

-- The last audit entry operations alerts have read. Set to the newest
-- entry the first time, so turning this on doesn't replay history.
CREATE TABLE ee_notify_ops_cursor (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    audit_id INTEGER NOT NULL
);

-- Agents seen disconnected: since when, and when the offline alert went
-- out (null until it has). Removed when the agent is back.
CREATE TABLE ee_notify_agent_down (
    env_id     INTEGER PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    down_since INTEGER NOT NULL,
    alerted_at INTEGER
);

-- When a rule last sent about a key (a stack, or backups), so a git sync
-- that fails on every poll is one message an hour, not one per poll.
CREATE TABLE ee_notify_ops_sent (
    rule_id INTEGER NOT NULL REFERENCES ee_notify_rules(id) ON DELETE CASCADE,
    key     TEXT    NOT NULL,
    sent_at INTEGER NOT NULL,
    PRIMARY KEY (rule_id, key)
);
