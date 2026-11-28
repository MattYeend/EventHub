ALTER TABLE sessions
    ADD COLUMN last_seen_at DATETIME NOT NULL DEFAULT (UTC_TIMESTAMP()) AFTER created_at
-- split
ALTER TABLE sessions ADD KEY idx_sessions_last_seen (last_seen_at)