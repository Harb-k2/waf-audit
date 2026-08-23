from __future__ import annotations

import sqlite3
from pathlib import Path

DB_PATH = Path("waf/logs/waf.db")


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db() -> None:
    conn = get_connection()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT,
                type TEXT,
                path TEXT,
                reason TEXT,
                score REAL,
                message TEXT,
                raw_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'owner',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_login_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                sid TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked_at INTEGER,
                last_seen_at INTEGER,
                FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS csrf_tokens (
                token_hash TEXT PRIMARY KEY,
                sid TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY(sid) REFERENCES admin_sessions(sid) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_by TEXT,
                updated_at INTEGER NOT NULL,
                version INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                scope TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                window_started_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS detector_change_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                detector_name TEXT NOT NULL,
                action TEXT NOT NULL,
                previous_override INTEGER,
                new_override INTEGER,
                previous_mode TEXT NOT NULL,
                new_mode TEXT NOT NULL,
                previous_policy_version TEXT,
                new_policy_version TEXT,
                previous_rollout_percent INTEGER,
                new_rollout_percent INTEGER,
                changed_by TEXT,
                note TEXT,
                changed_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS finding_feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_id INTEGER NOT NULL,
                label TEXT NOT NULL CHECK(label IN ('true_positive', 'false_positive', 'needs_review')),
                note TEXT,
                submitted_by TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE(log_id, submitted_by),
                FOREIGN KEY(log_id) REFERENCES logs(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_login_attempts_updated_at ON login_attempts(updated_at);
            CREATE INDEX IF NOT EXISTS idx_detector_changes_detector_time ON detector_change_log(detector_name, changed_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_feedback_log_created ON finding_feedback(log_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_logs_type ON logs(type);
            CREATE INDEX IF NOT EXISTS idx_logs_type_id ON logs(type, id DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_timestamp_id ON logs(timestamp, id DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_ip ON logs(ip);
            CREATE INDEX IF NOT EXISTS idx_logs_path ON logs(path);
            CREATE INDEX IF NOT EXISTS idx_logs_reason ON logs(reason);
            CREATE INDEX IF NOT EXISTS idx_logs_score ON logs(score);
            CREATE INDEX IF NOT EXISTS idx_sessions_username ON admin_sessions(username);
            CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON admin_sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_csrf_sid_expiry ON csrf_tokens(sid, expires_at);
            CREATE INDEX IF NOT EXISTS idx_settings_updated_at ON app_settings(updated_at);
            """
        )
        # Additive migration for databases created by schema version 5.
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(detector_change_log)").fetchall()
        }
        for name, definition in (
            ("previous_policy_version", "TEXT"),
            ("new_policy_version", "TEXT"),
            ("previous_rollout_percent", "INTEGER"),
            ("new_rollout_percent", "INTEGER"),
        ):
            if name not in columns:
                conn.execute(f"ALTER TABLE detector_change_log ADD COLUMN {name} {definition}")

        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '6')"
        )
        conn.commit()
    finally:
        conn.close()
