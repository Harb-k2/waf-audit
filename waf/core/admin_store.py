"""Persistent administrative state for users, sessions, CSRF tokens and settings."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from waf.core.db import get_connection, init_db


PASSWORD_PREFIX = "scrypt"


def _now() -> int:
    return int(time.time())


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    """Create a portable scrypt password hash without storing the raw secret."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    )
    return f"{PASSWORD_PREFIX}$16384$8$1${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        prefix, n, r, p, salt_b64, digest_b64 = encoded.split("$")
        if prefix != PASSWORD_PREFIX:
            return False
        expected = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_unb64(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
        )
        return hmac.compare_digest(expected, _unb64(digest_b64))
    except (ValueError, TypeError, UnicodeError):
        return False


def normalize_role(role: str | None) -> str:
    value = (role or "owner").strip().lower()
    return value if value in {"owner", "analyst", "viewer"} else "viewer"


def role_permissions(role: str | None) -> set[str]:
    normalized = normalize_role(role)
    return {
        "owner": {"read", "security:write", "settings:write", "audit:read", "users:write"},
        "analyst": {"read", "security:write", "audit:read"},
        "viewer": {"read", "audit:read"},
    }[normalized]


def has_permission(role: str | None, permission: str) -> bool:
    return permission in role_permissions(role)


def ensure_bootstrap_admin() -> None:
    """Create the first admin from environment variables, once, for compatibility."""
    from waf.config import settings

    if not settings.ADMIN_USERNAME or not settings.ADMIN_PASSWORD:
        return
    init_db()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT username FROM users WHERE username = ?",
            (settings.ADMIN_USERNAME,),
        ).fetchone()
        if row is None:
            now = _now()
            conn.execute(
                """
                INSERT INTO users(username, password_hash, role, is_active, created_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?)
                """,
                (
                    settings.ADMIN_USERNAME,
                    hash_password(settings.ADMIN_PASSWORD),
                    normalize_role(getattr(settings, "ADMIN_ROLE", "owner")),
                    now,
                    now,
                ),
            )
            conn.commit()
    finally:
        conn.close()


def get_user(username: str) -> dict[str, Any] | None:
    ensure_bootstrap_admin()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT username, password_hash, role, is_active FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def create_session(sid: str, username: str, token: str, issued_at: int, expires_at: int) -> None:
    conn = get_connection()
    try:
        now = _now()
        conn.execute(
            """
            INSERT OR REPLACE INTO admin_sessions
              (sid, username, token_hash, issued_at, expires_at, revoked_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, NULL, ?)
            """,
            (sid, username, hashlib.sha256(token.encode()).hexdigest(), issued_at, expires_at, now),
        )
        conn.commit()
    finally:
        conn.close()


def get_active_session(sid: str, username: str, token: str | None = None) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT sid, username, issued_at, expires_at, revoked_at
            FROM admin_sessions
            WHERE sid = ? AND username = ? AND revoked_at IS NULL AND expires_at >= ?
            """,
            (sid, username, _now()),
        ).fetchone()
        if row is None:
            return None
        if token is not None:
            stored = conn.execute(
                "SELECT token_hash FROM admin_sessions WHERE sid = ?",
                (sid,),
            ).fetchone()
            if stored is None or not hmac.compare_digest(
                stored["token_hash"], hashlib.sha256(token.encode()).hexdigest()
            ):
                return None
        conn.execute("UPDATE admin_sessions SET last_seen_at = ? WHERE sid = ?", (_now(), sid))
        conn.commit()
        return dict(row)
    finally:
        conn.close()


def revoke_session(sid: str | None) -> None:
    if not sid:
        return
    conn = get_connection()
    try:
        conn.execute("UPDATE admin_sessions SET revoked_at = ? WHERE sid = ?", (_now(), sid))
        conn.commit()
    finally:
        conn.close()


def revoke_all_sessions(username: str) -> None:
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE admin_sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
            (_now(), username),
        )
        conn.commit()
    finally:
        conn.close()


def issue_csrf_token(sid: str, ttl_seconds: int = 3600) -> str:
    token = secrets.token_urlsafe(32)
    conn = get_connection()
    try:
        conn.execute("DELETE FROM csrf_tokens WHERE sid = ? OR expires_at < ?", (sid, _now()))
        conn.execute(
            "INSERT INTO csrf_tokens(token_hash, sid, expires_at) VALUES (?, ?, ?)",
            (hashlib.sha256(token.encode()).hexdigest(), sid, _now() + max(ttl_seconds, 300)),
        )
        conn.commit()
    finally:
        conn.close()
    return token


def verify_csrf_token(sid: str, token: str | None) -> bool:
    if not token:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT token_hash FROM csrf_tokens WHERE sid = ? AND expires_at >= ?",
            (sid, _now()),
        ).fetchone()
        return bool(row and hmac.compare_digest(row["token_hash"], digest))
    finally:
        conn.close()


def set_persisted_setting(key: str, value: Any, updated_by: str | None = None) -> None:
    conn = get_connection()
    try:
        now = _now()
        conn.execute(
            """
            INSERT INTO app_settings(key, value_json, updated_by, updated_at, version)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(key) DO UPDATE SET
              value_json = excluded.value_json,
              updated_by = excluded.updated_by,
              updated_at = excluded.updated_at,
              version = app_settings.version + 1
            """,
            (key, json.dumps(value, ensure_ascii=False), updated_by, now),
        )
        conn.commit()
    finally:
        conn.close()


def get_persisted_setting(key: str, default: Any = None) -> Any:
    conn = get_connection()
    try:
        row = conn.execute("SELECT value_json FROM app_settings WHERE key = ?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row["value_json"])
        except (TypeError, json.JSONDecodeError):
            return default
    finally:
        conn.close()


def get_all_persisted_settings() -> dict[str, Any]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT key, value_json FROM app_settings ORDER BY key").fetchall()
        result: dict[str, Any] = {}
        for row in rows:
            try:
                result[row["key"]] = json.loads(row["value_json"])
            except (TypeError, json.JSONDecodeError):
                continue
        return result
    finally:
        conn.close()


def list_users() -> list[dict[str, Any]]:
    ensure_bootstrap_admin()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT username, role, is_active, created_at, updated_at, last_login_at FROM users ORDER BY username"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def create_user(username: str, password: str, role: str = "viewer") -> dict[str, Any]:
    username = username.strip()
    if len(username) < 3 or len(username) > 80 or not username.replace("_", "").replace("-", "").isalnum():
        raise ValueError("username must be 3-80 characters and contain only letters, numbers, _ or -")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    normalized_role = normalize_role(role)
    if normalized_role not in {"owner", "analyst", "viewer"}:
        raise ValueError("invalid role")
    now = _now()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO users(username, password_hash, role, is_active, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)",
            (username, hash_password(password), normalized_role, now, now),
        )
        conn.commit()
    finally:
        conn.close()
    return {"username": username, "role": normalized_role, "is_active": True}


def set_user_active(username: str, active: bool) -> bool:
    conn = get_connection()
    try:
        cursor = conn.execute(
            "UPDATE users SET is_active = ?, updated_at = ? WHERE username = ?",
            (1 if active else 0, _now(), username),
        )
        if not active:
            conn.execute(
                "UPDATE admin_sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL",
                (_now(), username),
            )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def mark_user_login(username: str) -> None:
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE username = ?",
            (_now(), _now(), username),
        )
        conn.commit()
    finally:
        conn.close()



def _login_scopes(username: str, client_ip: str) -> tuple[str, str]:
    normalized_username = (username or "").strip().lower()[:80]
    normalized_ip = (client_ip or "unknown").strip().lower()[:128]
    return (
        "ip:" + hashlib.sha256(normalized_ip.encode("utf-8", errors="ignore")).hexdigest(),
        "user:" + hashlib.sha256(
            f"{normalized_username}\x00{normalized_ip}".encode("utf-8", errors="ignore")
        ).hexdigest(),
    )


def is_login_rate_limited(username: str, client_ip: str) -> bool:
    """Return whether this IP/user scope exceeded the configured failed-login limit."""
    from waf.config import settings

    now = _now()
    window = max(30, int(settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS))
    maximum = max(1, int(settings.LOGIN_RATE_LIMIT_MAX))
    scopes = _login_scopes(username, client_ip)
    conn = get_connection()
    try:
        limited = False
        for scope in scopes:
            row = conn.execute(
                "SELECT failures, window_started_at FROM login_attempts WHERE scope = ?",
                (scope,),
            ).fetchone()
            if row is None:
                continue
            if now - int(row["window_started_at"]) >= window:
                conn.execute("DELETE FROM login_attempts WHERE scope = ?", (scope,))
                continue
            if int(row["failures"]) >= maximum:
                limited = True
        conn.commit()
        return limited
    finally:
        conn.close()


def record_login_failure(username: str, client_ip: str) -> int:
    """Atomically increment failed-login counters and return the IP-scope count."""
    from waf.config import settings

    now = _now()
    window = max(30, int(settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS))
    scopes = _login_scopes(username, client_ip)
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        ip_count = 0
        for scope in scopes:
            row = conn.execute(
                "SELECT failures, window_started_at FROM login_attempts WHERE scope = ?",
                (scope,),
            ).fetchone()
            if row is None or now - int(row["window_started_at"]) >= window:
                failures = 1
                conn.execute(
                    "INSERT OR REPLACE INTO login_attempts(scope, failures, window_started_at, updated_at) VALUES (?, ?, ?, ?)",
                    (scope, failures, now, now),
                )
            else:
                failures = int(row["failures"]) + 1
                conn.execute(
                    "UPDATE login_attempts SET failures = ?, updated_at = ? WHERE scope = ?",
                    (failures, now, scope),
                )
            if scope.startswith("ip:"):
                ip_count = failures
        conn.execute(
            "DELETE FROM login_attempts WHERE updated_at < ?",
            (now - (window * 2),),
        )
        conn.commit()
        return ip_count
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def clear_login_failures(username: str, client_ip: str) -> None:
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM login_attempts WHERE scope IN (?, ?)",
            _login_scopes(username, client_ip),
        )
        conn.commit()
    finally:
        conn.close()


def record_detector_change(
    detector_name: str,
    action: str,
    previous_override: bool | None,
    new_override: bool | None,
    previous_mode: str,
    new_mode: str,
    changed_by: str | None = None,
    note: str | None = None,
    previous_policy_version: str | None = None,
    new_policy_version: str | None = None,
    previous_rollout_percent: int | None = None,
    new_rollout_percent: int | None = None,
) -> int:
    """Persist an auditable detector configuration change."""
    conn = get_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO detector_change_log(
                detector_name, action, previous_override, new_override,
                previous_mode, new_mode, previous_policy_version,
                new_policy_version, previous_rollout_percent,
                new_rollout_percent, changed_by, note, changed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                detector_name,
                action,
                None if previous_override is None else int(previous_override),
                None if new_override is None else int(new_override),
                previous_mode,
                new_mode,
                (previous_policy_version or "")[:80] or None,
                (new_policy_version or "")[:80] or None,
                previous_rollout_percent,
                new_rollout_percent,
                changed_by,
                (note or "")[:500] or None,
                _now(),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def get_detector_change(change_id: int) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM detector_change_log WHERE id = ?",
            (int(change_id),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_detector_changes(detector_name: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Return the newest detector changes with a bounded result size."""
    safe_limit = min(max(int(limit), 1), 100)
    conn = get_connection()
    try:
        if detector_name:
            rows = conn.execute(
                """
                SELECT * FROM detector_change_log
                WHERE detector_name = ?
                ORDER BY changed_at DESC, id DESC LIMIT ?
                """,
                (detector_name, safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM detector_change_log
                ORDER BY changed_at DESC, id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def clear_detector_change_log() -> None:
    """Test/support helper; never called by request handling."""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM detector_change_log")
        conn.commit()
    finally:
        conn.close()


_VALID_FEEDBACK_LABELS = {"true_positive", "false_positive", "needs_review"}


def upsert_finding_feedback(
    log_id: int,
    label: str,
    submitted_by: str,
    note: str | None = None,
) -> dict[str, Any]:
    normalized_label = (label or "").strip().lower()
    normalized_actor = (submitted_by or "").strip()[:80]
    if normalized_label not in _VALID_FEEDBACK_LABELS:
        raise ValueError("feedback label is invalid")
    if not normalized_actor:
        raise ValueError("feedback submitter is required")
    conn = get_connection()
    try:
        log_exists = conn.execute("SELECT 1 FROM logs WHERE id = ?", (int(log_id),)).fetchone()
        if not log_exists:
            raise LookupError("log not found")
        conn.execute(
            """
            INSERT INTO finding_feedback(log_id, label, note, submitted_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(log_id, submitted_by) DO UPDATE SET
                label = excluded.label,
                note = excluded.note,
                created_at = excluded.created_at
            """,
            (int(log_id), normalized_label, (note or "").strip()[:500] or None, normalized_actor, _now()),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM finding_feedback WHERE log_id = ? AND submitted_by = ?",
            (int(log_id), normalized_actor),
        ).fetchone()
        return dict(row)
    finally:
        conn.close()


def list_finding_feedback(log_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
    safe_limit = min(max(int(limit), 1), 100)
    conn = get_connection()
    try:
        if log_id is None:
            rows = conn.execute(
                "SELECT * FROM finding_feedback ORDER BY created_at DESC, id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT * FROM finding_feedback
                WHERE log_id = ?
                ORDER BY created_at DESC, id DESC LIMIT ?
                """,
                (int(log_id), safe_limit),
            ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
