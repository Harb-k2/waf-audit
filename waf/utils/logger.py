import json
from datetime import datetime, timezone
from typing import Any

from waf.core.db import get_connection, init_db

init_db()


# =========================
# 🔹 Write Log Event
# =========================
_SENSITIVE_LOG_KEYS = {
    "password", "password_hash", "secret", "session", "session_id", "token",
    "csrf", "csrf_token", "authorization", "cookie", "set-cookie", "api_key",
    "apikey", "bot_token", "deepseek_api_key", "raw_response", "raw_body",
    "request_body", "body", "payload", "matched_evidence", "evidence",
}
_MAX_LOG_STRING = 2000


def _sanitize_log_value(value: Any, key: str = "") -> Any:
    normalized_key = key.lower().replace("-", "_")
    if normalized_key.endswith("_masked"):
        if isinstance(value, str) and ("..." in value or (value and set(value) == {"*"})):
            return value[:_MAX_LOG_STRING]
        return "[redacted]"
    if normalized_key in _SENSITIVE_LOG_KEYS or any(
        marker in normalized_key for marker in ("password", "token", "secret", "api_key", "authorization")
    ):
        return "[redacted]"
    if isinstance(value, dict):
        return {str(k): _sanitize_log_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_log_value(item, key) for item in value[:20]]
    if isinstance(value, str):
        return value.replace("\x00", "")[:_MAX_LOG_STRING]
    return value


def _sanitize_log_entry(data: dict) -> dict:
    return {str(key): _sanitize_log_value(value, str(key)) for key, value in data.items()}


def log_events(events: list[dict]) -> None:
    """Persist multiple sanitized events in one SQLite transaction.

    Request processing commonly emits one event per finding plus a summary. A
    single connection/commit keeps that hot path substantially cheaper while
    retaining the exact row format and central redaction policy.
    """
    if not events:
        return
    timestamp = datetime.now(timezone.utc).isoformat()
    rows = []
    for event in events:
        log_entry = _sanitize_log_entry({**event, "timestamp": timestamp})
        rows.append(
            (
                log_entry.get("timestamp"),
                log_entry.get("ip"),
                log_entry.get("type"),
                log_entry.get("path"),
                log_entry.get("reason"),
                log_entry.get("score"),
                log_entry.get("message"),
                json.dumps(log_entry, ensure_ascii=False),
            )
        )
    conn = get_connection()
    try:
        conn.executemany(
            """
            INSERT INTO logs (timestamp, ip, type, path, reason, score, message, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def log_event(data: dict) -> None:
    log_events([data])


# =========================
# 🔹 Read Logs
# =========================
def read_logs(limit: int = 50):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT raw_json
        FROM logs
        ORDER BY id DESC
        LIMIT ?
    """,
        (limit,),
    )

    rows = cursor.fetchall()
    conn.close()

    events = []
    for row in reversed(rows):
        try:
            events.append(json.loads(row["raw_json"]))
        except json.JSONDecodeError:
            continue

    return events


# =========================
# 🔹 Read Logs By Type
# =========================
def read_logs_by_type(event_type: str, limit: int = 50):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT raw_json
        FROM logs
        WHERE type = ?
        ORDER BY id DESC
        LIMIT ?
    """,
        (event_type, limit),
    )

    rows = cursor.fetchall()
    conn.close()

    events = []
    for row in reversed(rows):
        try:
            events.append(json.loads(row["raw_json"]))
        except json.JSONDecodeError:
            continue

    return events


# =========================
# 🔹 Filter Logs
# =========================
def filter_logs(
    limit: int = 50,
    ip: str | None = None,
    path: str | None = None,
    reason: str | None = None,
    event_type: str | None = None,
    min_score: int | None = None,
    max_score: int | None = None,
    from_time: str | None = None,
    to_time: str | None = None,
):
    conn = get_connection()
    cursor = conn.cursor()

    query = """
        SELECT raw_json
        FROM logs
        WHERE 1=1
    """
    params = []

    if ip:
        query += " AND ip = ?"
        params.append(ip)

    if path:
        query += " AND path = ?"
        params.append(path)

    if reason:
        query += " AND reason LIKE ?"
        params.append(f"%{reason}%")

    if event_type:
        query += " AND type = ?"
        params.append(event_type)

    if min_score is not None:
        query += " AND score >= ?"
        params.append(min_score)

    if max_score is not None:
        query += " AND score <= ?"
        params.append(max_score)

    if from_time:
        query += " AND timestamp >= ?"
        params.append(from_time)

    if to_time:
        query += " AND timestamp <= ?"
        params.append(to_time)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    cursor.execute(query, tuple(params))
    rows = cursor.fetchall()
    conn.close()

    events = []
    for row in reversed(rows):
        try:
            events.append(json.loads(row["raw_json"]))
        except json.JSONDecodeError:
            continue

    return events


# =========================
# 🔹 DB Stats
# =========================
def db_stats(limit: int = 5):
    conn = get_connection()
    cursor = conn.cursor()

    # إجمالي السجلات
    cursor.execute("SELECT COUNT(*) AS total FROM logs")
    total_logs = cursor.fetchone()["total"]

    # عدد كل نوع
    cursor.execute(
        """
        SELECT type, COUNT(*) AS count
        FROM logs
        GROUP BY type
        ORDER BY count DESC
    """
    )
    rows = cursor.fetchall()
    counts_by_type = {row["type"]: row["count"] for row in rows}

    # أكثر paths تعرضًا
    cursor.execute(
        """
        SELECT path, COUNT(*) AS count
        FROM logs
        WHERE path IS NOT NULL AND path != ''
        GROUP BY path
        ORDER BY count DESC
        LIMIT ?
    """,
        (limit,),
    )
    rows = cursor.fetchall()
    top_paths = [{"path": row["path"], "count": row["count"]} for row in rows]

    # أكثر IPs نشاطًا
    cursor.execute(
        """
        SELECT ip, COUNT(*) AS count
        FROM logs
        WHERE ip IS NOT NULL AND ip != ''
        GROUP BY ip
        ORDER BY count DESC
        LIMIT ?
    """,
        (limit,),
    )
    rows = cursor.fetchall()
    top_ips = [{"ip": row["ip"], "count": row["count"]} for row in rows]

    # آخر وأول وقت
    cursor.execute(
        """
        SELECT MIN(timestamp) AS first_event, MAX(timestamp) AS last_event
        FROM logs
    """
    )
    time_row = cursor.fetchone()

    conn.close()

    return {
        "total_logs": total_logs,
        "counts_by_type": counts_by_type,
        "top_paths": top_paths,
        "top_ips": top_ips,
        "first_event": time_row["first_event"],
        "last_event": time_row["last_event"],
    }


# =========================
# 🔹 Recent DB Events
# =========================
def db_recent(limit: int = 20):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT raw_json
        FROM logs
        ORDER BY id DESC
        LIMIT ?
    """,
        (limit,),
    )

    rows = cursor.fetchall()
    conn.close()

    events = []
    for row in reversed(rows):
        try:
            events.append(json.loads(row["raw_json"]))
        except json.JSONDecodeError:
            continue

    return events


# =========================
# 🔹 Top Paths
# =========================
def db_top_paths(limit: int = 10):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT path, COUNT(*) AS count
        FROM logs
        WHERE path IS NOT NULL AND path != ''
        GROUP BY path
        ORDER BY count DESC, path ASC
        LIMIT ?
    """,
        (limit,),
    )

    rows = cursor.fetchall()
    conn.close()

    return [{"path": row["path"], "count": row["count"]} for row in rows]


# =========================
# 🔹 Top IPs
# =========================
def db_top_ips(limit: int = 10):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT ip, COUNT(*) AS count
        FROM logs
        WHERE ip IS NOT NULL AND ip != ''
        GROUP BY ip
        ORDER BY count DESC, ip ASC
        LIMIT ?
    """,
        (limit,),
    )

    rows = cursor.fetchall()
    conn.close()

    return [{"ip": row["ip"], "count": row["count"]} for row in rows]
