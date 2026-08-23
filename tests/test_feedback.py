import pytest

from waf.core import db
from waf.core.admin_store import list_finding_feedback, upsert_finding_feedback


def _insert_log(log_id: int = 1) -> None:
    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO logs(id, timestamp, type, raw_json) VALUES (?, ?, ?, ?)",
            (log_id, "2026-01-01T00:00:00+00:00", "payload", "{}"),
        )
        conn.commit()
    finally:
        conn.close()


def test_feedback_is_upserted_per_operator(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf.db")
    db.init_db()
    _insert_log()

    first = upsert_finding_feedback(1, "false_positive", "analyst", "ordinary HTML")
    second = upsert_finding_feedback(1, "true_positive", "analyst", "confirmed payload")

    assert first["id"] == second["id"]
    assert second["label"] == "true_positive"
    assert second["note"] == "confirmed payload"
    assert list_finding_feedback(1, limit=10) == [second]


def test_feedback_rejects_unknown_log_and_label(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf.db")
    db.init_db()
    with pytest.raises(LookupError):
        upsert_finding_feedback(404, "needs_review", "analyst")

    _insert_log()
    with pytest.raises(ValueError):
        upsert_finding_feedback(1, "block_everything", "analyst")
