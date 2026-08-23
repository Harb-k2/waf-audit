from starlette.requests import Request

from waf.config import settings
from waf.core import db
from waf.core.admin_store import (
    get_detector_change,
    list_detector_changes,
    record_detector_change,
)
from waf.core.detectors.engine import get_default_detectors
from waf.api.admin import rollback_detector_change


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/admin/detectors/changes/1/rollback",
            "headers": [],
            "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80),
            "scheme": "http",
        }
    )


def test_detector_change_log_is_bounded_and_retrievable(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf.db")
    db.init_db()

    first_id = record_detector_change(
        "sqli",
        "mode",
        None,
        None,
        "enforce",
        "monitor",
        "admin",
        "initial calibration",
    )
    second_id = record_detector_change(
        "sqli",
        "disable",
        True,
        False,
        "monitor",
        "monitor",
        "admin",
    )

    assert get_detector_change(first_id)["note"] == "initial calibration"
    changes = list_detector_changes("sqli", limit=1)
    assert len(changes) == 1
    assert changes[0]["id"] == second_id
    assert list_detector_changes("unknown", limit=100) == []


def test_detector_policy_rollback_restores_version_and_rollout(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf.db")
    monkeypatch.setattr(settings, "DETECTOR_POLICY_VERSION", "policy-v2")
    monkeypatch.setattr(settings, "DETECTOR_ROLLOUTS", {})
    db.init_db()
    detector_name = get_default_detectors()[0].name
    settings.set_detector_rollout(detector_name, 60)

    change_id = record_detector_change(
        detector_name,
        "policy",
        None,
        None,
        "enforce",
        "enforce",
        "admin",
        "policy rollout updated",
        previous_policy_version="policy-v1",
        new_policy_version="policy-v2",
        previous_rollout_percent=20,
        new_rollout_percent=60,
    )

    result = rollback_detector_change(
        change_id=change_id,
        request=_request(),
        admin={"username": "admin"},
    )

    assert result["status"] == "success"
    assert result["policy"]["version"] == "policy-v1"
    assert result["policy"]["rollout_percent"] == 20
    rollback = list_detector_changes(detector_name, limit=1)[0]
    assert rollback["action"] == "rollback"
    assert rollback["previous_policy_version"] == "policy-v2"
    assert rollback["new_policy_version"] == "policy-v1"
    assert rollback["new_rollout_percent"] == 20


def test_detector_rollback_restores_previous_override_and_mode(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf.db")
    db.init_db()
    detector_name = get_default_detectors()[0].name

    settings.set_detector_enabled(detector_name, True)
    settings.set_detector_mode(detector_name, "enforce")
    change_id = record_detector_change(
        detector_name,
        "mode",
        True,
        True,
        "enforce",
        "monitor",
        "admin",
    )
    settings.set_detector_enabled(detector_name, False)
    settings.set_detector_mode(detector_name, "monitor")

    result = rollback_detector_change(
        change_id=change_id,
        request=_request(),
        admin={"username": "admin"},
    )

    assert result["status"] == "success"
    assert result["mode"] == "enforce"
    assert result["override"] is True
    assert list_detector_changes(detector_name, limit=1)[0]["action"] == "rollback"
    settings.clear_detector_override(detector_name)
    settings.set_detector_mode(detector_name, "enforce")
