from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from waf.config import settings
from waf.core import db
from waf.core.admin_session import build_admin_session, decode_admin_session
from waf.core.admin_store import (
    create_user,
    issue_csrf_token,
    set_user_active,
    verify_csrf_token,
)
from waf.core.llm_reports import build_alert_payload
from waf.core.proxy import forward_request
from waf.main import app


@pytest.fixture
def isolated_admin_db(tmp_path, monkeypatch, admin_credentials):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "waf-audit.db")
    db.init_db()
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX", 2)
    monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)
    return db.DB_PATH


def test_failed_logins_are_throttled_without_user_enumeration(isolated_admin_db):
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        first = client.post("/admin/login", data={"username": "admin", "password": "wrong"})
        second = client.post("/admin/login", data={"username": "admin", "password": "wrong"})
        limited = client.post("/admin/login", data={"username": "admin", "password": "wrong"})
        unknown = client.post("/admin/login", data={"username": "missing", "password": "wrong"})

    assert first.status_code == 401
    assert second.status_code == 401
    assert limited.status_code == 429
    assert unknown.status_code == 429
    assert limited.headers["retry-after"] == "300"


def test_successful_login_clears_failed_login_window(isolated_admin_db):
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(settings, "LOGIN_RATE_LIMIT_MAX", 3)
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            assert client.post("/admin/login", data={"username": "admin", "password": "wrong"}).status_code == 401
            assert client.post("/admin/login", data={"username": "admin", "password": "wrong"}).status_code == 401
            success = client.post("/admin/login", data={"username": "admin", "password": "change-me"}, follow_redirects=False)
            after_success = client.post("/admin/login", data={"username": "admin", "password": "wrong"})

        assert success.status_code == 303
        assert after_success.status_code == 401
    finally:
        monkeypatch.undo()


def test_disabling_user_invalidates_existing_session(isolated_admin_db):
    token = build_admin_session("admin")
    assert decode_admin_session(token) is not None
    assert set_user_active("admin", False) is True
    assert decode_admin_session(token) is None


def test_csrf_token_is_bound_to_session(isolated_admin_db):
    token = build_admin_session("admin")
    session = decode_admin_session(token)
    assert session is not None
    csrf = issue_csrf_token(session["sid"])
    assert verify_csrf_token(session["sid"], csrf) is True
    assert verify_csrf_token("different-session", csrf) is False
    assert verify_csrf_token(session["sid"], "wrong-token") is False


def test_viewer_cannot_create_users(isolated_admin_db):
    create_user("viewer1", "a-long-password-123", "viewer")
    token = build_admin_session("viewer1")
    with TestClient(app, client=("127.0.0.1", 50000)) as client:
        client.cookies.set(settings.ADMIN_SESSION_COOKIE_NAME, token)
        response = client.post(
            "/admin/users",
            data={"username": "blocked", "password": "a-long-password-456", "role": "viewer"},
        )
    assert response.status_code in {302, 303, 403}
    assert "blocked" not in {item["username"] for item in __import__("waf.core.admin_store", fromlist=["list_users"]).list_users()}


def test_llm_payload_redacts_query_and_sensitive_evidence():
    context = SimpleNamespace(
        method="GET",
        path="/search?token=raw-secret",
        query="token=raw-secret&password=hunter2",
        content_type="application/json",
    )
    payload = build_alert_payload(
        {
            "context": context,
            "combined": {
                "action": "BLOCK",
                "score": 0.99,
                "confidence": 0.99,
                "decision_source": "rules_only",
                "triggered_detectors": ["payload"],
                "category_scores": {"injection": 0.9},
                "findings": [
                    {
                        "detector_name": "payload",
                        "category": "injection",
                        "severity": "high",
                        "confidence": 0.99,
                        "matched_evidence": ["Bearer raw-secret", "normal evidence"],
                        "explanation": "password=hunter2",
                    }
                ],
            },
            "llm_review": {},
        },
        "request-1",
        "payload",
    )
    rendered = str(payload)
    assert "raw-secret" not in rendered
    assert "hunter2" not in rendered
    assert payload["request"]["query_redacted"] is True


@pytest.mark.anyio
async def test_proxy_strips_sensitive_headers_by_default(monkeypatch):
    captured = {}

    class FakeResponse:
        status_code = 200

    class FakeClient:
        def __init__(self, **kwargs):
            captured["client"] = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def request(self, **kwargs):
            captured["request"] = kwargs
            return FakeResponse()

    import waf.core.proxy as proxy

    monkeypatch.setattr(settings, "FORWARD_SENSITIVE_HEADERS", False)
    monkeypatch.setattr(proxy.httpx, "AsyncClient", FakeClient)
    await forward_request(
        {
            "headers": {
                "Authorization": "Bearer secret",
                "Cookie": "session=secret",
                "X-Test": "safe",
                "Host": "internal",
            },
            "method": "GET",
            "path": "/",
            "query": "",
            "body": b"",
        }
    )
    assert "authorization" not in captured["request"]["headers"]
    assert "cookie" not in captured["request"]["headers"]
    assert captured["request"]["headers"]["x-test"] == "safe"
