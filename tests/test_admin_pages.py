import asyncio

from starlette.requests import Request

from waf.api.admin import enable_detector, unban, update_ban_time
from waf.api.admin_auth import admin_login, admin_logout
from waf.api.admin_pages import (
    audit_page,
    bans_page,
    detectors_page,
    observability_page,
    settings_page,
    settings_update_runtime,
)
from waf.api.observability import reset_observability_metrics
from waf.config import settings
from waf.core.admin_session import build_admin_session
from waf.utils.logger import read_logs_by_type


def make_request(
    path: str,
    cookie_header: str | None = None,
    body: bytes = b"",
    content_type: str = "application/x-www-form-urlencoded",
):
    headers = []
    if cookie_header:
        headers.append((b"cookie", cookie_header.encode()))
    if body:
        headers.extend(
            [
                (b"content-type", content_type.encode()),
                (b"content-length", str(len(body)).encode()),
            ]
        )

    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST" if body else "GET",
            "path": path,
            "query_string": b"",
            "headers": headers,
            "client": ("127.0.0.1", 12345),
        },
        receive=receive,
    )


def test_admin_pages_render_with_navigation(admin_credentials):
    token = build_admin_session(admin_credentials["username"])
    cookie = f"{admin_credentials['cookie_name']}={token}"

    pages = [
        detectors_page(make_request("/admin/detectors/view", cookie)),
        bans_page(make_request("/admin/bans", cookie)),
        settings_page(make_request("/admin/settings/view", cookie)),
        observability_page(make_request("/admin/observability/view", cookie)),
        audit_page(make_request("/admin/audit", cookie)),
    ]

    for response in pages:
        assert response.status_code == 200
        html = response.body.decode()
        assert "Dashboard" in html
        assert "Detectors" in html
        assert "Audit Logs" in html
        assert "Logout" in html
        if "Runtime Settings" in html:
            assert "Telegram Alerts" in html
            assert "Guarded LLM Settings" in html


def test_admin_audit_logs_capture_key_actions(admin_credentials):
    before = len(read_logs_by_type("admin_audit", limit=500))
    original_ban_time = settings.BAN_TIME

    try:
        login_request = make_request(
            "/admin/login",
            body=b"username=admin&password=change-me&next=%2Fadmin%2Fdashboard",
        )
        asyncio.run(admin_login(login_request))

        token = build_admin_session(admin_credentials["username"])
        cookie = f"{admin_credentials['cookie_name']}={token}"
        admin = {
            "username": admin_credentials["username"],
            "session_id": "test-session",
            "client_ip": "127.0.0.1",
        }

        update_ban_time(
            request=make_request("/admin/settings/ban_time", cookie),
            value=90,
            admin=admin,
        )
        enable_detector(
            detector_name="fingerprint",
            request=make_request("/admin/detectors/fingerprint/enable", cookie),
            admin=admin,
        )
        unban(
            request=make_request("/admin/unban", cookie),
            ip="127.0.0.1",
            admin=admin,
        )
        reset_observability_metrics(
            request=make_request("/admin/observability/reset-metrics", cookie),
            admin=admin,
        )
        admin_logout(make_request("/admin/logout", cookie))
    finally:
        settings.BAN_TIME = original_ban_time

    events = read_logs_by_type("admin_audit", limit=500)
    recent = events[before:]
    actions = {item.get("action") for item in recent}

    assert "login" in actions
    assert "logout" in actions
    assert "update_ban_time" in actions
    assert "enable_detector" in actions
    assert "unban" in actions
    assert "reset_metrics" in actions

    login_event = next(item for item in recent if item.get("action") == "login")
    assert login_event["actor"] == admin_credentials["username"]
    assert login_event["ip"] == "127.0.0.1"


def test_settings_runtime_form_updates_multiple_values(admin_credentials):
    token = build_admin_session(admin_credentials["username"])
    cookie = f"{admin_credentials['cookie_name']}={token}"
    original = (
        settings.BAN_TIME,
        settings.REQUEST_LIMIT,
        settings.TIME_WINDOW,
        settings.PROMETHEUS_METRICS_PUBLIC,
    )
    try:
        response = asyncio.run(
            settings_update_runtime(
                make_request(
                    "/admin/settings/runtime/save",
                    cookie,
                    body=b"ban_time=75&request_limit=30&time_window=12&prometheus_metrics_public=true",
                ),
                admin={
                    "username": admin_credentials["username"],
                    "session_id": "test-session",
                    "client_ip": "127.0.0.1",
                },
            )
        )
        assert response.status_code == 303
        assert settings.BAN_TIME == 75
        assert settings.REQUEST_LIMIT == 30
        assert settings.TIME_WINDOW == 12
        assert settings.PROMETHEUS_METRICS_PUBLIC is True
    finally:
        settings.set_runtime_settings(
            ban_time=original[0],
            request_limit=original[1],
            time_window=original[2],
            prometheus_metrics_public=original[3],
        )
