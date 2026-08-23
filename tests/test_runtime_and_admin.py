import asyncio

from fastapi import HTTPException
from starlette.requests import Request

from waf.api.admin_auth import admin_login, admin_login_page, admin_logout, require_admin_access
from waf.api.observability import dashboard_page
from waf.core.admin_session import build_admin_session
from waf.main import app, health


def make_request(cookie_header: str | None = None, path: str = "/admin/settings"):
    headers = []
    if cookie_header:
        headers.append((b"cookie", cookie_header.encode()))
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": headers,
            "client": ("127.0.0.1", 12345),
        }
    )


def make_form_request(path: str, form_body: str) -> Request:
    body = form_body.encode()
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
            "method": "POST",
            "path": path,
            "headers": [
                (b"content-type", b"application/x-www-form-urlencoded"),
                (b"content-length", str(len(body)).encode()),
            ],
            "client": ("127.0.0.1", 12345),
        },
        receive=receive,
    )


def test_health_reports_degraded_when_redis_fails(monkeypatch):
    from waf.core.runtime_status import get_runtime_status, mark_component_degraded
    import asyncio

    mark_component_degraded("redis", "redis down")
    data = asyncio.run(health())

    assert data["status"] == "degraded"
    assert get_runtime_status()["components"]["redis"]["degraded"] is True


def test_admin_requires_session_cookie(admin_credentials):
    request = make_request()
    try:
        require_admin_access(request)
    except HTTPException as exc:
        assert exc.status_code == 401
    else:
        raise AssertionError("expected HTTPException")

    token = build_admin_session(admin_credentials["username"])
    result = require_admin_access(
        make_request(f"{admin_credentials['cookie_name']}={token}")
    )
    assert result["client_ip"] == "127.0.0.1"
    assert result["username"] == admin_credentials["username"]


def test_dashboard_login_flow_and_logout(admin_credentials):
    dashboard_redirect = dashboard_page(make_request(path="/admin/dashboard"))
    assert dashboard_redirect.status_code == 303
    assert dashboard_redirect.headers["location"].startswith("/admin/login")

    login_page = admin_login_page(make_request(path="/admin/login"), next="/admin/dashboard")
    assert login_page.status_code == 200
    assert "WAF Admin" in login_page.body.decode()

    login_response = asyncio.run(
        admin_login(
            make_form_request(
                "/admin/login",
                "username=admin&password=change-me&next=%2Fadmin%2Fdashboard",
            )
        )
    )
    assert login_response.status_code == 303
    assert login_response.headers["location"] == "/admin/dashboard"
    set_cookie = login_response.headers.get("set-cookie", "")
    assert admin_credentials["cookie_name"] in set_cookie

    token = build_admin_session(admin_credentials["username"])
    authenticated_dashboard = dashboard_page(
        make_request(f"{admin_credentials['cookie_name']}={token}", path="/admin/dashboard")
    )
    assert authenticated_dashboard.status_code == 200
    dashboard_html = authenticated_dashboard.body.decode()
    assert "WAF Dashboard" in dashboard_html
    assert "Logout" in dashboard_html
    assert "Detectors" in dashboard_html
    assert "Observability" in dashboard_html

    logout_response = admin_logout(
        make_request(f"{admin_credentials['cookie_name']}={token}", path="/admin/logout")
    )
    assert logout_response.status_code == 303
    assert logout_response.headers["location"] == "/admin/login"


def test_admin_state_change_requires_post():
    route_methods = {
        route.path: route.methods
        for route in app.routes
        if getattr(route, "path", "").startswith("/admin")
    }
    assert route_methods["/admin/login"] == {"POST"}
    assert "/admin/detectors/view" in route_methods
    assert "/admin/bans" in route_methods
    assert "/admin/settings/view" in route_methods
    assert "/admin/observability/view" in route_methods
    assert "/admin/audit" in route_methods
    assert route_methods["/admin/unban"] == {"POST"}
    assert route_methods["/admin/settings/ban_time"] == {"POST"}
    assert route_methods["/admin/settings/runtime"] == {"POST"}
    assert route_methods["/admin/settings/telegram"] == {"POST"}
    assert route_methods["/admin/sensitive-paths/set"] == {"POST"}
    assert route_methods["/admin/sensitive-paths/remove"] == {"POST"}
    assert route_methods["/admin/logout"] == {"POST"}
