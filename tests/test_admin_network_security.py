import asyncio

import httpx

from waf.config import settings
from waf.core.admin_network import is_admin_client_allowed, parse_networks
from waf.main import app


def test_loopback_only_allowlist_rejects_external_clients():
    allowed = parse_networks("127.0.0.1/32,::1/128")
    assert is_admin_client_allowed("127.0.0.1", allowed)
    assert not is_admin_client_allowed("192.0.2.10", allowed)
    assert not is_admin_client_allowed("2001:db8::10", allowed)


def test_forwarded_for_is_ignored_from_untrusted_peer():
    allowed = parse_networks("10.10.0.0/16")
    trusted = parse_networks("10.0.0.0/8")
    assert not is_admin_client_allowed(
        "198.51.100.10", allowed, "10.10.1.5", trusted
    )
    assert is_admin_client_allowed(
        "10.0.0.5", allowed, "10.10.1.5", trusted
    )


def test_remote_allowlist_fails_closed_without_https_and_totp(monkeypatch):
    from starlette.requests import Request

    monkeypatch.setattr(settings, "ADMIN_ALLOWED_CIDRS", "10.0.0.0/8")
    monkeypatch.setattr(settings, "ADMIN_SESSION_SECURE", False)
    monkeypatch.setattr(settings, "ADMIN_TOTP_REQUIRED", False)
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/admin/login",
        "headers": [],
        "client": ("10.1.2.3", 50000),
        "scheme": "http",
    }
    assert Request(scope).client is not None
    from waf.api.admin_auth import admin_network_allowed
    assert not admin_network_allowed(Request(scope))


def test_admin_surface_returns_not_found_to_external_client(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_ALLOWED_CIDRS", "127.0.0.1/32,::1/128")

    async def scenario():
        transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://waf.test") as client:
            response = await client.get("/admin/login")
            assert response.status_code == 404
            assert "Not Found" in response.text
            assert response.headers["cache-control"] == "no-store"

    asyncio.run(scenario())


def test_admin_surface_remains_reachable_from_loopback(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_ALLOWED_CIDRS", "127.0.0.1/32,::1/128")
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "")
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", "")
    monkeypatch.setattr(settings, "ADMIN_SESSION_SECRET", "")

    async def scenario():
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://waf.test") as client:
            response = await client.get("/admin/login")
            assert response.status_code == 503
            assert "مُعطّل" in response.text or "تعطيل" in response.text

    asyncio.run(scenario())
