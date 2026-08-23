from waf.api.admin_auth import render_login_page
from waf.config import settings
from waf.core.totp import verify_totp


def test_totp_matches_rfc6238_vector():
    secret = "12345678901234567890"
    import base64

    encoded = base64.b32encode(secret.encode()).decode().rstrip("=")
    assert verify_totp(encoded, "287082", now=59, window=0)
    assert not verify_totp(encoded, "287083", now=59, window=0)


def test_totp_accepts_small_clock_skew_but_rejects_invalid_shape():
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert verify_totp(secret, "287082", now=59, window=0)
    assert verify_totp(secret, "287082", now=60, window=1)
    assert not verify_totp(secret, "287083", now=59, window=0)
    assert verify_totp(secret, "", now=59) is False
    assert verify_totp(secret, "12345x", now=59) is False


def test_login_page_exposes_totp_field_only_when_required(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "admin")
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", "change-me")
    monkeypatch.setattr(settings, "ADMIN_SESSION_SECRET", "test-secret")
    monkeypatch.setattr(settings, "ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setattr(settings, "ADMIN_TOTP_REQUIRED", True)
    enabled_html = render_login_page()
    assert "name='totp_code'" in enabled_html

    monkeypatch.setattr(settings, "ADMIN_TOTP_REQUIRED", False)
    disabled_html = render_login_page()
    assert "name='totp_code'" not in disabled_html
