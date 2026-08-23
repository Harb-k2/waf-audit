from __future__ import annotations

import html

from urllib.parse import parse_qs
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

from waf.config import settings
from waf.core.admin_audit import audit_from_request
from waf.core.admin_network import is_admin_client_allowed, parse_networks, resolve_client_ip
from waf.core.admin_session import (
    build_admin_session,
    decode_admin_session,
    validate_admin_credentials,
)
from waf.core.totp import verify_totp
from waf.core.admin_store import (
    clear_login_failures,
    has_permission,
    is_login_rate_limited,
    issue_csrf_token,
    mark_user_login,
    record_login_failure,
    revoke_session,
    verify_csrf_token,
)

router = APIRouter(prefix="/admin", tags=["Admin Auth"])


def _cookie_options() -> dict:
    return {
        "httponly": True,
        "max_age": settings.ADMIN_SESSION_TTL_SECONDS,
        "path": "/",
        "samesite": "lax",
        "secure": settings.ADMIN_SESSION_SECURE,
    }


def _clear_cookie_options() -> dict:
    return {
        "path": "/",
        "samesite": "lax",
        "secure": settings.ADMIN_SESSION_SECURE,
    }


def _sanitize_next_path(next_path: str | None) -> str:
    if not next_path or not next_path.startswith("/admin") or next_path.startswith("//"):
        return "/admin/dashboard"
    return next_path


def admin_network_allowed(request: Request) -> bool:
    direct_ip = request.client.host if request.client else None
    try:
        allowed = parse_networks(settings.ADMIN_ALLOWED_CIDRS)
        trusted = parse_networks(settings.ADMIN_TRUSTED_PROXY_CIDRS)
    except ValueError:
        return False

    # Remote administration must be explicitly hardened: HTTPS cookies and TOTP.
    has_non_loopback_network = any(
        not network.is_loopback for network in allowed
    )
    if has_non_loopback_network and (
        not settings.ADMIN_SESSION_SECURE or not settings.ADMIN_TOTP_REQUIRED
    ):
        return False
    return is_admin_client_allowed(
        direct_ip,
        allowed,
        request.headers.get("x-forwarded-for"),
        trusted,
    )


def admin_client_ip(request: Request) -> str:
    try:
        trusted = parse_networks(settings.ADMIN_TRUSTED_PROXY_CIDRS)
    except ValueError:
        trusted = ()
    return resolve_client_ip(
        request.client.host if request.client else None,
        request.headers.get("x-forwarded-for"),
        trusted,
    )


def get_admin_session(request: Request) -> dict | None:
    token = request.cookies.get(settings.ADMIN_SESSION_COOKIE_NAME)
    return decode_admin_session(token)


def is_admin_authenticated(request: Request) -> bool:
    return get_admin_session(request) is not None


def require_admin_access(request: Request, required_permission: str = "read") -> dict:
    if not admin_network_allowed(request):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")

    if not settings.admin_auth_enabled():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin routes are disabled until admin credentials and session secret are configured.",
        )

    session = get_admin_session(request)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
        )

    admin = {
        "client_ip": admin_client_ip(request),
        "username": session["sub"],
        "session_id": session.get("sid"),
        "role": session.get("role", "owner"),
        "permissions": session.get("permissions", []),
    }
    if not has_permission(admin["role"], required_permission):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient admin permissions.")
    return admin


def require_security_write(request: Request) -> dict:
    return require_admin_access(request, required_permission="security:write")


def require_settings_write(request: Request) -> dict:
    return require_admin_access(request, required_permission="settings:write")


def require_user_management(request: Request) -> dict:
    return require_admin_access(request, required_permission="users:write")


def require_audit_read(request: Request) -> dict:
    return require_admin_access(request, required_permission="audit:read")


async def require_csrf(request: Request) -> dict:
    admin = require_admin_access(request)
    supplied = request.headers.get("x-csrf-token", "").strip()
    if not supplied:
        body_text = (await request.body()).decode(errors="ignore")
        form = parse_qs(body_text, keep_blank_values=True)
        supplied = form.get("csrf_token", [""])[0].strip()
    if not verify_csrf_token(admin.get("session_id", ""), supplied):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed.")
    return admin


def redirect_to_login(next_path: str | None = None) -> RedirectResponse:
    location = "/admin/login"
    safe_next = _sanitize_next_path(next_path)
    if safe_next and safe_next != "/admin/dashboard":
        location = f"/admin/login?next={quote(safe_next, safe='/?=&')}"
    elif safe_next == "/admin/dashboard":
        location = f"/admin/login?next={quote(safe_next, safe='/?=&')}"
    return RedirectResponse(location, status_code=status.HTTP_303_SEE_OTHER)


def render_login_page(error: str | None = None, next_path: str | None = None) -> str:
    disabled = not settings.admin_auth_enabled()
    safe_next = _sanitize_next_path(next_path)
    error_labels = {
        "Invalid admin username or password.": "بيانات الدخول أو رمز التحقق غير صحيحة.",
    }
    display_error = error_labels.get(error or "", error or "")
    error_html = f"<div class='notice error' role='alert'>{html.escape(display_error, quote=True)}</div>" if display_error else ""
    safe_next_html = html.escape(safe_next, quote=True)
    disabled_html = (
        "<div class='notice warn' role='status'>تم تعطيل تسجيل الدخول حتى يتم ضبط "
        "ADMIN_USERNAME وADMIN_PASSWORD وADMIN_SESSION_SECRET، وعند تفعيل 2FA يجب ضبط ADMIN_TOTP_SECRET.</div>"
        if disabled
        else ""
    )
    form_disabled = "disabled" if disabled else ""
    totp_field = (
        "<label for='totp_code'>رمز التحقق المؤقت · TOTP</label>"
        "<input id='totp_code' name='totp_code' type='text' inputmode='numeric' "
        "autocomplete='one-time-code' pattern='[0-9]{6}' maxlength='6' "
        f"required {form_disabled} />"
        if settings.ADMIN_TOTP_REQUIRED
        else ""
    )
    return f"""
    <!doctype html>
    <html lang="ar" dir="rtl">
      <head>
        <meta charset="utf-8" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <meta name="theme-color" content="#07111f" />
            <title>تسجيل الدخول · مركز حماية WAF</title>
        <style>
          :root {{
            --bg: #08111a; --panel: #101b27; --line: #24364a; --text: #d8e3f0;
            --muted: #8ea3b7; --accent: #56b6ff; --bad: #ff6b6b; --warn: #ffb84d;
          }}
          * {{ box-sizing: border-box; }}
          body {{
            margin: 0; min-height: 100vh; display: grid; place-items: center; direction: rtl;
            background: radial-gradient(circle at 90% 0%, rgba(86,182,255,.18), transparent 28rem), radial-gradient(circle at 0% 80%, rgba(66,211,146,.08), transparent 24rem), linear-gradient(155deg, #07111f 0%, #081321 48%, #06101d 100%);
            color: var(--text); font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          }}
          .panel {{
            width: min(440px, calc(100vw - 32px)); padding: 30px; border-radius: 24px;
            background: linear-gradient(145deg, rgba(20,43,69,.97), rgba(8,22,38,.97));
            border: 1px solid var(--line); box-shadow: 0 24px 80px rgba(0,0,0,.35);
          }}
          .brand {{ display: flex; align-items: center; gap: 13px; margin-bottom: 24px; }}
          .brand-mark {{ display: grid; place-items: center; width: 48px; height: 48px; border: 1px solid rgba(86,183,255,.42); border-radius: 16px; color: var(--accent); background: rgba(86,183,255,.12); font-weight: 900; font-size: 1.25rem; }}
          h1 {{ margin: 0; font-size: 24px; letter-spacing: -.03em; }}
          .brand p {{ margin: 4px 0 0; color: var(--muted); font-size: 12px; }}
          .intro {{ margin: 0 0 20px; color: var(--muted); line-height: 1.8; font-size: 13px; }}
          label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 8px; }}
          input {{
            width: 100%; margin-bottom: 16px; padding: 12px 14px; border-radius: 12px;
            border: 1px solid var(--line); background: #091a2d; color: var(--text); transition: .18s ease;
          }}
          input:focus {{ outline: 3px solid rgba(86,183,255,.22); border-color: var(--accent); }}
          button {{
            width: 100%; padding: 12px 14px; border: 1px solid rgba(86,183,255,.4); border-radius: 12px; cursor: pointer;
            background: var(--accent); color: #05111c; font-weight: 800; transition: .18s ease;
          }}
          button:hover {{ transform: translateY(-1px); filter: brightness(1.06); }}
          button:disabled {{ opacity: .6; cursor: not-allowed; }}
          .notice {{ margin-bottom: 16px; padding: 12px 14px; border-radius: 12px; border: 1px solid var(--line); }}
          .error {{ color: var(--bad); border-color: rgba(255,107,107,.45); background: rgba(255,107,107,.08); }}
          .warn {{ color: var(--warn); border-color: rgba(255,184,77,.45); background: rgba(255,184,77,.08); }}
        </style>
      </head>
      <body>
        <main class="panel">
          <div class="brand"><div class="brand-mark" aria-hidden="true">W</div><div><h1>مركز حماية WAF</h1><p>WAF Control Center · WAF Admin</p></div></div>
          <p class="intro">سجّل الدخول للوصول إلى لوحة الحماية، واجهات الإدارة، ومركز المراقبة والتشخيص.</p>
          {error_html}
          {disabled_html}
          <form method="post" action="/admin/login">
            <input type="hidden" name="next" value="{safe_next_html}" />
            <label for="username">اسم المستخدم</label>
            <input id="username" name="username" type="text" autocomplete="username" required {form_disabled} />
            <label for="password">كلمة المرور</label>
            <input id="password" name="password" type="password" autocomplete="current-password" required {form_disabled} />
            {totp_field}
            <button type="submit" {form_disabled}>تسجيل الدخول</button>
          </form>
        </main>
      </body>
    </html>
    """


@router.get("/login", response_class=HTMLResponse)
def admin_login_page(request: Request, next: str = "/admin/dashboard"):
    if is_admin_authenticated(request):
        return RedirectResponse(_sanitize_next_path(next), status_code=status.HTTP_303_SEE_OTHER)

    if not settings.admin_auth_enabled():
        return HTMLResponse(render_login_page(next_path=next), status_code=503)

    return HTMLResponse(render_login_page(next_path=next))


@router.post("/login")
async def admin_login(request: Request):
    body_text = (await request.body()).decode(errors="ignore")
    form = parse_qs(body_text, keep_blank_values=True)
    username = form.get("username", [""])[0]
    password = form.get("password", [""])[0]
    totp_code = form.get("totp_code", [""])[0]
    safe_next = _sanitize_next_path(form.get("next", ["/admin/dashboard"])[0])
    client_ip = admin_client_ip(request)
    if not settings.admin_auth_enabled():
        audit_from_request(
            request,
            action="login",
            success=False,
            actor=username or "unknown",
            details={"reason": "admin_auth_disabled"},
            message="Admin login attempted while admin auth is disabled.",
        )
        return HTMLResponse(render_login_page(next_path=safe_next), status_code=503)

    if is_login_rate_limited(username, client_ip):
        audit_from_request(
            request,
            action="login",
            success=False,
            actor=username or "unknown",
            details={"reason": "login_rate_limited"},
            message="Admin login rate limit reached.",
        )
        return HTMLResponse(
            render_login_page(error="Invalid admin username or password.", next_path=safe_next),
            status_code=429,
            headers={"Retry-After": str(settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)},
        )

    if not validate_admin_credentials(username, password):
        record_login_failure(username, client_ip)
        audit_from_request(
            request,
            action="login",
            success=False,
            actor=username or "unknown",
            details={"reason": "invalid_credentials"},
            message="Admin login failed.",
        )
        return HTMLResponse(
            render_login_page(
                error="Invalid admin username or password.",
                next_path=safe_next,
            ),
            status_code=401,
        )

    if settings.ADMIN_TOTP_REQUIRED and not verify_totp(settings.ADMIN_TOTP_SECRET, totp_code):
        record_login_failure(username, client_ip)
        audit_from_request(
            request,
            action="login",
            success=False,
            actor=username or "unknown",
            details={"reason": "invalid_totp"},
            message="Admin login failed.",
        )
        return HTMLResponse(
            render_login_page(error="Invalid admin username or password.", next_path=safe_next),
            status_code=401,
        )

    clear_login_failures(username, client_ip)
    token = build_admin_session(username)
    session = decode_admin_session(token) or {}
    mark_user_login(username)
    response = RedirectResponse(safe_next, status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        settings.ADMIN_SESSION_COOKIE_NAME,
        token,
        **_cookie_options(),
    )
    audit_from_request(
        request,
        action="login",
        success=True,
        actor=username,
        session_id=session.get("sid"),
        details={"redirect_to": safe_next},
        message="Admin login succeeded.",
    )
    return response


@router.post("/logout")
def admin_logout(
    request: Request,
    admin: dict = Depends(require_admin_access),
    _csrf: dict = Depends(require_csrf),
):
    session = get_admin_session(request)
    response = RedirectResponse("/admin/login", status_code=status.HTTP_303_SEE_OTHER)
    revoke_session((session or {}).get("sid"))
    response.delete_cookie(settings.ADMIN_SESSION_COOKIE_NAME, **_clear_cookie_options())
    audit_from_request(
        request,
        action="logout",
        success=True,
        actor=(session or {}).get("sub"),
        session_id=(session or {}).get("sid"),
        message="Admin logout completed.",
    )
    return response
