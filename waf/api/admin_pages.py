from __future__ import annotations

from urllib.parse import parse_qs, quote_plus

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

from waf.admin_ui.service import (
    build_audit_page_model,
    build_bans_page_model,
    build_detectors_page_model,
    build_observability_page_model,
    build_settings_page_model,
    build_users_page_model,
)
from waf.admin_ui.views import (
    render_audit_page,
    render_bans_page,
    render_detectors_page,
    render_observability_page,
    render_settings_page,
    render_users_page,
)
from waf.api.admin import (
    _apply_runtime_settings,
    _apply_telegram_settings,
    _apply_llm_settings,
    add_sensitive_path,
    delete_sensitive_path,
    disable_detector,
    enable_detector,
    rollback_detector_change,
    set_detector_mode as update_detector_mode,
    set_detector_policy as update_detector_policy,
    unban,
    update_ban_time,
)
from waf.api.admin_auth import (
    get_admin_session,
    redirect_to_login,
    require_admin_access,
    require_csrf,
    require_security_write,
    require_settings_write,
    require_user_management,
)
from waf.core.admin_store import create_user, issue_csrf_token, set_user_active
from waf.api.observability import reset_observability_metrics
from waf.config import settings

router = APIRouter(prefix="/admin", tags=["Admin Pages"])


def _notice(request: Request) -> str | None:
    value = request.query_params.get("notice", "").strip()
    return value or None


def _redirect_with_notice(path: str, notice: str) -> RedirectResponse:
    return RedirectResponse(
        f"{path}?notice={quote_plus(notice)}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


def _parse_form(body: bytes) -> dict[str, str]:
    parsed = parse_qs(body.decode(errors="ignore"), keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def _page_session(request: Request) -> dict | None:
    return get_admin_session(request)


@router.get("", response_class=HTMLResponse)
def admin_root():
    return RedirectResponse("/admin/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/detectors/view", response_class=HTMLResponse)
def detectors_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    return HTMLResponse(
        render_detectors_page(
            build_detectors_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/bans", response_class=HTMLResponse)
def bans_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    return HTMLResponse(
        render_bans_page(
            build_bans_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/settings/view", response_class=HTMLResponse)
def settings_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    return HTMLResponse(
        render_settings_page(
            build_settings_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/observability/view", response_class=HTMLResponse)
def observability_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    return HTMLResponse(
        render_observability_page(
            build_observability_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/users/view", response_class=HTMLResponse)
def users_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    if "users:write" not in session.get("permissions", []):
        raise HTTPException(status_code=403, detail="users management permission required")
    return HTMLResponse(
        render_users_page(
            build_users_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request):
    session = _page_session(request)
    if not session:
        return redirect_to_login(request.url.path)
    return HTMLResponse(
        render_audit_page(
            build_audit_page_model(),
            current_user=session["sub"],
            notice=_notice(request),
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.post("/users/create")
async def users_create(
    request: Request,
    admin: dict = Depends(require_user_management),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    try:
        created = create_user(form.get("username", ""), form.get("password", ""), form.get("role", "viewer"))
        return _redirect_with_notice("/admin/users/view", f"User created: {created['username']}")
    except ValueError as exc:
        return _redirect_with_notice("/admin/users/view", str(exc))
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            return _redirect_with_notice("/admin/users/view", "Username already exists")
        raise


@router.post("/users/{username}/active")
async def users_update_status(
    username: str,
    request: Request,
    admin: dict = Depends(require_user_management),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    active = form.get("active", "false").strip().lower() == "true"
    if username == admin.get("username") and not active:
        return _redirect_with_notice("/admin/users/view", "You cannot deactivate your own account")
    if not set_user_active(username, active):
        return _redirect_with_notice("/admin/users/view", "User not found")
    return _redirect_with_notice("/admin/users/view", f"User {'enabled' if active else 'disabled'}: {username}")


@router.post("/detectors/{detector_name}/toggle")
async def detectors_toggle(
    detector_name: str,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    action = form.get("action", "").strip().lower()
    try:
        if action == "enable":
            enable_detector(detector_name=detector_name, request=request, admin=admin)
            return _redirect_with_notice("/admin/detectors/view", f"{detector_name} enabled")

        disable_detector(detector_name=detector_name, request=request, admin=admin)
        return _redirect_with_notice("/admin/detectors/view", f"{detector_name} disabled")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/detectors/view", exc.detail)


@router.post("/detectors/{detector_name}/mode")
async def detectors_mode(
    detector_name: str,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    mode = form.get("mode", "enforce").strip().lower()
    try:
        update_detector_mode(detector_name=detector_name, request=request, mode=mode, admin=admin)
        return _redirect_with_notice("/admin/detectors/view", f"{detector_name} mode set to {mode}")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/detectors/view", exc.detail)


@router.post("/detectors/{detector_name}/policy")
async def detectors_policy(
    detector_name: str,
    request: Request,
    admin: dict = Depends(require_security_write),
    csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    payload = {
        "version": form.get("version", "").strip(),
        "rollout_percent": form.get("rollout_percent", "100").strip(),
    }
    try:
        result = update_detector_policy(
            detector_name=detector_name,
            request=request,
            payload=payload,
            admin=admin,
            _csrf=csrf,
        )
        policy = result.get("policy", {})
        return _redirect_with_notice(
            "/admin/detectors/view",
            f"{detector_name} policy {policy.get('version')} rollout {policy.get('rollout_percent')}%",
        )
    except HTTPException as exc:
        return _redirect_with_notice("/admin/detectors/view", str(exc.detail))


@router.post("/detectors/changes/{change_id}/rollback")
async def detectors_rollback(
    change_id: int,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    try:
        result = rollback_detector_change(change_id=change_id, request=request, admin=admin)
        return _redirect_with_notice(
            "/admin/detectors/view",
            f"Rolled back {result['detector_name']} to change {result['source_change_id']}",
        )
    except HTTPException as exc:
        return _redirect_with_notice("/admin/detectors/view", str(exc.detail))


@router.post("/bans/unban")
async def bans_unban(
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    ip = form.get("ip", "").strip()
    try:
        unban(request=request, ip=ip, admin=admin)
        return _redirect_with_notice("/admin/bans", f"State reset for {ip}")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/bans", exc.detail)


@router.post("/settings/update-ban-time")
async def settings_update_ban_time(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    value = int(form.get("value", "0") or "0")
    try:
        update_ban_time(request=request, value=value, admin=admin)
        return _redirect_with_notice("/admin/settings/view", f"BAN_TIME updated to {value}")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/settings/runtime/save")
async def settings_update_runtime(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    try:
        _apply_runtime_settings(
            request=request,
            admin=admin,
            ban_time=int(form.get("ban_time", str(settings.BAN_TIME)) or str(settings.BAN_TIME)),
            request_limit=int(
                form.get("request_limit", str(settings.REQUEST_LIMIT)) or str(settings.REQUEST_LIMIT)
            ),
            time_window=int(form.get("time_window", str(settings.TIME_WINDOW)) or str(settings.TIME_WINDOW)),
            prometheus_metrics_public=form.get("prometheus_metrics_public") == "true",
        )
        return _redirect_with_notice("/admin/settings/view", "Runtime settings updated")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/settings/sensitive-paths")
async def settings_add_sensitive_path(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    path = form.get("path", "").strip()
    score = int(form.get("score", "0") or "0")
    try:
        add_sensitive_path(request=request, path=path, score=score, admin=admin)
        return _redirect_with_notice("/admin/settings/view", f"Sensitive path saved: {path}")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/settings/sensitive-paths/remove")
async def settings_remove_sensitive_path(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    path = form.get("path", "").strip()
    try:
        delete_sensitive_path(request=request, path=path, admin=admin)
        return _redirect_with_notice("/admin/settings/view", f"Sensitive path removed: {path}")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/settings/llm/save")
async def settings_update_llm(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    try:
        _apply_llm_settings(
            request=request,
            enabled=form.get("enabled") == "true",
            mode=form.get("mode", "advisory"),
            blocking_enabled=form.get("blocking_enabled") == "true",
            min_confidence=float(form.get("min_confidence", "0.92") or "0.92"),
            require_corroboration=form.get("require_corroboration") == "true",
            min_corroborating_signals=int(
                form.get("min_corroborating_signals", "1") or "1"
            ),
            eligible_event_types=form.get("eligible_event_types", ""),
            model_name=form.get("model_name", settings.LLM_MODEL_NAME),
            timeout_seconds=float(
                form.get("timeout_seconds", str(settings.LLM_TIMEOUT_SECONDS))
                or str(settings.LLM_TIMEOUT_SECONDS)
            ),
            api_key=form.get("api_key"),
            provider=form.get("provider"),
            ollama_base_url=form.get("ollama_base_url"),
            admin=admin,
        )
        return _redirect_with_notice("/admin/settings/view", "LLM settings updated")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/settings/telegram/save")
async def settings_update_telegram(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    form = _parse_form(await request.body())
    try:
        _apply_telegram_settings(
            request=request,
            admin=admin,
            enabled=form.get("enabled") == "true",
            chat_id=form.get("chat_id", settings.TELEGRAM_CHAT_ID),
            notify_on_blocked=form.get("notify_on_blocked") == "true",
            notify_on_suspicious=form.get("notify_on_suspicious") == "true",
            notify_on_llm_gated_block=form.get("notify_on_llm_gated_block") == "true",
            message_max_length=int(
                form.get("message_max_length", str(settings.TELEGRAM_MESSAGE_MAX_LENGTH))
                or str(settings.TELEGRAM_MESSAGE_MAX_LENGTH)
            ),
            bot_token=form.get("bot_token"),
        )
        return _redirect_with_notice("/admin/settings/view", "Telegram settings updated")
    except HTTPException as exc:
        return _redirect_with_notice("/admin/settings/view", exc.detail)


@router.post("/observability/reset")
def observability_reset_page(
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    reset_observability_metrics(request=request, admin=admin)
    return _redirect_with_notice("/admin/observability/view", "Observability metrics reset")
