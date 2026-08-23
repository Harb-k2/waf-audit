from urllib.parse import parse_qs

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from waf.api.admin_auth import (
    require_admin_access,
    require_audit_read,
    require_csrf,
    require_security_write,
    require_settings_write,
    require_user_management,
)
from waf.config import settings
from waf.core.admin_audit import audit_from_request
from waf.core.admin_store import (
    create_user,
    get_detector_change,
    list_detector_changes,
    list_finding_feedback,
    list_users,
    record_detector_change,
    set_user_active,
    upsert_finding_feedback,
)
from waf.core.ban_manager import get_banned_ips, unban_ip
from waf.core.behavior import reset_behavior
from waf.core.combined_guard import reset_combined_history
from waf.core.detectors.engine import get_default_detectors
from waf.core.policy_engine import describe_detector_policy
from waf.core.path_sensitivity import (
    get_sensitive_paths,
    remove_sensitive_path,
    set_sensitive_path,
)
from waf.core.rate_limiter import reset_rate_limit
from waf.core.runtime_status import get_runtime_status
from waf.observability.metrics import metrics_registry
from waf.observability.service import build_detector_status
from waf.utils.logger import (
    db_recent,
    db_stats,
    db_top_ips,
    db_top_paths,
    filter_logs,
    read_logs_by_type,
)

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/users")
def get_admin_users(admin: dict = Depends(require_user_management)):
    users = list_users()
    return {"status": "success", "count": len(users), "users": users}


@router.post("/users")
def create_admin_user(
    request: Request,
    payload: dict = Body(...),
    admin: dict = Depends(require_user_management),
    _csrf: dict = Depends(require_csrf),
):
    try:
        created = create_user(
            str(payload.get("username", "")),
            str(payload.get("password", "")),
            str(payload.get("role", "viewer")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            raise HTTPException(status_code=409, detail="username already exists") from exc
        raise
    audit_from_request(request, action="create_admin_user", success=True, admin=admin, details={"username": created["username"], "role": created["role"]}, message="Admin created a user.")
    return {"status": "success", "user": created}


@router.post("/users/{username}/active")
def update_admin_user_status(
    username: str,
    request: Request,
    active: bool = Query(...),
    admin: dict = Depends(require_user_management),
    _csrf: dict = Depends(require_csrf),
):
    if username == admin.get("username") and not active:
        raise HTTPException(status_code=400, detail="you cannot deactivate your own account")
    if not set_user_active(username, active):
        raise HTTPException(status_code=404, detail="user not found")
    audit_from_request(request, action="update_admin_user_status", success=True, admin=admin, details={"username": username, "active": active}, message="Admin changed a user status.")
    return {"status": "success", "username": username, "active": active}


@router.get("/banned")
def get_banned(admin: dict = Depends(require_admin_access)):
    metrics_registry.record_admin_action("get_banned", True)
    return {
        "status": "success",
        "count": len(get_banned_ips()),
        "banned_ips": get_banned_ips(),
    }


@router.post("/unban")
def unban(
    request: Request,
    ip: str = Query(..., description="IP address to unban"),
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    unbanned = unban_ip(ip)
    reset_rate_limit(ip)
    reset_behavior(ip)
    reset_combined_history(ip)

    audit_from_request(
        request,
        action="unban",
        success=True,
        admin=admin,
        details={"target_ip": ip, "was_banned": bool(unbanned)},
        message="Admin reset ban and behavioral state for an IP.",
    )
    if unbanned:
        return {
            "status": "success",
            "message": f"{ip} unbanned successfully and all tracking state reset",
        }

    return {
        "status": "success",
        "message": f"{ip} was not banned, but all tracking state has been reset",
    }


@router.get("/settings")
def get_settings(admin: dict = Depends(require_admin_access)):
    metrics_registry.record_admin_action("get_settings", True)
    return {
        "status": "success",
        "settings": {
            **settings.get_runtime_settings(),
            "ENABLED_DETECTORS": sorted(settings.ENABLED_DETECTORS),
            "LLM": settings.get_llm_settings(),
            "TELEGRAM": settings.get_telegram_settings(),
        },
        "runtime": get_runtime_status(),
    }


@router.get("/detectors")
def get_detectors(admin: dict = Depends(require_admin_access)):
    metrics_registry.record_admin_action("get_detectors", True)
    statuses = {item["name"]: item for item in build_detector_status()}
    detectors = []
    for detector in get_default_detectors():
        status = statuses.get(detector.name, {})
        detectors.append(
            {
                "name": detector.name,
                "enabled": settings.is_detector_enabled(detector.name),
                "healthy": status.get("healthy", True),
                "stateful": status.get("stateful", False),
                "degraded_dependency": status.get("degraded_dependency"),
                "override": settings.get_detector_overrides().get(detector.name),
                "mode": settings.get_detector_mode(detector.name),
                "policy": describe_detector_policy(detector.name),
                "recent_changes": list_detector_changes(detector.name, limit=5),
            }
        )

    return {"status": "success", "count": len(detectors), "detectors": detectors}


@router.get("/logs/{log_id}/feedback")
def get_finding_feedback(
    log_id: int,
    limit: int = Query(default=20, ge=1, le=100),
    admin: dict = Depends(require_audit_read),
):
    return {
        "status": "success",
        "log_id": log_id,
        "feedback": list_finding_feedback(log_id=log_id, limit=limit),
    }


@router.post("/logs/{log_id}/feedback")
def submit_finding_feedback(
    log_id: int,
    request: Request,
    payload: dict = Body(...),
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    try:
        feedback = upsert_finding_feedback(
            log_id=log_id,
            label=str(payload.get("label", "")),
            submitted_by=str(admin.get("username", "")),
            note=str(payload.get("note", "")),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="log not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_from_request(
        request,
        action="submit_finding_feedback",
        success=True,
        admin=admin,
        details={"log_id": log_id, "label": feedback["label"]},
        message="Admin submitted feedback for a WAF finding.",
    )
    return {"status": "success", "feedback": feedback}


@router.get("/detectors/changes")
def get_detector_change_history(
    detector_name: str | None = Query(default=None, max_length=80),
    limit: int = Query(default=50, ge=1, le=100),
    admin: dict = Depends(require_audit_read),
):
    return {
        "status": "success",
        "changes": list_detector_changes(detector_name=detector_name, limit=limit),
    }


@router.post("/detectors/{detector_name}/enable")
def enable_detector(
    detector_name: str,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    valid_names = {detector.name for detector in get_default_detectors()}
    if detector_name not in valid_names:
        audit_from_request(
            request,
            action="enable_detector",
            success=False,
            admin=admin,
            details={"detector_name": detector_name, "reason": "unknown_detector"},
            message="Admin attempted to enable an unknown detector.",
        )
        raise HTTPException(status_code=404, detail="detector not found")

    previous_override = settings.get_detector_overrides().get(detector_name)
    previous_mode = settings.get_detector_mode(detector_name)
    settings.set_detector_enabled(detector_name, True)
    settings.persist_settings("detector_overrides", settings.get_detector_overrides(), admin.get("username"))
    record_detector_change(
        detector_name,
        "enable",
        previous_override,
        True,
        previous_mode,
        previous_mode,
        admin.get("username"),
    )
    audit_from_request(
        request,
        action="enable_detector",
        success=True,
        admin=admin,
        details={"detector_name": detector_name, "enabled": True},
        message="Admin enabled a detector at runtime.",
    )
    return {"status": "success", "message": f"{detector_name} enabled"}


@router.post("/detectors/{detector_name}/mode")
def set_detector_mode(
    detector_name: str,
    request: Request,
    mode: str = Query(..., pattern="^(enforce|monitor)$"),
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    valid_names = {detector.name for detector in get_default_detectors()}
    if detector_name not in valid_names:
        audit_from_request(
            request,
            action="set_detector_mode",
            success=False,
            admin=admin,
            details={"detector_name": detector_name, "reason": "unknown_detector"},
            message="Admin attempted to change an unknown detector mode.",
        )
        raise HTTPException(status_code=404, detail="detector not found")

    previous_mode = settings.get_detector_mode(detector_name)
    previous_override = settings.get_detector_overrides().get(detector_name)
    try:
        settings.set_detector_mode(detector_name, mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    settings.persist_settings("detector_modes", settings.get_detector_modes(), admin.get("username"))
    record_detector_change(
        detector_name,
        "mode",
        previous_override,
        previous_override,
        previous_mode,
        settings.get_detector_mode(detector_name),
        admin.get("username"),
    )
    audit_from_request(
        request,
        action="set_detector_mode",
        success=True,
        admin=admin,
        details={"detector_name": detector_name, "mode": mode},
        message="Admin changed detector enforcement mode.",
    )
    return {"status": "success", "detector_name": detector_name, "mode": mode}


@router.post("/detectors/{detector_name}/policy")
def set_detector_policy(
    detector_name: str,
    request: Request,
    payload: dict = Body(...),
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    """Update the versioned rollout policy for one detector."""
    valid_names = {detector.name for detector in get_default_detectors()}
    if detector_name not in valid_names:
        raise HTTPException(status_code=404, detail="detector not found")

    previous_version = settings.DETECTOR_POLICY_VERSION
    previous_rollout = settings.get_detector_rollouts().get(detector_name, 100)
    requested_version = payload.get("version", previous_version)
    requested_rollout = payload.get("rollout_percent", previous_rollout)
    try:
        settings.set_detector_policy_version(str(requested_version))
        normalized_rollout = settings.normalize_rollout_percent(requested_rollout)
        settings.set_detector_rollout(detector_name, normalized_rollout)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    policy = settings.get_detector_policy_settings()
    settings.persist_settings("detector_policy", policy, admin.get("username"))
    change_id = record_detector_change(
        detector_name,
        "policy",
        settings.get_detector_overrides().get(detector_name),
        settings.get_detector_overrides().get(detector_name),
        settings.get_detector_mode(detector_name),
        settings.get_detector_mode(detector_name),
        admin.get("username"),
        note="policy rollout updated",
        previous_policy_version=previous_version,
        new_policy_version=settings.DETECTOR_POLICY_VERSION,
        previous_rollout_percent=previous_rollout,
        new_rollout_percent=normalized_rollout,
    )
    audit_from_request(
        request,
        action="set_detector_policy",
        success=True,
        admin=admin,
        details={
            "detector_name": detector_name,
            "policy_version": settings.DETECTOR_POLICY_VERSION,
            "rollout_percent": normalized_rollout,
            "change_id": change_id,
        },
        message="Admin changed detector policy rollout.",
    )
    return {
        "status": "success",
        "detector_name": detector_name,
        "policy": describe_detector_policy(detector_name),
        "change_id": change_id,
    }


@router.post("/detectors/changes/{change_id}/rollback")
def rollback_detector_change(
    change_id: int,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    change = get_detector_change(change_id)
    valid_names = {detector.name for detector in get_default_detectors()}
    if not change or change.get("detector_name") not in valid_names:
        raise HTTPException(status_code=404, detail="detector change not found")

    detector_name = str(change["detector_name"])
    current_override = settings.get_detector_overrides().get(detector_name)
    current_mode = settings.get_detector_mode(detector_name)
    current_policy_version = settings.DETECTOR_POLICY_VERSION
    current_rollout_percent = settings.get_detector_rollouts().get(detector_name, 100)
    previous_override = change.get("previous_override")
    previous_mode = str(change.get("previous_mode") or "enforce")

    if previous_override is None:
        settings.clear_detector_override(detector_name)
    else:
        settings.set_detector_enabled(detector_name, bool(previous_override))
    settings.set_detector_mode(detector_name, previous_mode)

    target_policy_version = current_policy_version
    target_rollout_percent = current_rollout_percent
    if change.get("action") == "policy":
        target_policy_version = str(change.get("previous_policy_version") or current_policy_version)
        target_rollout_percent = settings.normalize_rollout_percent(
            change.get("previous_rollout_percent", 100)
        )
        settings.set_detector_policy_version(target_policy_version)
        settings.set_detector_rollout(detector_name, target_rollout_percent)

    settings.persist_settings("detector_overrides", settings.get_detector_overrides(), admin.get("username"))
    settings.persist_settings("detector_modes", settings.get_detector_modes(), admin.get("username"))
    if change.get("action") == "policy":
        settings.persist_settings("detector_policy", settings.get_detector_policy_settings(), admin.get("username"))

    rollback_id = record_detector_change(
        detector_name,
        "rollback",
        current_override,
        settings.get_detector_overrides().get(detector_name),
        current_mode,
        previous_mode,
        admin.get("username"),
        note=f"rollback_to_change:{change_id}",
        previous_policy_version=current_policy_version if change.get("action") == "policy" else None,
        new_policy_version=target_policy_version if change.get("action") == "policy" else None,
        previous_rollout_percent=current_rollout_percent if change.get("action") == "policy" else None,
        new_rollout_percent=target_rollout_percent if change.get("action") == "policy" else None,
    )
    audit_from_request(
        request,
        action="rollback_detector_change",
        success=True,
        admin=admin,
        details={"detector_name": detector_name, "source_change_id": change_id, "rollback_id": rollback_id},
        message="Admin rolled back a detector configuration change.",
    )
    return {
        "status": "success",
        "detector_name": detector_name,
        "source_change_id": change_id,
        "rollback_id": rollback_id,
        "override": settings.get_detector_overrides().get(detector_name),
        "mode": settings.get_detector_mode(detector_name),
        "policy": describe_detector_policy(detector_name),
    }


@router.post("/detectors/{detector_name}/disable")
def disable_detector(
    detector_name: str,
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    valid_names = {detector.name for detector in get_default_detectors()}
    if detector_name not in valid_names:
        audit_from_request(
            request,
            action="disable_detector",
            success=False,
            admin=admin,
            details={"detector_name": detector_name, "reason": "unknown_detector"},
            message="Admin attempted to disable an unknown detector.",
        )
        raise HTTPException(status_code=404, detail="detector not found")

    previous_override = settings.get_detector_overrides().get(detector_name)
    previous_mode = settings.get_detector_mode(detector_name)
    settings.set_detector_enabled(detector_name, False)
    settings.persist_settings("detector_overrides", settings.get_detector_overrides(), admin.get("username"))
    record_detector_change(
        detector_name,
        "disable",
        previous_override,
        False,
        previous_mode,
        previous_mode,
        admin.get("username"),
    )
    audit_from_request(
        request,
        action="disable_detector",
        success=True,
        admin=admin,
        details={"detector_name": detector_name, "enabled": False},
        message="Admin disabled a detector at runtime.",
    )
    return {"status": "success", "message": f"{detector_name} disabled"}


@router.post("/settings/ban_time")
def update_ban_time(
    request: Request,
    value: int = Query(..., gt=0),
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    previous = settings.BAN_TIME
    settings.BAN_TIME = value
    settings.persist_settings("runtime", {"BAN_TIME": settings.BAN_TIME, "REQUEST_LIMIT": settings.REQUEST_LIMIT, "TIME_WINDOW": settings.TIME_WINDOW, "PROMETHEUS_METRICS_PUBLIC": settings.PROMETHEUS_METRICS_PUBLIC}, admin.get("username"))
    audit_from_request(
        request,
        action="update_ban_time",
        success=True,
        admin=admin,
        details={"previous": previous, "current": value},
        message="Admin updated the ban duration.",
    )
    return {"status": "success", "message": f"BAN_TIME updated to {value} seconds"}


def _apply_runtime_settings(
    *,
    request: Request,
    admin: dict,
    ban_time: int,
    request_limit: int,
    time_window: int,
    prometheus_metrics_public: bool,
):
    if ban_time <= 0 or request_limit <= 0 or time_window <= 0:
        audit_from_request(
            request,
            action="update_runtime_settings",
            success=False,
            admin=admin,
            details={
                "ban_time": ban_time,
                "request_limit": request_limit,
                "time_window": time_window,
                "reason": "invalid_runtime_values",
            },
            message="Admin attempted to save invalid runtime settings.",
        )
        raise HTTPException(status_code=400, detail="runtime values must be positive")

    previous = settings.get_runtime_settings()
    settings.set_runtime_settings(
        ban_time=ban_time,
        request_limit=request_limit,
        time_window=time_window,
        prometheus_metrics_public=prometheus_metrics_public,
    )
    settings.persist_settings("runtime", {"BAN_TIME": settings.BAN_TIME, "REQUEST_LIMIT": settings.REQUEST_LIMIT, "TIME_WINDOW": settings.TIME_WINDOW, "PROMETHEUS_METRICS_PUBLIC": settings.PROMETHEUS_METRICS_PUBLIC}, admin.get("username"))
    current = settings.get_runtime_settings()
    audit_from_request(
        request,
        action="update_runtime_settings",
        success=True,
        admin=admin,
        details={"previous": previous, "current": current},
        message="Admin updated runtime settings.",
    )
    return {"status": "success", "message": "Runtime settings updated", "settings": current}


def _apply_llm_settings(
    *,
    request: Request,
    admin: dict,
    enabled: bool,
    mode: str,
    blocking_enabled: bool,
    min_confidence: float,
    require_corroboration: bool,
    min_corroborating_signals: int,
    eligible_event_types: str,
    model_name: str,
    timeout_seconds: float,
    api_key: str | None,
    provider: str | None = None,
    ollama_base_url: str | None = None,
    strict_categories: bool = False,
):
    normalized_mode = mode.strip().lower()
    if normalized_mode not in {"advisory", "shadow", "gated_block"}:
        audit_from_request(
            request,
            action="update_llm_settings",
            success=False,
            admin=admin,
            details={"mode": mode, "reason": "invalid_mode"},
            message="Admin attempted to save an invalid LLM mode.",
        )
        raise HTTPException(status_code=400, detail="invalid llm decision mode")

    eligible_tokens = {
        item.strip().lower() for item in eligible_event_types.split(",") if item.strip()
    }
    try:
        settings.set_llm_settings(
            enabled=enabled,
            mode=normalized_mode,
            blocking_enabled=blocking_enabled,
            min_confidence=min_confidence,
            require_corroboration=require_corroboration,
            min_corroborating_signals=min_corroborating_signals,
            eligible_event_types=eligible_tokens,
            model_name=model_name,
            timeout_seconds=timeout_seconds,
            provider=provider,
            ollama_base_url=ollama_base_url,
            strict_categories=strict_categories,
        )
    except ValueError as exc:
        audit_from_request(
            request,
            action="update_llm_settings",
            success=False,
            admin=admin,
            details={"reason": "invalid_llm_endpoint"},
            message="Admin attempted to save an invalid LLM endpoint.",
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if api_key is not None and api_key.strip():
        settings.set_llm_api_key(api_key)

    settings.persist_settings("llm", {"enabled": enabled, "mode": normalized_mode, "blocking_enabled": blocking_enabled, "min_confidence": min_confidence, "require_corroboration": require_corroboration, "min_corroborating_signals": min_corroborating_signals, "eligible_event_types": sorted(eligible_tokens), "model_name": model_name, "timeout_seconds": timeout_seconds, "provider": settings.LLM_PROVIDER, "ollama_base_url": settings.OLLAMA_BASE_URL, "strict_categories": settings.LLM_STRICT_CATEGORIES}, admin.get("username"))
    audit_from_request(
        request,
        action="update_llm_settings",
        success=True,
        admin=admin,
        details={
            "enabled": enabled,
            "provider": settings.LLM_PROVIDER,
            "mode": normalized_mode,
            "blocking_enabled": blocking_enabled,
            "min_confidence": min_confidence,
            "require_corroboration": require_corroboration,
            "min_corroborating_signals": min_corroborating_signals,
            "eligible_event_types": sorted(eligible_tokens),
            "model_name": model_name,
            "timeout_seconds": timeout_seconds,
            "ollama_base_url": settings.OLLAMA_BASE_URL,
            "api_key_masked": settings.masked_llm_api_key(),
            "api_key_updated": bool(api_key and api_key.strip()),
        },
        message="Admin updated guarded LLM settings.",
    )
    return {
        "status": "success",
        "message": "LLM settings updated",
        "llm": settings.get_llm_settings(),
    }


def _apply_telegram_settings(
    *,
    request: Request,
    admin: dict,
    enabled: bool,
    chat_id: str,
    notify_on_blocked: bool,
    notify_on_suspicious: bool,
    notify_on_llm_gated_block: bool,
    message_max_length: int,
    bot_token: str | None,
):
    normalized_chat_id = chat_id.strip()
    if message_max_length < 200 or message_max_length > 3500:
        audit_from_request(
            request,
            action="update_telegram_settings",
            success=False,
            admin=admin,
            details={"message_max_length": message_max_length, "reason": "invalid_message_max_length"},
            message="Admin attempted to save an invalid Telegram message length.",
        )
        raise HTTPException(status_code=400, detail="telegram message max length must be between 200 and 3500")

    settings.set_telegram_settings(
        enabled=enabled,
        chat_id=normalized_chat_id or settings.TELEGRAM_CHAT_ID,
        notify_on_blocked=notify_on_blocked,
        notify_on_suspicious=notify_on_suspicious,
        notify_on_llm_gated_block=notify_on_llm_gated_block,
        message_max_length=message_max_length,
    )
    if bot_token is not None and bot_token.strip():
        settings.set_telegram_bot_token(bot_token)

    settings.persist_settings("telegram", {"enabled": enabled, "chat_id": settings.TELEGRAM_CHAT_ID, "notify_on_blocked": notify_on_blocked, "notify_on_suspicious": notify_on_suspicious, "notify_on_llm_gated_block": notify_on_llm_gated_block, "message_max_length": message_max_length}, admin.get("username"))
    audit_from_request(
        request,
        action="update_telegram_settings",
        success=True,
        admin=admin,
        details={
            "enabled": enabled,
            "chat_id_masked": settings.masked_telegram_chat_id(),
            "bot_token_masked": settings.masked_telegram_bot_token(),
            "bot_token_updated": bool(bot_token and bot_token.strip()),
            "notify_on_blocked": notify_on_blocked,
            "notify_on_suspicious": notify_on_suspicious,
            "notify_on_llm_gated_block": notify_on_llm_gated_block,
            "message_max_length": message_max_length,
        },
        message="Admin updated Telegram alert settings.",
    )
    return {
        "status": "success",
        "message": "Telegram settings updated",
        "telegram": settings.get_telegram_settings(),
    }


@router.post("/settings/llm")
async def update_llm_settings(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    body_text = (await request.body()).decode(errors="ignore")
    parsed = parse_qs(body_text, keep_blank_values=True)
    source = {
        key: values[0] for key, values in parsed.items() if values
    } or dict(request.query_params)

    return _apply_llm_settings(
        request=request,
        admin=admin,
        enabled=str(source.get("enabled", str(settings.LLM_ENABLED))).lower()
        in {"1", "true", "yes", "on"},
        mode=source.get("mode", settings.LLM_DECISION_MODE),
        blocking_enabled=str(source.get("blocking_enabled", "")).lower() in {"1", "true", "yes", "on"},
        min_confidence=float(source.get("min_confidence", settings.LLM_MIN_CONFIDENCE)),
        require_corroboration=str(source.get("require_corroboration", "true")).lower()
        in {"1", "true", "yes", "on"},
        min_corroborating_signals=int(
            source.get("min_corroborating_signals", settings.LLM_MIN_CORROBORATING_SIGNALS)
        ),
        eligible_event_types=str(
            source.get("eligible_event_types", ",".join(settings.LLM_ELIGIBLE_EVENT_TYPES))
        ),
        model_name=str(source.get("model_name", settings.LLM_MODEL_NAME)),
        timeout_seconds=float(source.get("timeout_seconds", settings.LLM_TIMEOUT_SECONDS)),
        api_key=source.get("api_key"),
        provider=source.get("provider"),
        ollama_base_url=source.get("ollama_base_url"),
        strict_categories=str(source.get("strict_categories", "")).lower() in {"1", "true", "yes", "on"},
    )


@router.post("/settings/runtime")
async def update_runtime_settings(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    body_text = (await request.body()).decode(errors="ignore")
    parsed = parse_qs(body_text, keep_blank_values=True)
    source = {
        key: values[0] for key, values in parsed.items() if values
    } or dict(request.query_params)

    return _apply_runtime_settings(
        request=request,
        admin=admin,
        ban_time=int(source.get("ban_time", settings.BAN_TIME)),
        request_limit=int(source.get("request_limit", settings.REQUEST_LIMIT)),
        time_window=int(source.get("time_window", settings.TIME_WINDOW)),
        prometheus_metrics_public=str(source.get("prometheus_metrics_public", "")).lower()
        in {"1", "true", "yes", "on"},
    )


@router.post("/settings/telegram")
async def update_telegram_settings(
    request: Request,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    body_text = (await request.body()).decode(errors="ignore")
    parsed = parse_qs(body_text, keep_blank_values=True)
    source = {
        key: values[0] for key, values in parsed.items() if values
    } or dict(request.query_params)

    return _apply_telegram_settings(
        request=request,
        admin=admin,
        enabled=str(source.get("enabled", "")).lower() in {"1", "true", "yes", "on"},
        chat_id=str(source.get("chat_id", settings.TELEGRAM_CHAT_ID)),
        notify_on_blocked=str(source.get("notify_on_blocked", "")).lower()
        in {"1", "true", "yes", "on"},
        notify_on_suspicious=str(source.get("notify_on_suspicious", "")).lower()
        in {"1", "true", "yes", "on"},
        notify_on_llm_gated_block=str(
            source.get("notify_on_llm_gated_block", "")
        ).lower()
        in {"1", "true", "yes", "on"},
        message_max_length=int(
            source.get("message_max_length", settings.TELEGRAM_MESSAGE_MAX_LENGTH)
        ),
        bot_token=source.get("bot_token"),
    )


@router.get("/sensitive-paths")
def sensitive_paths(admin: dict = Depends(require_admin_access)):
    metrics_registry.record_admin_action("get_sensitive_paths", True)
    return {
        "status": "success",
        "count": len(get_sensitive_paths()),
        "paths": get_sensitive_paths(),
    }


@router.post("/sensitive-paths/set")
def add_sensitive_path(
    request: Request,
    path: str,
    score: int,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    path = path.strip()
    if not path.startswith("/") or len(path) > 512:
        raise HTTPException(status_code=400, detail="path must start with / and be at most 512 characters")
    if score <= 0 or score > 100:
        audit_from_request(
            request,
            action="set_sensitive_path",
            success=False,
            admin=admin,
            details={"path": path, "score": score, "reason": "invalid_score"},
            message="Admin attempted to set an invalid sensitive path score.",
        )
        raise HTTPException(status_code=400, detail="score must be > 0")

    set_sensitive_path(path, score)
    settings.persist_settings("sensitive_paths", get_sensitive_paths(), admin.get("username"))
    audit_from_request(
        request,
        action="set_sensitive_path",
        success=True,
        admin=admin,
        details={"path": path, "score": score},
        message="Admin added or updated a sensitive path.",
    )
    return {"status": "success", "message": f"path {path} set with score {score}"}


@router.post("/sensitive-paths/remove")
def delete_sensitive_path(
    request: Request,
    path: str,
    admin: dict = Depends(require_settings_write),
    _csrf: dict = Depends(require_csrf),
):
    path = path.strip()
    removed = remove_sensitive_path(path)

    if not removed:
        audit_from_request(
            request,
            action="remove_sensitive_path",
            success=False,
            admin=admin,
            details={"path": path, "reason": "not_found"},
            message="Admin attempted to remove a missing sensitive path.",
        )
        raise HTTPException(status_code=404, detail=f"path {path} not found")

    settings.persist_settings("sensitive_paths", get_sensitive_paths(), admin.get("username"))
    audit_from_request(
        request,
        action="remove_sensitive_path",
        success=True,
        admin=admin,
        details={"path": path},
        message="Admin removed a sensitive path.",
    )
    return {"status": "success", "message": f"path {path} removed"}


@router.get("/logs", dependencies=[Depends(require_audit_read)])
def get_logs(
    limit: int = Query(50, ge=1, le=500),
    ip: str | None = Query(default=None, max_length=128),
    path: str | None = Query(default=None, max_length=2048),
    reason: str | None = Query(default=None, max_length=256),
    event_type: str | None = Query(default=None, max_length=80),
    min_score: int | None = None,
    max_score: int | None = None,
    from_time: str | None = Query(default=None, max_length=64),
    to_time: str | None = Query(default=None, max_length=64),
):
    metrics_registry.record_admin_action("get_logs", True)
    events = filter_logs(
        limit=limit,
        ip=ip,
        path=path,
        reason=reason,
        event_type=event_type,
        min_score=min_score,
        max_score=max_score,
        from_time=from_time,
        to_time=to_time,
    )

    return {
        "status": "success",
        "count": len(events),
        "filters": {
            "ip": ip,
            "path": path,
            "reason": reason,
            "event_type": event_type,
            "min_score": min_score,
            "max_score": max_score,
            "from_time": from_time,
            "to_time": to_time,
            "limit": limit,
        },
        "events": events,
    }


@router.get("/events", dependencies=[Depends(require_audit_read)])
def get_events(
    event_type: str = Query(..., min_length=1, max_length=80),
    limit: int = Query(50, ge=1, le=500),
):
    metrics_registry.record_admin_action("get_events", True)
    events = read_logs_by_type(event_type, limit)
    return {
        "status": "success",
        "type": event_type,
        "count": len(events),
        "events": events,
    }


@router.get("/events/behavior", dependencies=[Depends(require_audit_read)])
def get_behavior_events(limit: int = Query(50, ge=1, le=500)):
    metrics_registry.record_admin_action("get_behavior_events", True)
    suspicious = read_logs_by_type("behavior_suspicious", limit)
    blocked = read_logs_by_type("behavior_block", limit)

    events = suspicious + blocked
    events = sorted(events, key=lambda x: x.get("timestamp", ""))[-limit:]
    return {"status": "success", "count": len(events), "events": events}


@router.get("/events/combined", dependencies=[Depends(require_audit_read)])
def get_combined_events(limit: int = Query(50, ge=1, le=500)):
    metrics_registry.record_admin_action("get_combined_events", True)
    suspicious = read_logs_by_type("combined_suspicious", limit)
    blocked = read_logs_by_type("combined_block", limit)
    banned = read_logs_by_type("combined_ban", limit)

    events = suspicious + blocked + banned
    events = sorted(events, key=lambda x: x.get("timestamp", ""))[-limit:]
    return {"status": "success", "count": len(events), "events": events}


@router.get("/events/combined/suspicious", dependencies=[Depends(require_audit_read)])
def get_combined_suspicious(limit: int = Query(50, ge=1, le=500)):
    metrics_registry.record_admin_action("get_combined_suspicious", True)
    events = read_logs_by_type("combined_suspicious", limit)
    return {"status": "success", "count": len(events), "events": events}


@router.get("/events/combined/block", dependencies=[Depends(require_audit_read)])
def get_combined_block(limit: int = Query(50, ge=1, le=500)):
    metrics_registry.record_admin_action("get_combined_block", True)
    events = read_logs_by_type("combined_block", limit)
    return {"status": "success", "count": len(events), "events": events}


@router.get("/events/combined/ban", dependencies=[Depends(require_audit_read)])
def get_combined_ban(limit: int = Query(50, ge=1, le=500)):
    metrics_registry.record_admin_action("get_combined_ban", True)
    events = read_logs_by_type("combined_ban", limit)
    return {"status": "success", "count": len(events), "events": events}


@router.get("/db/stats", dependencies=[Depends(require_audit_read)])
def get_db_stats(limit: int = Query(5, ge=1, le=100)):
    metrics_registry.record_admin_action("get_db_stats", True)
    return {"status": "success", "stats": db_stats(limit=limit)}


@router.get("/db/recent", dependencies=[Depends(require_audit_read)])
def get_db_recent(limit: int = Query(20, ge=1, le=500)):
    metrics_registry.record_admin_action("get_db_recent", True)
    events = db_recent(limit=limit)
    return {"status": "success", "count": len(events), "events": events}


@router.get("/db/top-paths", dependencies=[Depends(require_audit_read)])
def get_db_top_paths(limit: int = Query(10, ge=1, le=100)):
    metrics_registry.record_admin_action("get_db_top_paths", True)
    paths = db_top_paths(limit=limit)
    return {"status": "success", "count": len(paths), "paths": paths}


@router.get("/db/top-ips", dependencies=[Depends(require_audit_read)])
def get_db_top_ips(limit: int = Query(10, ge=1, le=100)):
    metrics_registry.record_admin_action("get_db_top_ips", True)
    ips = db_top_ips(limit=limit)
    return {"status": "success", "count": len(ips), "ips": ips}
