from __future__ import annotations

from typing import Any

from fastapi import Request

from waf.observability.metrics import metrics_registry
from waf.utils.logger import log_event


def log_admin_audit(
    *,
    action: str,
    success: bool,
    actor: str | None = None,
    session_id: str | None = None,
    source_ip: str | None = None,
    path: str | None = None,
    details: dict[str, Any] | None = None,
    message: str | None = None,
) -> None:
    payload = details or {}
    log_event(
        {
            "ip": source_ip,
            "type": "admin_audit",
            "path": path or "/admin",
            "reason": action,
            "score": 1 if success else 0,
            "message": message or action.replace("_", " "),
            "actor": actor,
            "session_id": session_id,
            "status": "success" if success else "failed",
            "action": action,
            "details": payload,
        }
    )
    metrics_registry.record_admin_action(action, success)


def audit_from_request(
    request: Request,
    *,
    action: str,
    success: bool,
    admin: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    actor: str | None = None,
    session_id: str | None = None,
    message: str | None = None,
) -> None:
    log_admin_audit(
        action=action,
        success=success,
        actor=actor or (admin or {}).get("username"),
        session_id=session_id or (admin or {}).get("session_id"),
        source_ip=(admin or {}).get("client_ip")
        or (request.client.host if request.client else "unknown"),
        path=request.url.path,
        details=details,
        message=message,
    )
