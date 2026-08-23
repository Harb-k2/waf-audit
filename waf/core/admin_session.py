from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from secrets import compare_digest, token_urlsafe
from typing import Any

from waf.config import settings
from waf.core.admin_store import (
    create_session,
    ensure_bootstrap_admin,
    get_active_session,
    get_user,
    role_permissions,
    verify_password,
)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode((value + padding).encode("ascii"))


def _session_secret() -> bytes:
    return settings.ADMIN_SESSION_SECRET.encode("utf-8")


def _sign(payload: str) -> str:
    signature = hmac.new(_session_secret(), payload.encode("utf-8"), hashlib.sha256).digest()
    return _b64url_encode(signature)


def build_admin_session(username: str, issued_at: int | None = None) -> str:
    issued = int(issued_at or time.time())
    sid = token_urlsafe(12)
    user = get_user(username) or {"role": "owner"}
    payload = {
        "sub": username,
        "sid": sid,
        "role": user.get("role", "owner"),
        "permissions": sorted(role_permissions(user.get("role"))),
        "iat": issued,
        "exp": issued + max(settings.ADMIN_SESSION_TTL_SECONDS, 60),
    }
    payload_token = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    token = f"{payload_token}.{_sign(payload_token)}"
    create_session(sid, username, token, issued, payload["exp"])
    return token


def decode_admin_session(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token or not settings.admin_auth_enabled():
        return None

    payload_token, signature = token.rsplit(".", 1)
    expected = _sign(payload_token)
    if not compare_digest(signature, expected):
        return None

    try:
        payload = json.loads(_b64url_decode(payload_token).decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return None

    expires_at = int(payload.get("exp", 0))
    if expires_at < int(time.time()):
        return None

    username = str(payload.get("sub", ""))
    sid = str(payload.get("sid", ""))
    if not username or not sid:
        return None

    user = get_user(username)
    if user is None or not bool(user.get("is_active")):
        return None
    if get_active_session(sid, username, token) is None:
        return None

    return payload


def validate_admin_credentials(username: str, password: str) -> bool:
    if not settings.admin_auth_enabled():
        return False
    ensure_bootstrap_admin()
    user = get_user(username)
    if not user or not bool(user.get("is_active")):
        return False
    return verify_password(password, str(user.get("password_hash", "")))
