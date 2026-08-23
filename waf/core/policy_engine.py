"""Versioned detector policy and deterministic gradual rollout support.

The policy layer is intentionally fail-safe: a detector with an invalid policy
falls back to the existing enforce/monitor setting and never changes the
recommended action produced by the detector itself.
"""

from __future__ import annotations

import hashlib
from typing import Any

from waf.config import settings


DEFAULT_POLICY_VERSION = "builtin-v1"
DEFAULT_ROLLOUT_PERCENT = 100


def _normalize_percent(value: Any) -> int:
    try:
        return min(100, max(0, int(value)))
    except (TypeError, ValueError):
        return DEFAULT_ROLLOUT_PERCENT


def _policy_settings() -> dict[str, Any]:
    getter = getattr(settings, "get_detector_policy_settings", None)
    if getter is None:
        return {}
    try:
        value = getter()
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def get_policy_version() -> str:
    value = str(_policy_settings().get("version") or DEFAULT_POLICY_VERSION).strip()
    return value[:80] or DEFAULT_POLICY_VERSION


def get_detector_rollout(detector_name: str) -> int:
    policies = _policy_settings().get("detectors") or {}
    if not isinstance(policies, dict):
        return DEFAULT_ROLLOUT_PERCENT
    item = policies.get(detector_name.lower()) or {}
    if not isinstance(item, dict):
        return DEFAULT_ROLLOUT_PERCENT
    return _normalize_percent(item.get("rollout_percent", DEFAULT_ROLLOUT_PERCENT))


def _rollout_bucket(context: Any, detector_name: str) -> int:
    """Return a stable 0..99 bucket without persisting request identifiers."""
    identity = "|".join(
        (
            str(getattr(context, "client_ip", "")),
            str(getattr(context, "method", "")),
            str(getattr(context, "path", "")),
            detector_name.lower(),
        )
    )
    digest = hashlib.sha256(identity.encode("utf-8", errors="ignore")).digest()
    return int.from_bytes(digest[:4], "big") % 100


def is_enrolled(context: Any, detector_name: str, rollout_percent: int | None = None) -> bool:
    percent = get_detector_rollout(detector_name) if rollout_percent is None else _normalize_percent(rollout_percent)
    if percent >= 100:
        return True
    if percent <= 0:
        return False
    return _rollout_bucket(context, detector_name) < percent


def apply_policy(
    findings: list[dict[str, Any]],
    *,
    detector_name: str,
    context: Any,
    mode: str,
) -> list[dict[str, Any]]:
    """Attach policy metadata and calculate the action actually enforced."""
    normalized_mode = settings.normalize_detector_mode(mode)
    version = get_policy_version()
    rollout_percent = get_detector_rollout(detector_name)
    enrolled = is_enrolled(context, detector_name, rollout_percent)
    adjusted: list[dict[str, Any]] = []

    for finding in findings:
        item = dict(finding)
        metadata = dict(item.get("metadata") or {})
        metadata.update(
            {
                "policy_version": version,
                "rollout_percent": rollout_percent,
                "rollout_enrolled": enrolled,
            }
        )
        item["metadata"] = metadata
        item["policy_version"] = version
        item["rollout_percent"] = rollout_percent
        item["rollout_enrolled"] = enrolled
        item["enforcement_mode"] = normalized_mode

        if normalized_mode == "monitor":
            item["enforcement_action"] = "MONITOR"
            item["policy_state"] = "monitor"
        elif not enrolled:
            item["enforcement_action"] = "MONITOR"
            item["policy_state"] = "canary_shadow"
        else:
            item["enforcement_action"] = item.get("recommended_action", "SUSPICIOUS")
            item["policy_state"] = "enforce"
        adjusted.append(item)
    return adjusted


def describe_detector_policy(detector_name: str) -> dict[str, Any]:
    return {
        "version": get_policy_version(),
        "rollout_percent": get_detector_rollout(detector_name),
        "mode": settings.get_detector_mode(detector_name),
        "enabled": settings.is_detector_enabled(detector_name),
    }
