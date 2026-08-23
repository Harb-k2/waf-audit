from __future__ import annotations

from waf.config import settings
from waf.core.ban_manager import get_banned_ips
from waf.core.admin_store import list_detector_changes, list_users
from waf.core.path_sensitivity import get_sensitive_paths
from waf.core.policy_engine import describe_detector_policy
from waf.observability.service import (
    build_chart_series,
    build_dashboard_summary,
    build_detector_status,
    build_metrics_payload,
)
from waf.utils.logger import read_logs_by_type


def build_dashboard_page_model() -> dict:
    return {
        "summary": build_dashboard_summary(),
        "charts": build_chart_series(limit=30),
    }


def build_detectors_page_model() -> dict:
    summary = build_dashboard_summary()
    activity = {
        item["detector_name"]: item["count"] for item in summary["detector_activity"]
    }
    detectors = []
    for item in build_detector_status():
        detectors.append(
            {
                **item,
                "activity_count": activity.get(item["name"], 0),
                "override": settings.get_detector_overrides().get(item["name"]),
                "mode": settings.get_detector_mode(item["name"]),
                "policy": describe_detector_policy(item["name"]),
                "recent_changes": list_detector_changes(item["name"], limit=5),
            }
        )
    return {"detectors": detectors}


def build_bans_page_model() -> dict:
    ban_events = (
        read_logs_by_type("combined_ban", limit=20)
        + read_logs_by_type("ban", limit=20)
        + read_logs_by_type("ban_block", limit=20)
    )
    ban_events = sorted(ban_events, key=lambda item: item.get("timestamp", ""))[-20:]
    return {
        "banned_ips": get_banned_ips(),
        "recent_ban_events": ban_events,
    }


def build_settings_page_model() -> dict:
    return {
        "settings": {
            **settings.get_runtime_settings(),
            "ENABLED_DETECTORS": sorted(settings.ENABLED_DETECTORS),
            "DETECTOR_OVERRIDES": settings.get_detector_overrides(),
            "DETECTOR_MODES": settings.get_detector_modes(),
            "LLM": settings.get_llm_settings(),
            "TELEGRAM": settings.get_telegram_settings(),
        },
        "sensitive_paths": get_sensitive_paths(),
    }


def build_observability_page_model() -> dict:
    payload = build_metrics_payload()
    return {
        "summary": build_dashboard_summary(),
        "metrics_payload": payload,
        "llm_settings": settings.get_llm_settings(),
        "telegram_settings": settings.get_telegram_settings(),
        "recent_llm_decisions": read_logs_by_type("llm_decision", limit=20)[-20:],
        "recent_telegram_alerts": read_logs_by_type("telegram_alert", limit=20)[-20:],
        "prometheus_paths": {
            "admin": "/admin/observability/prometheus",
            "public": "/metrics",
        },
    }


def build_users_page_model() -> dict:
    return {"users": list_users()}


def build_audit_page_model(limit: int = 50) -> dict:
    audit_events = read_logs_by_type("admin_audit", limit=limit) + read_logs_by_type(
        "llm_enforcement", limit=limit
    )
    audit_events = sorted(audit_events, key=lambda item: item.get("timestamp", ""))[-limit:]
    return {"audit_events": audit_events[-limit:]}
