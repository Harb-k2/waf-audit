from __future__ import annotations

from collections import Counter

from waf.config import settings
from waf.core.detectors.engine import get_default_detectors
from waf.core.runtime_status import get_runtime_status
from waf.observability.metrics import metrics_registry
from waf.utils.logger import read_logs_by_type


def _recent_detection_summaries(limit: int = 200) -> list[dict]:
    return read_logs_by_type("detection_summary", limit=limit)


def _recent_detector_findings(limit: int = 500) -> list[dict]:
    return read_logs_by_type("detector_finding", limit=limit)


def _recent_admin_events(limit: int = 100) -> list[dict]:
    events = read_logs_by_type("admin_audit", limit=limit)
    if events:
        return events
    return read_logs_by_type("admin_action", limit=limit)


def _top_counts(items: list[dict], key: str, limit: int = 5) -> list[dict]:
    counter = Counter(item.get(key) for item in items if item.get(key))
    return [{key: name, "count": count} for name, count in counter.most_common(limit)]


def build_detector_status() -> list[dict]:
    runtime = get_runtime_status()
    redis_state = runtime["components"].get("redis", {})
    detectors = []
    for detector in get_default_detectors():
        stateful = detector.name in {"behavioral", "bruteforce", "auth_abuse", "bola_idor"}
        detectors.append(
            {
                "name": detector.name,
                "enabled": settings.is_detector_enabled(detector.name),
                "mode": settings.get_detector_mode(detector.name),
                "stateful": stateful,
                "degraded_dependency": "redis" if stateful else None,
                "healthy": not (stateful and redis_state.get("degraded")),
            }
        )
    return detectors


def build_dashboard_summary() -> dict:
    metrics = metrics_registry.snapshot()
    runtime = get_runtime_status()
    detection_summaries = _recent_detection_summaries()
    detector_findings = _recent_detector_findings()

    blocked_events = [event for event in detection_summaries if event.get("action") == "BLOCK"][-10:]
    suspicious_events = [
        event for event in detection_summaries if event.get("action") == "SUSPICIOUS"
    ][-10:]

    overview = {
        "total_traffic": metrics["traffic"].get("total", 0),
        "allowed_traffic": metrics["traffic"].get("allowed", 0),
        "blocked_traffic": metrics["traffic"].get("blocked", 0),
        "suspicious_traffic": metrics["traffic"].get("suspicious", 0),
    }

    detector_counter = Counter()
    for finding in detector_findings:
        detector_counter[finding.get("detector_name", "unknown")] += 1

    return {
        "overview": overview,
        "latency": metrics["latency"],
        "errors": metrics["errors"],
        "runtime": runtime,
        "detector_status": build_detector_status(),
        "detector_activity": [
            {"detector_name": name, "count": count}
            for name, count in detector_counter.most_common()
        ],
        "top_attacked_paths": _top_counts(detector_findings, "path", limit=10),
        "top_ips": _top_counts(detector_findings, "ip", limit=10),
        "recent_blocked_events": blocked_events,
        "recent_suspicious_events": suspicious_events,
        "admin_activity": _recent_admin_events(limit=20),
        "metrics_snapshot": metrics,
    }


def build_chart_series(limit: int = 60) -> dict:
    series = metrics_registry.timeseries(limit=limit)
    detector_activity = []
    attack_categories = []
    attacked_paths = []

    for bucket in series:
        detector_bucket = bucket["detectors"]
        detector_activity.append(
            {
                "bucket_start": bucket["bucket_start"],
                "detectors": {
                    key.split(":", 1)[1]: value
                    for key, value in detector_bucket.items()
                    if key.startswith("detector:")
                },
            }
        )
        attack_categories.append(
            {
                "bucket_start": bucket["bucket_start"],
                "categories": {
                    key.split(":", 1)[1]: value
                    for key, value in detector_bucket.items()
                    if key.startswith("category:")
                },
            }
        )
        attacked_paths.append(
            {
                "bucket_start": bucket["bucket_start"],
                "paths": {
                    key.split(":", 1)[1]: value
                    for key, value in bucket["traffic"].items()
                    if key.startswith("path:")
                },
            }
        )

    return {
        "traffic": [
            {
                "bucket_start": bucket["bucket_start"],
                "total": bucket["traffic"].get("total", 0),
                "allowed": bucket["traffic"].get("allowed", 0),
                "blocked": bucket["traffic"].get("blocked", 0),
                "suspicious": bucket["traffic"].get("suspicious", 0),
            }
            for bucket in series
        ],
        "latency": [
            {
                "bucket_start": bucket["bucket_start"],
                "avg_ms": bucket["latency"]["avg_ms"],
                "max_ms": bucket["latency"]["max_ms"],
            }
            for bucket in series
        ],
        "admin_actions": [
            {
                "bucket_start": bucket["bucket_start"],
                "counts": bucket["admin_actions"],
            }
            for bucket in series
        ],
        "detector_activity": detector_activity,
        "attack_categories": attack_categories,
        "attacked_paths": attacked_paths,
        "raw_buckets": series,
    }


def build_metrics_payload() -> dict:
    # Reuse one immutable snapshot: percentile calculation and counter copies
    # are otherwise performed twice for the same response.
    snapshot = metrics_registry.snapshot()
    return {
        "generated_from": "in_memory_metrics_registry",
        "snapshot": snapshot,
        "metric_families": metrics_registry.export_metric_families(snapshot=snapshot),
        "timeseries": build_chart_series(),
    }
