from __future__ import annotations

from waf.observability.metrics import metrics_registry


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    items = ",".join(f'{key}="{_escape_label(str(value))}"' for key, value in sorted(labels.items()))
    return "{" + items + "}"


def _sample_line(name: str, value, labels: dict[str, str] | None = None) -> str:
    return f"{name}{_format_labels(labels or {})} {value}"


def build_prometheus_text() -> str:
    snapshot = metrics_registry.snapshot()
    lines: list[str] = []

    def add_family(name: str, metric_type: str, help_text: str):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {metric_type}")

    add_family("waf_requests_total", "counter", "Total HTTP requests observed by the WAF partitioned by outcome.")
    for outcome in ("total", "allowed", "blocked", "suspicious", "error"):
        value = snapshot["traffic"].get(outcome, 0)
        lines.append(_sample_line("waf_requests_total", value, {"outcome": outcome}))

    add_family("waf_request_status_family_total", "counter", "HTTP response status family counters.")
    for key, value in snapshot["traffic"].items():
        if key.startswith("status_family:"):
            lines.append(
                _sample_line(
                    "waf_request_status_family_total",
                    value,
                    {"status_family": key.split(":", 1)[1]},
                )
            )

    add_family("waf_request_method_total", "counter", "HTTP method counters.")
    for key, value in snapshot["traffic"].items():
        if key.startswith("method:"):
            lines.append(
                _sample_line(
                    "waf_request_method_total",
                    value,
                    {"method": key.split(":", 1)[1]},
                )
            )

    add_family("waf_detector_findings_total", "counter", "Detector findings by detector and recommended action.")
    detector_action_totals: dict[tuple[str, str], int] = {}
    for key, value in snapshot["detectors"].items():
        if key.startswith("detector_action:"):
            _, detector_name, action = key.split(":", 2)
            detector_action_totals[(detector_name, action)] = value
    for (detector_name, action), value in sorted(detector_action_totals.items()):
        lines.append(
            _sample_line(
                "waf_detector_findings_total",
                value,
                {"detector": detector_name, "recommended_action": action},
            )
        )

    add_family("waf_detector_categories_total", "counter", "Detector findings by security category.")
    for key, value in snapshot["detectors"].items():
        if key.startswith("category:"):
            lines.append(
                _sample_line(
                    "waf_detector_categories_total",
                    value,
                    {"category": key.split(":", 1)[1]},
                )
            )

    add_family("waf_runtime_events_total", "counter", "Runtime health and degraded mode counters.")
    for key, value in snapshot["runtime"].items():
        if key.startswith("component:"):
            _, component, state = key.split(":", 2)
            lines.append(
                _sample_line(
                    "waf_runtime_component_events_total",
                    value,
                    {"component": component, "state": state},
                )
            )
        else:
            lines.append(_sample_line("waf_runtime_events_total", value, {"event": key}))

    add_family("waf_request_latency_ms", "gauge", "Request latency summary in milliseconds.")
    for key, value in snapshot["latency"].items():
        lines.append(_sample_line("waf_request_latency_ms", value, {"stat": key}))

    add_family("waf_admin_actions_total", "counter", "Admin action counters partitioned by action and outcome.")
    for key, value in snapshot["admin_actions"].items():
        action, outcome = key.split(":", 1)
        lines.append(
            _sample_line(
                "waf_admin_actions_total",
                value,
                {"action": action, "outcome": outcome},
            )
        )

    add_family("waf_errors_total", "counter", "WAF error counters partitioned by error kind.")
    for kind, value in snapshot["errors"].items():
        lines.append(_sample_line("waf_errors_total", value, {"kind": kind}))

    add_family("waf_uptime_seconds", "gauge", "Observed uptime of the in-process metrics registry.")
    lines.append(_sample_line("waf_uptime_seconds", max(0, int(__import__("time").time()) - snapshot["started_at"])))

    lines.append("")
    return "\n".join(lines)
