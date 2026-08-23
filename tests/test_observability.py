from waf.main import app
from waf.observability.dashboard import render_dashboard_html
from waf.observability.metrics import metrics_registry
from waf.observability.prometheus import build_prometheus_text
from waf.observability.service import build_dashboard_summary, build_metrics_payload


def test_metrics_registry_records_traffic_and_timeseries():
    metrics_registry.record_request(
        outcome="allowed",
        path="/hello",
        method="GET",
        status_code=200,
        latency_ms=12.5,
        degraded=False,
    )
    metrics_registry.record_request(
        outcome="blocked",
        path="/search",
        method="GET",
        status_code=403,
        latency_ms=4.2,
        degraded=True,
    )
    metrics_registry.record_detector_findings(
        [
            {
                "detector_name": "payload_rules",
                "category": "payload",
                "recommended_action": "BLOCK",
            }
        ]
    )
    metrics_registry.record_admin_action("get_settings", True)

    snapshot = metrics_registry.snapshot()
    series = metrics_registry.timeseries(limit=5)
    payload = build_metrics_payload()

    assert snapshot["traffic"]["total"] == 2
    assert snapshot["traffic"]["allowed"] == 1
    assert snapshot["traffic"]["blocked"] == 1
    assert snapshot["runtime"]["degraded_requests"] == 1
    assert snapshot["detectors"]["detector:payload_rules"] == 1
    assert snapshot["admin_actions"]["get_settings:success"] == 1
    assert len(series) >= 1
    assert payload["metric_families"]
    prometheus = build_prometheus_text()
    assert "waf_requests_total" in prometheus
    assert 'outcome="allowed"' in prometheus
    assert "waf_detector_findings_total" in prometheus


def test_dashboard_summary_and_html(monkeypatch):
    import waf.observability.service as service

    metrics_registry.record_request(
        outcome="blocked",
        path="/search",
        method="GET",
        status_code=403,
        latency_ms=5.0,
        degraded=False,
    )

    sample_detection_summaries = [
        {
            "timestamp": "2026-04-04T00:00:00",
            "path": "/search",
            "reason": "payload_rules",
            "score": 8,
            "action": "BLOCK",
        },
        {
            "timestamp": "2026-04-04T00:01:00",
            "path": "/status",
            "reason": "fingerprint",
            "score": 1,
            "action": "SUSPICIOUS",
        },
    ]
    sample_detector_findings = [
        {"detector_name": "payload_rules", "path": "/search", "ip": "127.0.0.1"},
        {"detector_name": "fingerprint", "path": "/status", "ip": "127.0.0.1"},
    ]

    def fake_read_logs_by_type(event_type: str, limit: int = 50):
        if event_type == "detection_summary":
            return sample_detection_summaries
        if event_type == "detector_finding":
            return sample_detector_findings
        return []

    monkeypatch.setattr(service, "read_logs_by_type", fake_read_logs_by_type)

    summary = build_dashboard_summary()
    html = render_dashboard_html(summary, build_metrics_payload()["timeseries"])

    assert summary["overview"]["blocked_traffic"] == 1
    assert summary["top_attacked_paths"][0]["path"] == "/search"
    assert "WAF Dashboard" in html
    assert "Recent Blocked Events" in html
    assert "Detector Activity" in html
    assert "Requests Over Time" in html
    assert "traffic-chart" in html
    assert "Audit Logs" in html


def test_observability_routes_present():
    route_paths = {route.path for route in app.routes}
    assert "/admin/dashboard" in route_paths
    assert "/admin/detectors/view" in route_paths
    assert "/admin/bans" in route_paths
    assert "/admin/settings/view" in route_paths
    assert "/admin/observability/view" in route_paths
    assert "/admin/audit" in route_paths
    assert "/admin/observability/summary" in route_paths
    assert "/admin/observability/timeseries" in route_paths
    assert "/admin/observability/metrics" in route_paths
    assert "/admin/observability/prometheus" in route_paths
    assert "/metrics" in route_paths
