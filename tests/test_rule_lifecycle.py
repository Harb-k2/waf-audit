from waf.config import settings
from waf.core.detectors.engine import analyze_request_context, build_request_context
from waf.core.normalization import normalize_input


def _context(query: str):
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": query,
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    return build_request_context(parsed, "127.0.0.1")


def test_monitor_mode_records_evidence_without_blocking(monkeypatch, fake_redis):
    monkeypatch.setitem(settings.DETECTOR_MODES, "payload_rules", "monitor")

    summary = analyze_request_context(_context("q=1 union select password from users"))

    assert summary["action"] == "MONITOR"
    finding = next(item for item in summary["findings"] if item["detector_name"] == "payload_rules")
    assert finding["recommended_action"] == "BLOCK"
    assert finding["enforcement_mode"] == "monitor"
    assert finding["enforcement_action"] == "MONITOR"
    assert summary["detectors"]["payload_rules"]["mode"] == "monitor"


def test_normalization_collapses_double_encoding_and_unicode_controls():
    normalized = normalize_input("q=%2527%2520OR%25201%253D1%26x=%E2%80%8B")

    assert "or" in normalized
    assert "1=1" in normalized
    assert "\u200b" not in normalized


def test_normalization_decodes_html_and_casefolds():
    normalized = normalize_input("q=%26lt%3BScRiPt%26gt%3B")

    assert "<script>" in normalized
    assert normalized == normalized.casefold()
