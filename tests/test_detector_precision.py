from waf.core.detectors.engine import analyze_request_context, build_request_context
from waf.core.detectors.payload_rules import PayloadRulesDetector


def _context(query: str, path: str = "/search", content_type: str = ""):
    headers = {"user-agent": "Mozilla/5.0"}
    if content_type:
        headers["content-type"] = content_type
    return build_request_context(
        {
            "method": "GET",
            "path": path,
            "query": query,
            "headers": headers,
            "body": b"",
        },
        "127.0.0.1",
    )


def test_generic_sql_vocabulary_is_not_a_direct_block():
    summary = analyze_request_context(_context("q=select+from+users+documentation"))
    assert summary["action"] != "BLOCK"
    payload = next(
        finding for finding in summary["findings"] if finding["detector_name"] == "payload_rules"
    )
    assert payload["recommended_action"] == "SUSPICIOUS"


def test_plain_html_image_markup_is_not_xss():
    findings = PayloadRulesDetector().detect(_context("content=%3Cimg+src%3D%22%2Flogo.svg%22%3E"))
    assert not any(item["metadata"].get("attack_type") == "XSS" for item in findings)


def test_executable_script_tag_still_blocks():
    summary = analyze_request_context(_context("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"))
    assert summary["action"] == "BLOCK"
    payload = next(
        finding for finding in summary["findings"] if finding["detector_name"] == "payload_rules"
    )
    assert payload["metadata"]["attack_type"] == "XSS"
    assert "SCRIPT_TAG" in payload["matched_evidence"]


def test_sql_union_select_remains_high_confidence_block():
    summary = analyze_request_context(_context("q=1+union+select+password+from+users"))
    assert summary["action"] == "BLOCK"
    payload = next(
        finding for finding in summary["findings"] if finding["detector_name"] == "payload_rules"
    )
    assert payload["metadata"]["attack_type"] == "SQLi"
    assert payload["confidence"] >= 0.9
