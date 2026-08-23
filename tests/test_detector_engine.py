from waf.core.detectors.engine import analyze_request_context, build_request_context
from waf.core.detectors.behavioral import track_request


def test_detector_output_schema_for_weak_fingerprint(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/status",
        "query": "",
        "headers": {"user-agent": "curl/8.0.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "SUSPICIOUS"
    assert summary["triggered_detectors"] == ["fingerprint"]

    finding = summary["findings"][0]
    assert set(
        [
            "detector_name",
            "category",
            "severity",
            "confidence",
            "matched_evidence",
            "explanation",
            "recommended_action",
            "score",
            "metadata",
        ]
    ).issubset(finding.keys())
    assert finding["detector_name"] == "fingerprint"
    assert finding["category"] == "tooling"
    assert finding["recommended_action"] == "SUSPICIOUS"


def test_strong_payload_blocks(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": "q=1 union select password from users",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))
    assert summary["action"] == "BLOCK"
    assert "payload_rules" in summary["triggered_detectors"]


def test_boolean_sqli_blocks_on_dvwa_style_tautology(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/vulnerabilities/sqli/",
        "query": "id=1%27+OR+%271%27%3D%271&Submit=Submit",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "BLOCK"
    assert "payload_rules" in summary["triggered_detectors"]
    payload_finding = next(
        item for item in summary["findings"] if item["detector_name"] == "payload_rules"
    )
    assert payload_finding["metadata"]["attack_type"] == "SQLi"
    assert "BOOLEAN_TAUTOLOGY" in payload_finding["matched_evidence"]


def test_order_by_comment_sqli_blocks(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": "q=%27%20ORDER%20BY%201--%20-",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "BLOCK"
    payload_finding = next(
        item for item in summary["findings"] if item["detector_name"] == "payload_rules"
    )
    assert payload_finding["metadata"]["attack_type"] == "SQLi"
    assert "ORDER_BY_COMMENT" in payload_finding["matched_evidence"]


def test_comment_obfuscated_boolean_sqli_blocks(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": "id=1%20OR/**/1%3D1--",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "BLOCK"
    payload_finding = next(
        item for item in summary["findings"] if item["detector_name"] == "payload_rules"
    )
    assert "BOOLEAN_TAUTOLOGY" in payload_finding["matched_evidence"]


def test_fully_comment_split_boolean_sqli_blocks(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": "id=1/**/OR/**/1=1",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "BLOCK"
    payload_finding = next(
        item for item in summary["findings"] if item["detector_name"] == "payload_rules"
    )
    assert "BOOLEAN_TAUTOLOGY" in payload_finding["matched_evidence"]


def test_command_injection_blocks_on_dvwa_style_payload(fake_redis):
    parsed = {
        "method": "GET",
        "path": "/vulnerabilities/exec/",
        "query": "ip=127.0.0.1%3Bid&Submit=Submit",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    summary = analyze_request_context(build_request_context(parsed, "127.0.0.1"))

    assert summary["action"] == "BLOCK"
    assert "payload_rules" in summary["triggered_detectors"]
    payload_finding = next(
        item for item in summary["findings"] if item["detector_name"] == "payload_rules"
    )
    assert payload_finding["metadata"]["attack_type"] == "CMDI"
    assert "SHELL_SEPARATOR_COMMAND" in payload_finding["matched_evidence"]


def test_auth_abuse_escalates_after_repeated_attempts(fake_redis):
    for index in range(10):
        parsed = {
            "method": "POST",
            "path": "/login",
            "query": "",
            "headers": {
                "user-agent": "Mozilla/5.0",
                "content-type": "application/x-www-form-urlencoded",
            },
            "body": f"username=user{index}&password=badpass".encode(),
        }
        context = build_request_context(parsed, "127.0.0.1")
        track_request(context.client_ip, context.path, context.params)
        summary = analyze_request_context(context)

    assert summary["action"] == "BLOCK"
    assert "auth_abuse" in summary["triggered_detectors"]
    assert "bruteforce" in summary["triggered_detectors"]


def test_dvwa_bruteforce_path_escalates_after_repeated_attempts(fake_redis):
    for _index in range(10):
        parsed = {
            "method": "GET",
            "path": "/vulnerabilities/brute/",
            "query": "username=admin&password=wrong&Login=Login",
            "headers": {"user-agent": "Mozilla/5.0"},
            "body": b"",
        }
        context = build_request_context(parsed, "127.0.0.1")
        track_request(context.client_ip, context.path, context.params)
        summary = analyze_request_context(context)

    assert summary["action"] == "BLOCK"
    assert "bruteforce" in summary["triggered_detectors"]
