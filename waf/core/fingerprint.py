from waf.core.detectors.base import RequestContext
from waf.core.detectors.fingerprint import FingerprintDetector


def analyze_fingerprint(headers: dict):
    context = RequestContext(
        method="GET",
        path="",
        query="",
        headers={str(k).lower(): str(v) for k, v in headers.items()},
        body=b"",
        body_text="",
        client_ip="unknown",
        content_type="",
        query_params={},
        form_params={},
        json_data=None,
        params={},
    )
    detector = FingerprintDetector()
    findings = detector.detect(context)
    matches = []
    for finding in findings:
        matches.extend(finding["matched_evidence"])

    action = max(
        [item["recommended_action"] for item in findings] or ["ALLOW"],
        key=lambda value: {"ALLOW": 0, "SUSPICIOUS": 1, "BLOCK": 2}[value],
    )

    return {
        "score": sum(item["score"] for item in findings),
        "matches": matches,
        "action": action,
        "findings": findings,
    }
