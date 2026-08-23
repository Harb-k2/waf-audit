from waf.core.detectors.behavioral import (
    BehavioralDetector,
    load_behavior_snapshot,
    reset_behavior,
    track_request,
)
from waf.core.detectors.base import RequestContext


def analyze_behavior(ip: str, path: str):
    snapshot = load_behavior_snapshot(ip)
    context = RequestContext(
        method="GET",
        path=path,
        query="",
        headers={},
        body=b"",
        body_text="",
        client_ip=ip,
        content_type="",
        query_params={},
        form_params={},
        json_data=None,
        params={},
    )
    detector = BehavioralDetector()
    findings = detector.detect(context)

    flags: list[str] = []
    for finding in findings:
        flags.extend(finding.get("metadata", {}).get("flags", []))

    return {
        "score": sum(item["score"] for item in findings),
        "flags": flags,
        "stats": snapshot["stats"],
        "action": max(
            [item["recommended_action"] for item in findings] or ["ALLOW"],
            key=lambda value: {"ALLOW": 0, "SUSPICIOUS": 1, "BLOCK": 2}[value],
        ),
        "findings": findings,
    }
