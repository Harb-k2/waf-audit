from waf.core.detectors.base import RequestContext
from waf.core.detectors.payload_rules import PayloadRulesDetector


def analyze_request(data: str):
    context = RequestContext(
        method="GET",
        path="",
        query="",
        headers={},
        body=data.encode(),
        body_text=data,
        client_ip="unknown",
        content_type="text/plain",
        query_params={},
        form_params={},
        json_data=None,
        params={},
    )
    detector = PayloadRulesDetector()
    findings = detector.detect(context)

    attacks = []
    matches = []
    for finding in findings:
        attack_type = finding.get("metadata", {}).get("attack_type")
        if attack_type and attack_type not in attacks:
            attacks.append(attack_type)
        matches.extend(finding.get("matched_evidence", []))

    action = max(
        [item["recommended_action"] for item in findings] or ["ALLOW"],
        key=lambda value: {"ALLOW": 0, "SUSPICIOUS": 1, "BLOCK": 2}[value],
    )

    return {
        "score": sum(item["score"] for item in findings),
        "attacks": attacks,
        "matches": matches,
        "action": action,
        "findings": findings,
    }
