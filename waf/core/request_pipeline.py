from waf.core.detectors import analyze_request_context, build_request_context
from waf.core.detectors.behavioral import track_request
from waf.core.helpers import get_behavior_reason, get_sensitive_path
from waf.core.llm_policy import apply_llm_policy
from waf.core.runtime_status import get_runtime_status
from waf.utils.logger import log_events


def _legacy_detector_summary(summary: dict, detector_name: str, default_category: str):
    detector = summary["detectors"].get(
        detector_name,
        {
            "action": "ALLOW",
            "score": 0,
            "findings": [],
            "triggered": False,
            "severity": "low",
        },
    )

    matches = []
    for finding in detector.get("findings", []):
        matches.extend(finding.get("matched_evidence", []))

    return {
        "score": detector["score"],
        "action": detector["action"],
        "matches": matches,
        "category": default_category,
        "findings": detector.get("findings", []),
    }


async def process_request_layers(request):
    parsed_request = {
        "method": request.method,
        "path": request.url.path,
        "query": request.url.query,
        "headers": dict(request.headers),
        "body": await request.body(),
    }
    client_ip = request.client.host if request.client else "unknown"

    context = build_request_context(parsed_request, client_ip)
    track_request(client_ip, context.path, context.params)

    detection_summary = analyze_request_context(context)
    detection_summary["decision_source"] = "rules_only"
    detection_summary, llm_review = await apply_llm_policy(context, detection_summary)

    behavior_findings = []
    for detector_name in ("behavioral", "bruteforce", "auth_abuse", "bola_idor"):
        behavior_findings.extend(
            detection_summary["detectors"].get(detector_name, {}).get("findings", [])
        )

    behavior_flags = []
    for finding in behavior_findings:
        behavior_flags.extend(finding.get("metadata", {}).get("flags", []))

    behavior_reason = get_behavior_reason(behavior_flags)
    sensitive_path = get_sensitive_path(behavior_flags)

    fingerprint = _legacy_detector_summary(detection_summary, "fingerprint", "tooling")
    global_analysis = _legacy_detector_summary(
        detection_summary, "payload_rules", "payload"
    )

    return {
        "parsed_request": parsed_request,
        "client_ip": client_ip,
        "context": context,
        "fingerprint": fingerprint,
        "behavior": {
            "score": sum(item["score"] for item in behavior_findings),
            "flags": behavior_flags,
            "stats": {},
            "action": "ALLOW"
            if not behavior_findings
            else max(
                [item["recommended_action"] for item in behavior_findings],
                key=lambda value: {"ALLOW": 0, "SUSPICIOUS": 1, "BLOCK": 2}[value],
            ),
            "findings": behavior_findings,
        },
        "behavior_reason": behavior_reason,
        "sensitive_path": sensitive_path,
        "param_results": [],
        "global_analysis": global_analysis,
        "combined": detection_summary,
        "detection_summary": detection_summary,
        "llm_review": llm_review,
        "runtime_status": get_runtime_status(),
    }


def log_detection_layers(data: dict):
    client_ip = data["client_ip"]
    parsed_request = data["parsed_request"]
    combined = data["combined"]
    llm_review = data.get("llm_review", {})
    events: list[dict] = []

    for finding in combined.get("findings", []):
        events.append(
            {
                "ip": client_ip,
                "type": "detector_finding",
                "path": parsed_request["path"],
                "reason": finding["explanation"],
                "score": finding["score"],
                "message": (
                    f"{finding['detector_name']} triggered "
                    f"({finding['category']}, {finding['severity']}, "
                    f"recommended={finding['recommended_action']}, "
                    f"enforced={finding.get('enforcement_action', finding['recommended_action'])})"
                ),
                "detector_name": finding["detector_name"],
                "category": finding["category"],
                "severity": finding["severity"],
                "confidence": finding["confidence"],
                "evidence_count": len(finding.get("matched_evidence", [])),
                "evidence_redacted": True,
                "recommended_action": finding["recommended_action"],
                "enforcement_mode": finding.get("enforcement_mode", "enforce"),
                "enforcement_action": finding.get("enforcement_action", finding["recommended_action"]),
            }
        )

    if combined["action"] in {"SUSPICIOUS", "BLOCK", "MONITOR"}:
        events.append(
            {
                "ip": client_ip,
                "type": "detection_summary",
                "path": parsed_request["path"],
                "score": combined["score"],
                "message": combined["summary"],
                "reason": ", ".join(combined.get("triggered_detectors", [])),
                "action": combined["action"],
                "confidence": combined["confidence"],
                "category_scores": combined["category_scores"],
                "triggered_detectors": combined["triggered_detectors"],
                "decision_source": combined.get("decision_source", "rules_only"),
            }
        )

    if llm_review.get("reviewed") or llm_review.get("status") not in {"disabled", ""}:
        events.append(
            {
                "ip": client_ip,
                "type": "llm_decision",
                "path": parsed_request["path"],
                "reason": llm_review.get("reason") or llm_review.get("decision_source"),
                "score": 1 if llm_review.get("enforced") else 0,
                "message": "LLM review completed for request.",
                "mode": llm_review.get("mode"),
                "status": llm_review.get("status"),
                "eligible": llm_review.get("eligible"),
                "enforced": llm_review.get("enforced"),
                "decision_source": llm_review.get("decision_source"),
                "decision": llm_review.get("decision"),
                "corroborating_signals": llm_review.get("corroborating_signals"),
                "raw_response_redacted": True,
                "raw_response_length": len(llm_review.get("raw_response") or ""),
            }
        )

    if llm_review.get("enforced"):
        events.append(
            {
                "ip": client_ip,
                "type": "llm_enforcement",
                "path": parsed_request["path"],
                "reason": llm_review.get("decision_source"),
                "score": 1,
                "message": "Guarded LLM policy enforced a block.",
                "action": "llm_enforcement",
                "status": "success",
                "mode": llm_review.get("mode"),
                "decision_source": llm_review.get("decision_source"),
                "decision": llm_review.get("decision"),
                "corroborating_signals": llm_review.get("corroborating_signals"),
                "raw_response_redacted": True,
                "raw_response_length": len(llm_review.get("raw_response") or ""),
            }
        )

    log_events(events)
