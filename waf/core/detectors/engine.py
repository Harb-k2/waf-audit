from __future__ import annotations

from collections import defaultdict
from typing import Any

from waf.config import settings
from waf.core.detectors.api_misuse import APIMisuseDetector
from waf.core.detectors.auth_abuse import AuthAbuseDetector
from waf.core.detectors.base import (
    ACTION_ORDER,
    BaseDetector,
    RequestContext,
    build_context_from_parsed_request,
    max_action,
    max_severity,
)
from waf.core.detectors.behavioral import BehavioralDetector
from waf.core.detectors.bola_idor import BOLAIDORDetector
from waf.core.detectors.bruteforce import BruteForceDetector
from waf.core.detectors.file_upload_abuse import FileUploadAbuseDetector
from waf.core.detectors.fingerprint import FingerprintDetector
from waf.core.detectors.jwt_header_abuse import JWTHeaderAbuseDetector
from waf.core.detectors.payload_rules import PayloadRulesDetector
from waf.core.detectors.prompt_injection import PromptInjectionDetector
from waf.core.detectors.ssrf import SSRFDetector
from waf.core.policy_engine import apply_policy
from waf.core.detectors.webshell import WebshellDetector


def build_request_context(parsed_request: dict[str, Any], client_ip: str) -> RequestContext:
    return build_context_from_parsed_request(parsed_request, client_ip)


def get_default_detectors() -> list[BaseDetector]:
    return [
        FingerprintDetector(),
        PayloadRulesDetector(),
        BehavioralDetector(),
        BruteForceDetector(),
        SSRFDetector(),
        FileUploadAbuseDetector(),
        AuthAbuseDetector(),
        APIMisuseDetector(),
        JWTHeaderAbuseDetector(),
        BOLAIDORDetector(),
        WebshellDetector(),
        PromptInjectionDetector(),
    ]


def analyze_request_context(context: RequestContext) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    detector_summaries: dict[str, dict[str, Any]] = {}

    for detector in get_default_detectors():
        if not settings.is_detector_enabled(detector.name):
            detector_summaries[detector.name] = {
                "detector_name": detector.name,
                "triggered": False,
                "score": 0,
                "action": "ALLOW",
                "severity": "low",
                "findings": [],
                "enabled": False,
            }
            continue

        detector_findings = detector.detect(context)
        detector_mode = settings.get_detector_mode(detector.name)
        detector_findings = apply_policy(
            detector_findings,
            detector_name=detector.name,
            context=context,
            mode=detector_mode,
        )
        findings.extend(detector_findings)
        detector_summaries[detector.name] = summarize_detector_findings(
            detector.name, detector_findings, mode=detector_mode
        )

    return summarize_all_findings(findings, detector_summaries)


def _apply_enforcement_mode(findings: list[dict[str, Any]], mode: str) -> list[dict[str, Any]]:
    """Backward-compatible helper for callers that do not provide request context."""
    effective_mode = settings.normalize_detector_mode(mode)
    adjusted: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        item["enforcement_mode"] = effective_mode
        item["enforcement_action"] = (
            "MONITOR" if effective_mode == "monitor" else item.get("recommended_action", "SUSPICIOUS")
        )
        item.setdefault("policy_state", "monitor" if effective_mode == "monitor" else "enforce")
        adjusted.append(item)
    return adjusted


def _effective_action(finding: dict[str, Any]) -> str:
    return str(finding.get("enforcement_action") or finding.get("recommended_action") or "ALLOW")


def summarize_detector_findings(
    detector_name: str, findings: list[dict[str, Any]], mode: str | None = None
) -> dict[str, Any]:
    effective_mode = settings.normalize_detector_mode(mode or "enforce")
    if not findings:
        return {
            "detector_name": detector_name,
            "triggered": False,
            "score": 0,
            "action": "ALLOW",
            "severity": "low",
            "findings": [],
            "enabled": True,
            "mode": effective_mode,
        }

    enforce_actions = [_effective_action(item) for item in findings if _effective_action(item) != "MONITOR"]
    return {
        "detector_name": detector_name,
        "triggered": True,
        "score": sum(item["score"] for item in findings),
        "action": max_action(enforce_actions) if enforce_actions else "MONITOR",
        "severity": max_severity([item["severity"] for item in findings]),
        "findings": findings,
        "enabled": True,
        "mode": effective_mode,
    }


def summarize_all_findings(
    findings: list[dict[str, Any]], detector_summaries: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    if not findings:
        return {
            "action": "ALLOW",
            "score": 0,
            "confidence": 0.0,
            "summary": "No detectors triggered.",
            "findings": [],
            "detectors": detector_summaries,
            "category_scores": {},
            "triggered_detectors": [],
            "reasons": [],
        }

    category_scores: dict[str, int] = defaultdict(int)
    category_actions: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        category_scores[finding["category"]] += finding["score"]
        category_actions[finding["category"]].append(finding["recommended_action"])

    active_findings = [item for item in findings if _effective_action(item) != "MONITOR"]
    non_tooling = [item for item in findings if item["category"] != "tooling"]
    enforced_findings = [item for item in non_tooling if _effective_action(item) != "MONITOR"]
    high_confidence_blocks = [
        item
        for item in enforced_findings
        if _effective_action(item) == "BLOCK"
        and item["confidence"] >= 0.85
        and item["severity"] in {"high", "critical"}
    ]
    corroborating_categories = {
        item["category"]
        for item in enforced_findings
        if ACTION_ORDER.get(_effective_action(item), 0) >= 1
    }
    same_category_escalations = []
    for finding in non_tooling:
        if _effective_action(finding) != "BLOCK":
            continue

        supporting = [
            other
            for other in non_tooling
            if other is not finding
            and other["category"] == finding["category"]
            and other["detector_name"] != finding["detector_name"]
            and _effective_action(other) != "MONITOR"
            and ACTION_ORDER.get(_effective_action(other), 0) >= 1
        ]
        if supporting and category_scores[finding["category"]] >= 8:
            same_category_escalations.append(finding)

    if not active_findings:
        action = "MONITOR"
        summary = "Request matched monitor-mode detector evidence and was allowed without enforcement."
    elif not enforced_findings:
        action = "SUSPICIOUS"
        summary = "Request matched tooling evidence and remains suspicious without a blocking security signal."
    elif high_confidence_blocks:
        action = "BLOCK"
        summary = "Blocked due to high-confidence attack evidence from one or more strong detectors."
    elif same_category_escalations:
        action = "BLOCK"
        summary = "Blocked because multiple detectors corroborate abuse within the same security category."
    elif len(corroborating_categories) >= 2 and sum(item["score"] for item in enforced_findings) >= 9:
        action = "BLOCK"
        summary = "Blocked because multiple independent detector categories corroborate malicious activity."
    else:
        action = "SUSPICIOUS"
        summary = "Request is suspicious but evidence is not strong enough for a direct block."

    confidence = min(0.99, max(item["confidence"] for item in findings))
    reasons = [
        {
            "detector_name": item["detector_name"],
            "category": item["category"],
            "explanation": item["explanation"],
            "matched_evidence": item["matched_evidence"],
            "recommended_action": item["recommended_action"],
            "enforcement_mode": item.get("enforcement_mode", "enforce"),
            "enforcement_action": _effective_action(item),
        }
        for item in findings
    ]

    return {
        "action": action,
        "score": sum(item["score"] for item in findings),
        "confidence": round(confidence, 2),
        "summary": summary,
        "findings": findings,
        "detectors": detector_summaries,
        "category_scores": dict(category_scores),
        "triggered_detectors": sorted(
            detector_name for detector_name, summary_data in detector_summaries.items() if summary_data["triggered"]
        ),
        "reasons": reasons,
    }
