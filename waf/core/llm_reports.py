from __future__ import annotations

import json
import re
from dataclasses import dataclass

from waf.config import settings
from waf.core.deepseek_client import request_deepseek_security_report
from waf.core.ollama_client import ollama_client


TOKEN_PATTERNS = [
    re.compile(r"(bearer\s+)[a-z0-9._\-]+", re.I),
    re.compile(r"(bot\d+:)[A-Za-z0-9_\-]+"),
    re.compile(r"([?&](?:password|passwd|token|api[_-]?key|authorization)=)[^&\s]+", re.I),
    re.compile(r"(\b(?:password|passwd|token|api[_-]?key|authorization)\s*[:=]\s*)[^\s,;&]+", re.I),
]


@dataclass(slots=True)
class SecurityAlertReport:
    event_type: str
    likely_attack_category: str
    why_flagged: str
    evidence_summary: str
    risk_level: str
    recommended_followup: str
    decision_source: str
    operator_summary: str
    report_source: str = "llm"


def _extract_json_object(raw_text: str) -> str | None:
    text = raw_text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if "\n" in text:
            text = text.split("\n", 1)[1]
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    return text[start : end + 1]


def _parse_choice_content(response_data: dict) -> str:
    return (
        response_data.get("choices", [{}])[0]
        .get("message", {})
        .get("content", "")
        .strip()
    )


def redact_text(value: str, limit: int = 400) -> str:
    text = (value or "").strip()
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub(r"\1[redacted]", text)
    text = re.sub(r"\b\d{12,}\b", "[redacted]", text)
    text = re.sub(r"\s+", " ", text)
    return text[:limit]


def redact_mapping(source: dict[str, str], allowed_keys: set[str]) -> dict[str, str]:
    return {
        key: redact_text(value, limit=180)
        for key, value in source.items()
        if key.lower() in allowed_keys and value
    }


def _primary_category(summary: dict) -> str:
    scores = summary.get("category_scores", {})
    if not scores:
        return "unknown"
    return max(scores.items(), key=lambda item: item[1])[0]


def build_alert_payload(data: dict, request_id: str, event_type: str) -> dict:
    context = data["context"]
    summary = data["combined"]
    llm_review = data.get("llm_review", {})
    findings = summary.get("findings", [])[:4]

    return {
        "request_id": request_id,
        "event_type": event_type,
        "request": {
            "method": context.method,
            "path": redact_text(context.path, limit=180),
            "query_redacted": bool(context.query),
            "content_type": redact_text(context.content_type, limit=80),
        },
        "decision": {
            "action": summary.get("action"),
            "score": summary.get("score"),
            "confidence": summary.get("confidence"),
            "decision_source": summary.get("decision_source", "rules_only"),
            "triggered_detectors": summary.get("triggered_detectors", [])[:6],
            "attack_category": _primary_category(summary),
        },
        "findings": [
            {
                "detector_name": item.get("detector_name"),
                "category": item.get("category"),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "evidence": [
                    redact_text(str(evidence), limit=120)
                    for evidence in item.get("matched_evidence", [])[:3]
                ],
                "explanation": redact_text(item.get("explanation", ""), limit=180),
            }
            for item in findings
        ],
        "llm_review": {
            "mode": llm_review.get("mode"),
            "status": llm_review.get("status"),
            "enforced": llm_review.get("enforced"),
            "decision_source": llm_review.get("decision_source"),
            "decision": {
                "action": (llm_review.get("decision") or {}).get("action"),
                "attack_type": (llm_review.get("decision") or {}).get("attack_type"),
                "explanation": redact_text(
                    (llm_review.get("decision") or {}).get("explanation", ""), limit=180
                ),
                "evidence_summary": redact_text(
                    (llm_review.get("decision") or {}).get("evidence_summary", ""),
                    limit=180,
                ),
            },
        },
    }


def parse_security_report(raw_text: str) -> SecurityAlertReport | None:
    candidate = _extract_json_object(raw_text)
    if not candidate:
        return None

    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        return None

    required = {
        "event_type",
        "likely_attack_category",
        "why_flagged",
        "evidence_summary",
        "risk_level",
        "recommended_followup",
        "decision_source",
        "operator_summary",
    }
    if not required.issubset(data):
        return None

    risk_level = str(data["risk_level"]).strip().lower()
    if risk_level not in {"low", "medium", "high"}:
        return None

    values = {
        key: str(data[key]).strip()
        for key in required
    }
    if not all(values.values()):
        return None

    return SecurityAlertReport(
        event_type=values["event_type"],
        likely_attack_category=values["likely_attack_category"],
        why_flagged=values["why_flagged"],
        evidence_summary=values["evidence_summary"],
        risk_level=risk_level,
        recommended_followup=values["recommended_followup"],
        decision_source=values["decision_source"],
        operator_summary=values["operator_summary"],
    )


def build_fallback_report(payload: dict) -> SecurityAlertReport:
    findings = payload.get("findings", [])
    top_finding = findings[0] if findings else {}
    decision = payload.get("decision", {})
    event_type = payload.get("event_type", "security_event")
    category = decision.get("attack_category", "unknown")
    source = decision.get("decision_source", "rules_only")
    explanation = top_finding.get("explanation") or "The WAF flagged the request based on detector findings."
    evidence_items = top_finding.get("evidence") or []
    evidence_summary = ", ".join(evidence_items[:2]) or "Structured detector evidence matched the request."
    risk_level = "high" if decision.get("action") == "BLOCK" else "medium"
    return SecurityAlertReport(
        event_type=event_type,
        likely_attack_category=category,
        why_flagged=explanation,
        evidence_summary=evidence_summary,
        risk_level=risk_level,
        recommended_followup="Review the source client, affected path, and repeated attempts before changing policy.",
        decision_source=source,
        operator_summary=f"{event_type} on {payload.get('request', {}).get('path', '')} classified as {category}.",
        report_source="fallback",
    )


_REPORT_SYSTEM_PROMPT = (
    "You are assisting a local experimental WAF operator. "
    "Return only one JSON object with these keys: "
    "event_type, likely_attack_category, why_flagged, evidence_summary, "
    "risk_level, recommended_followup, decision_source, operator_summary. "
    "Keep operator_summary concise and suitable for Telegram. "
    "Use risk_level values low, medium, or high."
)


async def _request_security_report_via_ollama(payload: dict) -> dict | None:
    messages = [
        {"role": "system", "content": _REPORT_SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
    ]
    raw_text = await ollama_client.chat_completion(messages, temperature=0.0)
    if not raw_text:
        return None
    return {"choices": [{"message": {"content": raw_text}}]}


async def generate_security_alert_report(payload: dict) -> SecurityAlertReport:
    provider = (settings.LLM_PROVIDER or "ollama").lower()

    try:
        if provider == "ollama":
            raw_response = await _request_security_report_via_ollama(payload)
        else:
            if not settings.DEEPSEEK_API_KEY:
                return build_fallback_report(payload)
            raw_response = await request_deepseek_security_report(payload)
    except Exception:
        return build_fallback_report(payload)

    if not raw_response:
        return build_fallback_report(payload)

    report = parse_security_report(_parse_choice_content(raw_response))
    if report:
        report.report_source = "llm"
        return report
    return build_fallback_report(payload)


def format_telegram_report(
    report: SecurityAlertReport,
    *,
    path: str,
    method: str,
    client_ip: str,
    request_id: str,
    max_length: int,
) -> str:
    message = (
        f"WAF Alert\n"
        f"Event: {report.event_type}\n"
        f"Path: {method} {path}\n"

        f"Category: {report.likely_attack_category}\n"
        f"Risk: {report.risk_level}\n"
        f"Decision: {report.decision_source}\n"
        f"Why: {report.why_flagged}\n"
        f"Evidence: {report.evidence_summary}\n"
        f"Follow-up: {report.recommended_followup}\n"
        f"Summary: {report.operator_summary}\n"
        f"Request ID: {request_id}"
    )
    return message[:max_length]
