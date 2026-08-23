from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from typing import Any

from waf.config import settings
from waf.core.deepseek_client import _decision_messages, request_deepseek_decision
from waf.core.ollama_client import ollama_client
from waf.core.detectors.base import make_finding
from waf.core.llm_reports import redact_mapping, redact_text


@dataclass(slots=True)
class LLMDecision:
    action: str
    confidence: float
    attack_type: str
    explanation: str
    recommended_followup: str
    evidence_summary: str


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


def parse_llm_decision(raw_text: str) -> LLMDecision | None:
    candidate = _extract_json_object(raw_text)
    if not candidate:
        return None

    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        return None

    # حقول جوهرية للقرار: action و confidence فقط.
    # باقي الحقول وصفية؛ نوفّر قيم افتراضية إن أغفلها الموديل (شائع مع الموديلات الصغيرة).
    if "action" not in data or "confidence" not in data:
        return None

    action = str(data["action"]).strip().lower()
    if action not in {"allow", "suspicious", "block"}:
        return None

    try:
        confidence = float(data["confidence"])
    except (TypeError, ValueError):
        return None
    if confidence < 0 or confidence > 1:
        return None

    attack_type = str(data.get("attack_type", "")).strip() or "unspecified"
    explanation = str(data.get("explanation", "")).strip() or "(no explanation provided)"
    recommended_followup = (
        str(data.get("recommended_followup", "")).strip()
        or "Review request manually before changing policy."
    )
    evidence_summary = (
        str(data.get("evidence_summary", "")).strip() or explanation
    )

    return LLMDecision(
        action=action,
        confidence=round(confidence, 2),
        attack_type=attack_type,
        explanation=explanation,
        recommended_followup=recommended_followup,
        evidence_summary=evidence_summary,
    )


def _eligible_event_tokens(summary: dict) -> set[str]:
    tokens = {summary.get("action", "").lower()}
    tokens.update(
        finding.get("category", "").lower()
        for finding in summary.get("findings", [])
        if finding.get("category")
    )
    tokens.update(
        finding.get("detector_name", "").lower()
        for finding in summary.get("findings", [])
        if finding.get("detector_name")
    )
    return {token for token in tokens if token}


def _count_corroborating_signals(summary: dict) -> int:
    supporting = {
        finding["detector_name"]
        for finding in summary.get("findings", [])
        if finding.get("detector_name")
        and finding.get("category") != "tooling"
        and finding.get("recommended_action") in {"SUSPICIOUS", "BLOCK"}
    }
    return len(supporting)


def _build_review_payload(context, summary: dict) -> dict:
    return {
        "method": context.method,
        "path": redact_text(context.path, limit=300),
        "query": redact_text(context.query, limit=240),
        "content_type": redact_text(context.content_type, limit=120),
        # لا يحتاج النموذج إلى عنوان العميل لاتخاذ قرار الكشف؛ حذفه يقلل PII.
        "headers": redact_mapping(
            context.headers,
            {"user-agent", "content-type"},
        ),
        "body_preview": redact_text(context.body_text, limit=600),
        "detector_summary": {
            "action": summary.get("action"),
            "confidence": summary.get("confidence"),
            "score": summary.get("score"),
            "triggered_detectors": summary.get("triggered_detectors", []),
            "category_scores": summary.get("category_scores", {}),
            "findings": [
                {
                    "detector_name": item.get("detector_name"),
                    "category": item.get("category"),
                    "severity": item.get("severity"),
                    "confidence": item.get("confidence"),
                    "matched_evidence": [
                        redact_text(str(evidence), limit=160)
                        for evidence in item.get("matched_evidence", [])[:6]
                    ],
                    "explanation": redact_text(item.get("explanation", ""), limit=240),
                    "recommended_action": item.get("recommended_action"),
                }
                for item in summary.get("findings", [])
            ],
        },
    }


def _build_llm_finding(decision: LLMDecision, enforced: bool) -> dict[str, Any]:
    return make_finding(
        detector_name="llm_guard",
        category="llm",
        severity="high" if decision.action == "block" else "medium",
        confidence=decision.confidence,
        matched_evidence=[decision.attack_type, decision.evidence_summary],
        explanation=decision.explanation,
        recommended_action="BLOCK" if enforced else "SUSPICIOUS",
        score=3 if enforced else 1,
        metadata={
            "attack_type": decision.attack_type,
            "recommended_followup": decision.recommended_followup,
            "evidence_summary": decision.evidence_summary,
        },
    )


def _safe_llm_result(**kwargs) -> dict[str, Any]:
    base = {
        "reviewed": False,
        "mode": settings.LLM_DECISION_MODE,
        "status": "disabled",
        "eligible": False,
        "reason": "",
        "enforced": False,
        "decision_source": "rules_only",
        "decision": None,
        "raw_response": "",
        "corroborating_signals": 0,
    }
    base.update(kwargs)
    return base


async def apply_llm_policy(context, detection_summary: dict) -> tuple[dict, dict]:
    if not settings.llm_review_enabled():
        return detection_summary, _safe_llm_result(
            status="disabled",
            reason="llm_review_disabled_or_unconfigured",
        )

    findings = detection_summary.get("findings", [])
    enforcement_actions = {
        str(finding.get("enforcement_action") or finding.get("recommended_action") or "ALLOW")
        for finding in findings
    }
    if findings and enforcement_actions and enforcement_actions <= {"MONITOR"}:
        return detection_summary, _safe_llm_result(
            status="skipped",
            reason="monitor_mode_findings_are_not_eligible_for_enforcement",
            eligible=False,
        )

    event_tokens = _eligible_event_tokens(detection_summary)
    has_non_tooling_signal = any(
        finding.get("category") not in {"tooling", "llm"}
        and (finding.get("enforcement_action") or finding.get("recommended_action")) in {"SUSPICIOUS", "BLOCK"}
        for finding in findings
    )
    eligible_by_category = bool(event_tokens & settings.LLM_ELIGIBLE_EVENT_TYPES)
    if settings.LLM_STRICT_CATEGORIES:
        # وضع صارم: فقط الفئات الموجودة في LLM_ELIGIBLE_EVENT_TYPES تُرسَل للـ LLM
        eligible = eligible_by_category
    elif settings.LLM_DECISION_MODE == "gated_block":
        eligible = eligible_by_category or (
            detection_summary.get("action") == "SUSPICIOUS" and has_non_tooling_signal
        )
    else:
        eligible = detection_summary.get("action") == "SUSPICIOUS" or eligible_by_category
    if not eligible:
        return detection_summary, _safe_llm_result(
            status="skipped",
            reason="request_not_eligible_for_llm_review",
            eligible=False,
        )

    try:
        if settings.LLM_PROVIDER == "ollama":
            # نبني نفس الرسائل (system + user) المستخدمة مع DeepSeek لضمان توحيد الـschema
            payload = _build_review_payload(context, detection_summary)
            messages = _decision_messages(payload)
            raw_text = await ollama_client.chat_completion(messages, temperature=0.0)
            raw_response = (
                {"choices": [{"message": {"content": raw_text}}]} if raw_text else None
            )
        else:
            # Use DeepSeek API
            raw_response = await request_deepseek_decision(
                _build_review_payload(context, detection_summary)
            )
    except Exception as exc:
        return detection_summary, _safe_llm_result(
            reviewed=True,
            status="failed",
            eligible=True,
            reason=type(exc).__name__,
            decision_source="rules_only",
        )

    if not raw_response:
        return detection_summary, _safe_llm_result(
            reviewed=True,
            status="failed",
            eligible=True,
            reason="empty_llm_response",
            decision_source="rules_only",
        )

    raw_text = _parse_choice_content(raw_response)
    decision = parse_llm_decision(raw_text)
    if not decision:
        return detection_summary, _safe_llm_result(
            reviewed=True,
            status="invalid",
            eligible=True,
            reason="invalid_llm_output",
            raw_response=redact_text(raw_text, limit=1000),
            decision_source="rules_only",
        )

    result = _safe_llm_result(
        reviewed=True,
        status="completed",
        eligible=True,
        raw_response=redact_text(raw_text, limit=1000),
        decision={
            "action": decision.action,
            "confidence": decision.confidence,
            "attack_type": decision.attack_type,
            "explanation": decision.explanation,
            "recommended_followup": decision.recommended_followup,
            "evidence_summary": decision.evidence_summary,
        },
        decision_source=f"llm_{settings.LLM_DECISION_MODE}",
    )

    if settings.LLM_DECISION_MODE in {"advisory", "shadow"}:
        return detection_summary, result    #llm لا يغير القرار

    if not settings.LLM_BLOCKING_ENABLED:
        result["reason"] = "llm_blocking_disabled"
        return detection_summary, result # اذا كانت القيمة true يسمح بفرض الحظر (ضروري مع gated_block ) 
        # اذا كانت القيمة false	LLM يُحلل لكن لن يحظر أبداً حتى في gated_block

    if decision.action != "block":
        result["reason"] = "llm_did_not_recommend_block"
        return detection_summary, result # llm قرر عدم الحظر

    if decision.confidence < settings.LLM_MIN_CONFIDENCE:
        result["reason"] = "llm_confidence_below_threshold"
        return detection_summary, result

    corroborating_signals = _count_corroborating_signals(detection_summary)
    result["corroborating_signals"] = corroborating_signals
    if settings.LLM_REQUIRE_CORROBORATION and corroborating_signals < settings.LLM_MIN_CORROBORATING_SIGNALS:
        result["reason"] = "insufficient_detector_corroboration"
        return detection_summary, result

    final_summary = copy.deepcopy(detection_summary)
    llm_finding = _build_llm_finding(decision, enforced=True)
    final_summary.setdefault("findings", []).append(llm_finding)
    final_summary["action"] = "BLOCK"
    final_summary["confidence"] = max(
        final_summary.get("confidence", 0.0), decision.confidence
    )
    final_summary["score"] = final_summary.get("score", 0) + llm_finding["score"]
    final_summary["summary"] = (
        "Blocked by guarded LLM policy after detector review and corroboration."
    )
    final_summary.setdefault("triggered_detectors", []).append("llm_guard")
    final_summary["triggered_detectors"] = sorted(set(final_summary["triggered_detectors"]))
    final_summary.setdefault("reasons", []).append(
        {
            "detector_name": "llm_guard",
            "category": "llm",
            "explanation": decision.explanation,
            "matched_evidence": [decision.attack_type, decision.evidence_summary],
            "recommended_action": "BLOCK",
        }
    )
    final_summary.setdefault("detectors", {})["llm_guard"] = {
        "detector_name": "llm_guard",
        "triggered": True,
        "score": llm_finding["score"],
        "action": "BLOCK",
        "severity": llm_finding["severity"],
        "findings": [llm_finding],
        "enabled": True,
    }
    final_summary["decision_source"] = (
        "hybrid_decision"
        if detection_summary.get("action") == "BLOCK"
        else "llm_gated_block"
    )

    result["enforced"] = True
    result["decision_source"] = final_summary["decision_source"]
    result["reason"] = "llm_gated_block_enforced"
    return final_summary, result
