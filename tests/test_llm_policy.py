import asyncio
import json

from waf.config import settings
from waf.core.detectors.base import make_finding
from waf.core.detectors.engine import build_request_context
from waf.core.llm_policy import apply_llm_policy


def _mock_llm_response(action="block", confidence=0.97):
    return {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "action": action,
                            "confidence": confidence,
                            "attack_type": "sql_injection",
                            "explanation": "The payload looks like a likely SQL injection attempt.",
                            "recommended_followup": "Review the request and keep the client blocked if repeated.",
                            "evidence_summary": "Boolean-style SQL syntax plus prior detector suspicion.",
                        }
                    )
                }
            }
        ]
    }


def _suspicious_payload_context():
    parsed = {
        "method": "GET",
        "path": "/search",
        "query": "q=drop",
        "headers": {"user-agent": "Mozilla/5.0"},
        "body": b"",
    }
    return build_request_context(parsed, "127.0.0.1")


def _tooling_suspicious_context():
    parsed = {
        "method": "GET",
        "path": "/status",
        "query": "",
        "headers": {"user-agent": "curl/8.0.0"},
        "body": b"",
    }
    return build_request_context(parsed, "127.0.0.1")


def _suspicious_payload_summary():
    finding = make_finding(
        detector_name="payload_rules",
        category="payload",
        severity="medium",
        confidence=0.72,
        matched_evidence=["SQL_KEYWORDS"],
        explanation="Payload contains SQL-like syntax that should be reviewed.",
        recommended_action="SUSPICIOUS",
        score=3,
        metadata={"attack_type": "SQLi"},
    )
    return {
        "action": "SUSPICIOUS",
        "score": 3,
        "confidence": 0.72,
        "summary": "Request is suspicious but evidence is not strong enough for a direct block.",
        "findings": [finding],
        "detectors": {
            "payload_rules": {
                "detector_name": "payload_rules",
                "triggered": True,
                "score": 3,
                "action": "SUSPICIOUS",
                "severity": "medium",
                "findings": [finding],
                "enabled": True,
            }
        },
        "category_scores": {"payload": 3},
        "triggered_detectors": ["payload_rules"],
        "reasons": [
            {
                "detector_name": "payload_rules",
                "category": "payload",
                "explanation": finding["explanation"],
                "matched_evidence": finding["matched_evidence"],
                "recommended_action": "SUSPICIOUS",
            }
        ],
    }


def _tooling_suspicious_summary():
    finding = make_finding(
        detector_name="fingerprint",
        category="tooling",
        severity="medium",
        confidence=0.8,
        matched_evidence=["curl/8.0.0"],
        explanation="Request fingerprint resembles offensive or automation tooling.",
        recommended_action="SUSPICIOUS",
        score=4,
        metadata={"attack_type": "tooling"},
    )
    return {
        "action": "SUSPICIOUS",
        "score": 4,
        "confidence": 0.8,
        "summary": "Tooling indicators warrant review.",
        "findings": [finding],
        "detectors": {
            "fingerprint": {
                "detector_name": "fingerprint",
                "triggered": True,
                "score": 4,
                "action": "SUSPICIOUS",
                "severity": "medium",
                "findings": [finding],
                "enabled": True,
            }
        },
        "category_scores": {"tooling": 4},
        "triggered_detectors": ["fingerprint"],
        "reasons": [
            {
                "detector_name": "fingerprint",
                "category": "tooling",
                "explanation": finding["explanation"],
                "matched_evidence": finding["matched_evidence"],
                "recommended_action": "SUSPICIOUS",
            }
        ],
    }


def test_llm_advisory_mode_never_blocks(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="advisory",
        blocking_enabled=False,
        min_confidence=0.95,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result=_mock_llm_response()),
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert summary["action"] == "SUSPICIOUS"
    assert final_summary["action"] == "SUSPICIOUS"
    assert llm_review["status"] == "completed"
    assert llm_review["decision_source"] == "llm_advisory"
    assert llm_review["enforced"] is False


def test_llm_shadow_mode_logs_but_does_not_enforce(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="shadow",
        blocking_enabled=True,
        min_confidence=0.9,
        require_corroboration=False,
        min_corroborating_signals=0,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result=_mock_llm_response()),
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == "SUSPICIOUS"
    assert llm_review["decision_source"] == "llm_shadow"
    assert llm_review["enforced"] is False


def test_llm_gated_block_requires_guardrails_and_can_enforce(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="gated_block",
        blocking_enabled=True,
        min_confidence=0.9,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result=_mock_llm_response(confidence=0.98)),
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert summary["action"] == "SUSPICIOUS"
    assert final_summary["action"] == "BLOCK"
    assert llm_review["enforced"] is True
    assert llm_review["decision_source"] == "llm_gated_block"
    assert "llm_guard" in final_summary["triggered_detectors"]


def test_llm_invalid_output_fails_open(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="gated_block",
        blocking_enabled=True,
        min_confidence=0.9,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result={"choices": [{"message": {"content": "not valid"}}]}),
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == summary["action"]
    assert llm_review["status"] == "invalid"
    assert llm_review["enforced"] is False


def test_llm_timeout_or_failure_falls_back_to_rules(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="gated_block",
        blocking_enabled=True,
        min_confidence=0.9,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )

    async def fail(_payload):
        raise TimeoutError("deepseek timeout")

    monkeypatch.setattr("waf.core.llm_policy.request_deepseek_decision", fail)

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == summary["action"]
    assert llm_review["status"] == "failed"
    assert llm_review["reason"] == "TimeoutError"


def test_llm_confidence_threshold_prevents_enforcement(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="gated_block",
        blocking_enabled=True,
        min_confidence=0.99,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"payload"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result=_mock_llm_response(confidence=0.85)),
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == "SUSPICIOUS"
    assert llm_review["reason"] == "llm_confidence_below_threshold"


def test_llm_corroboration_requirement_prevents_free_blocking(monkeypatch):
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    settings.set_llm_settings(
        mode="gated_block",
        blocking_enabled=True,
        min_confidence=0.9,
        require_corroboration=True,
        min_corroborating_signals=1,
        eligible_event_types={"tooling"},
        model_name="deepseek-chat",
        timeout_seconds=2.0,
    )
    monkeypatch.setattr(
        "waf.core.llm_policy.request_deepseek_decision",
        lambda payload: asyncio.sleep(0, result=_mock_llm_response(confidence=0.98)),
    )

    context = _tooling_suspicious_context()
    summary = _tooling_suspicious_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == "SUSPICIOUS"
    assert llm_review["reason"] == "insufficient_detector_corroboration"
    assert llm_review["corroborating_signals"] == 0


def test_llm_api_key_is_masked_in_settings():
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-super-secret-key")
    masked = settings.get_llm_settings()["api_key_masked"]

    assert masked != "deepseek-super-secret-key"
    assert masked.startswith("deep")
    assert masked.endswith("-key")


def test_llm_ollama_provider_uses_chat_completion(monkeypatch):
    settings.set_llm_settings(
        mode="advisory",
        blocking_enabled=False,
        min_confidence=0.9,
        require_corroboration=False,
        min_corroborating_signals=0,
        eligible_event_types={"payload"},
        model_name="llama3:8b",
        timeout_seconds=2.0,
        provider="ollama",
    )

    async def fake_chat_completion(messages, temperature=0.0):
        assert messages
        assert temperature == 0.0
        return json.dumps(
            {
                "action": "suspicious",
                "confidence": 0.66,
                "attack_type": "sql_injection",
                "explanation": "Local model suggests keeping the request under review.",
                "recommended_followup": "Inspect repeated requests before changing policy.",
                "evidence_summary": "Payload detector signaled suspicious SQL-like syntax.",
            }
        )

    monkeypatch.setattr(
        "waf.core.llm_policy.ollama_client.chat_completion",
        fake_chat_completion,
    )

    context = _suspicious_payload_context()
    summary = _suspicious_payload_summary()
    final_summary, llm_review = asyncio.run(apply_llm_policy(context, summary))

    assert final_summary["action"] == "SUSPICIOUS"
    assert llm_review["status"] == "completed"
    assert llm_review["decision_source"] == "llm_advisory"
    assert llm_review["decision"]["action"] == "suspicious"
