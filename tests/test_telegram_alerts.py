import asyncio
import json

from starlette.requests import Request

from waf.api.admin import _apply_telegram_settings
from waf.config import settings
from waf.core.detectors.engine import analyze_request_context, build_request_context
from waf.core.llm_reports import build_alert_payload, generate_security_alert_report
from waf.core.telegram_alerts import determine_alert_event_type, maybe_send_security_alert
from waf.utils.logger import read_logs_by_type


def make_request(path: str = "/admin/settings/telegram"):
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": path,
            "headers": [],
            "client": ("127.0.0.1", 12345),
        }
    )


def _build_data(*, path: str, query: str, headers: dict | None = None, llm_review: dict | None = None):
    context = build_request_context(
        {
            "method": "GET",
            "path": path,
            "query": query,
            "headers": headers or {"user-agent": "Mozilla/5.0"},
            "body": b"",
        },
        "127.0.0.1",
    )
    summary = analyze_request_context(context)
    summary.setdefault("decision_source", "rules_only")
    return {
        "context": context,
        "combined": summary,
        "llm_review": llm_review or {"enforced": False, "mode": settings.LLM_DECISION_MODE},
    }


def test_apply_telegram_settings_masks_secret_and_audits(admin_credentials):
    before = len(read_logs_by_type("admin_audit", limit=500))
    result = _apply_telegram_settings(
        request=make_request(),
        admin={
            "username": admin_credentials["username"],
            "session_id": "test-session",
            "client_ip": "127.0.0.1",
        },
        enabled=True,
        chat_id="123456789",
        notify_on_blocked=True,
        notify_on_suspicious=False,
        notify_on_llm_gated_block=True,
        message_max_length=1400,
        bot_token="123456:super-secret-telegram-token",
    )

    assert result["telegram"]["bot_token_masked"] != "123456:super-secret-telegram-token"
    assert result["telegram"]["chat_id_masked"] != "123456789"

    audit_event = read_logs_by_type("admin_audit", limit=500)[before:][-1]
    details = audit_event["details"]
    assert audit_event["action"] == "update_telegram_settings"
    assert "super-secret-telegram-token" not in json.dumps(details)
    assert details["bot_token_masked"].startswith("1234")


def test_disabled_telegram_mode_skips_delivery():
    settings.TELEGRAM_ALERTS_ENABLED = False
    data = _build_data(path="/search", query="q=drop")
    result = asyncio.run(maybe_send_security_alert(data, request_id="req-1"))

    assert result["status"] == "skipped"


def test_event_to_alert_triggering_logic():
    settings.TELEGRAM_NOTIFY_ON_BLOCKED = True
    settings.TELEGRAM_NOTIFY_ON_SUSPICIOUS = True
    settings.TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK = True

    blocked = _build_data(path="/search", query="q=1 UNION SELECT 1,2")
    blocked["combined"]["action"] = "BLOCK"
    suspicious = _build_data(path="/search", query="q=drop")
    suspicious["combined"]["action"] = "SUSPICIOUS"
    llm_block = _build_data(
        path="/search",
        query="q=drop",
        llm_review={"enforced": True, "mode": "gated_block"},
    )
    llm_block["combined"]["action"] = "BLOCK"
    llm_block["combined"]["decision_source"] = "llm_gated_block"

    assert determine_alert_event_type(blocked) == "blocked"
    assert determine_alert_event_type(suspicious) == "suspicious"
    assert determine_alert_event_type(llm_block) == "llm_gated_block"


def test_llm_report_generation_flow_uses_structured_response(monkeypatch):
    async def fake_report(_payload):
        return {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "event_type": "blocked",
                                "likely_attack_category": "sql_injection",
                                "why_flagged": "Detector evidence shows direct SQLi syntax.",
                                "evidence_summary": "UNION SELECT in query string.",
                                "risk_level": "high",
                                "recommended_followup": "Keep source under review and inspect repeated attempts.",
                                "decision_source": "rules_only",
                                "operator_summary": "Blocked SQLi attempt against the search path.",
                            }
                        )
                    }
                }
            ]
        }

    monkeypatch.setattr("waf.core.llm_reports.request_deepseek_security_report", fake_report)
    settings.LLM_PROVIDER = "deepseek"
    settings.set_llm_api_key("deepseek-test-key")
    payload = build_alert_payload(
        _build_data(path="/search", query="q=1 UNION SELECT 1,2"),
        "req-2",
        "blocked",
    )
    report = asyncio.run(generate_security_alert_report(payload))

    assert report.report_source == "llm"
    assert report.likely_attack_category == "sql_injection"
    assert "Blocked SQLi attempt" in report.operator_summary


def test_graceful_telegram_failure_is_logged(monkeypatch):
    settings.TELEGRAM_ALERTS_ENABLED = True
    settings.set_telegram_bot_token("123456:bot-token")
    settings.set_telegram_settings(
        enabled=True,
        chat_id="123456789",
        notify_on_blocked=True,
        notify_on_suspicious=False,
        notify_on_llm_gated_block=True,
        message_max_length=1200,
    )

    async def fake_report(_payload):
        return type(
            "Report",
            (),
            {
                "event_type": "blocked",
                "likely_attack_category": "sql_injection",
                "why_flagged": "Blocked by SQLi detector.",
                "evidence_summary": "UNION SELECT",
                "risk_level": "high",
                "recommended_followup": "Review source and repeat attempts.",
                "decision_source": "rules_only",
                "operator_summary": "Blocked SQLi request.",
                "report_source": "llm",
            },
        )()

    async def fail_send(**_kwargs):
        raise RuntimeError("telegram down")

    monkeypatch.setattr("waf.core.telegram_alerts.generate_security_alert_report", fake_report)
    monkeypatch.setattr("waf.core.telegram_alerts.send_telegram_message", fail_send)

    result = asyncio.run(
        maybe_send_security_alert(
            _build_data(path="/search", query="q=1 UNION SELECT 1,2"),
            request_id="req-3",
        )
    )

    assert result["status"] == "failed"
    alert_event = read_logs_by_type("telegram_alert", limit=20)[-1]
    assert alert_event["status"] == "failed"
    assert alert_event["report_source"] == "llm"


def test_successful_alert_delivery_uses_llm_report(monkeypatch):
    settings.TELEGRAM_ALERTS_ENABLED = True
    settings.set_telegram_bot_token("123456:bot-token")
    settings.set_telegram_settings(
        enabled=True,
        chat_id="123456789",
        notify_on_blocked=True,
        notify_on_suspicious=False,
        notify_on_llm_gated_block=True,
        message_max_length=1200,
    )
    sent = {}

    async def fake_send(**kwargs):
        sent.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr("waf.core.telegram_alerts.send_telegram_message", fake_send)
    monkeypatch.setattr(
        "waf.core.telegram_alerts.generate_security_alert_report",
        lambda payload: asyncio.sleep(
            0,
            result=type(
                "Report",
                (),
                {
                    "event_type": payload["event_type"],
                    "likely_attack_category": "payload",
                    "why_flagged": "Detector matched SQLi syntax.",
                    "evidence_summary": "UNION SELECT found in q parameter.",
                    "risk_level": "high",
                    "recommended_followup": "Inspect the client and target endpoint.",
                    "decision_source": payload["decision"]["decision_source"],
                    "operator_summary": "Blocked SQLi-style request.",
                    "report_source": "llm",
                },
            )(),
        ),
    )

    result = asyncio.run(
        maybe_send_security_alert(
            _build_data(path="/search", query="q=1 UNION SELECT 1,2"),
            request_id="req-4",
        )
    )

    assert result["status"] == "sent"
    assert sent["chat_id"] == "123456789"
    assert "WAF Alert" in sent["text"]
    assert "Blocked SQLi-style request." in sent["text"]
