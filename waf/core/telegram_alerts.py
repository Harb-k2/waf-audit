from __future__ import annotations

from waf.config import settings
from waf.core.llm_reports import (
    build_alert_payload,
    format_telegram_report,
    generate_security_alert_report,
)
from waf.core.telegram_client import send_telegram_message
from waf.utils.logger import log_event


def determine_alert_event_type(data: dict) -> str | None:
    summary = data.get("combined", {})
    llm_review = data.get("llm_review", {})

    if llm_review.get("enforced"):
        if settings.TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK:
            return "llm_gated_block"
        return None

    if summary.get("action") == "BLOCK":
        return "blocked" if settings.TELEGRAM_NOTIFY_ON_BLOCKED else None

    if summary.get("action") == "SUSPICIOUS":
        return "suspicious" if settings.TELEGRAM_NOTIFY_ON_SUSPICIOUS else None

    return None


async def maybe_send_security_alert(data: dict, *, request_id: str) -> dict:
    event_type = determine_alert_event_type(data)
    if not event_type:
        return {"status": "skipped", "reason": "event_not_configured_for_alerting"}

    if not settings.telegram_alerting_enabled():
        return {"status": "skipped", "reason": "telegram_alerting_disabled_or_unconfigured"}

    context = data["context"]
    payload = build_alert_payload(data, request_id, event_type)
    report = await generate_security_alert_report(payload)
    message = format_telegram_report(
        report,
        path=context.path,
        method=context.method,
        client_ip=context.client_ip,
        request_id=request_id,
        max_length=settings.TELEGRAM_MESSAGE_MAX_LENGTH,
    )

    try:
        await send_telegram_message(
            bot_token=settings.TELEGRAM_BOT_TOKEN,
            chat_id=settings.TELEGRAM_CHAT_ID,
            text=message,
        )
    except Exception as exc:
        log_event(
            {
                "ip": context.client_ip,
                "type": "telegram_alert",
                "path": context.path,
                "reason": type(exc).__name__,
                "score": 0,
                "message": "Telegram alert delivery failed.",
                "status": "failed",
                "event_type": event_type,
                "report_source": report.report_source,
                "delivery_target": settings.masked_telegram_chat_id(),
            }
        )
        return {"status": "failed", "reason": type(exc).__name__, "report_source": report.report_source}

    log_event(
        {
            "ip": context.client_ip,
            "type": "telegram_alert",
            "path": context.path,
            "reason": event_type,
            "score": 1,
            "message": "Telegram alert delivered.",
            "status": "sent",
            "event_type": event_type,
            "report_source": report.report_source,
            "delivery_target": settings.masked_telegram_chat_id(),
            "decision_source": data.get("combined", {}).get("decision_source", "rules_only"),
        }
    )
    return {"status": "sent", "event_type": event_type, "report_source": report.report_source}
