from __future__ import annotations

import json

import httpx

from waf.config import settings


def _decision_messages(payload: dict) -> list[dict]:
    return [
        {
            "role": "system",
            "content": (
                "You are assisting a local experimental WAF. "
                "Return only one JSON object with these keys: "
                "action, confidence, attack_type, explanation, recommended_followup, evidence_summary. "
                "Allowed action values: allow, suspicious, block. "
                "Confidence must be a number between 0 and 1."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(payload, ensure_ascii=False),
        },
    ]


async def request_deepseek_chat(*, messages: list[dict], timeout_seconds: float | None = None) -> dict:
    response_payload = {
        "model": settings.LLM_MODEL_NAME,
        "messages": messages,
        "temperature": 0.0,
    }

    async with httpx.AsyncClient(
        timeout=timeout_seconds or settings.LLM_TIMEOUT_SECONDS
    ) as client:
        response = await client.post(
            settings.DEEPSEEK_API_URL,
            headers={
                "Authorization": f"Bearer {settings.DEEPSEEK_API_KEY}",
                "Content-Type": "application/json",
            },
            json=response_payload,
        )
        response.raise_for_status()
        return response.json()


async def request_deepseek_decision(payload: dict) -> dict:
    return await request_deepseek_chat(messages=_decision_messages(payload))


async def request_deepseek_security_report(payload: dict) -> dict:
    messages = [
        {
            "role": "system",
            "content": (
                "You are assisting a local experimental WAF operator. "
                "Return only one JSON object with these keys: "
                "event_type, likely_attack_category, why_flagged, evidence_summary, "
                "risk_level, recommended_followup, decision_source, operator_summary. "
                "Keep operator_summary concise and suitable for Telegram. "
                "Use risk_level values low, medium, or high."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(payload, ensure_ascii=False),
        },
    ]
    return await request_deepseek_chat(messages=messages)
