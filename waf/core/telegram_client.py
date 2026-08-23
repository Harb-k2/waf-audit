from __future__ import annotations

import httpx


async def send_telegram_message(*, bot_token: str, chat_id: str, text: str, timeout_seconds: float = 4.0) -> dict:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        response = await client.post(
            url,
            json={
                "chat_id": chat_id,
                "text": text,
                "disable_web_page_preview": True,
            },
        )
        response.raise_for_status()
        return response.json()
