import httpx

from waf.config import settings


_HOP_BY_HOP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
}
_SENSITIVE_CLIENT_HEADERS = {
    "authorization",
    "cookie",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-proto",
    "x-real-ip",
    "forwarded",
    "via",
}


async def forward_request(parsed_request):
    headers = {
        str(name).lower(): value
        for name, value in dict(parsed_request["headers"]).items()
    }
    blocked_headers = set(_HOP_BY_HOP_HEADERS)
    if not settings.FORWARD_SENSITIVE_HEADERS:
        blocked_headers.update(_SENSITIVE_CLIENT_HEADERS)
    for header_name in blocked_headers:
        headers.pop(header_name, None)

    # follow_redirects=False ضروري حتى يصل 3xx + Set-Cookie إلى المتصفح
    # (إذا تبعنا التحويل داخلياً سنبتلع كوكي الجلسة)
    timeout = httpx.Timeout(
        timeout=max(0.1, float(settings.PROXY_TIMEOUT_SECONDS)),
        connect=max(0.1, min(float(settings.PROXY_TIMEOUT_SECONDS), 5.0)),
    )
    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout,
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
    ) as client:
        url = f"{settings.TARGET_URL}{parsed_request['path']}"

        if parsed_request["query"]:
            url += f"?{parsed_request['query']}"

        response = await client.request(
            method=parsed_request["method"],
            url=url,
            headers=headers,
            content=parsed_request["body"],
        )

    return response
