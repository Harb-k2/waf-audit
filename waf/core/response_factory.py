from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse, Response


def _wants_json(request: Request | None) -> bool:
    if request is None:
        return True

    accept = request.headers.get("accept", "")
    return "application/json" in accept or "*/*" in accept or not accept


def generic_block_response(
    *,
    request: Request | None = None,
    status_code: int = 403,
    request_id: str | None = None,
    reason_code: str = "security_policy",
    degraded: bool = False,
) -> Response:
    payload = {
        "status": "blocked",
        "request_id": request_id,
        "reason_code": reason_code,
        "message": "The request was blocked by the WAF security policy.",
        "degraded_mode": degraded,
    }
    headers = {
        "X-WAF-Action": "BLOCK",
        "X-WAF-Reason-Code": reason_code,
    }
    if request_id:
        headers["X-Request-ID"] = request_id
    if degraded:
        headers["X-WAF-Degraded"] = "true"

    if _wants_json(request):
        return JSONResponse(content=payload, status_code=status_code, headers=headers)

    html = f"""
    <html>
        <head>
            <title>Access Denied</title>
        </head>
        <body>
            <h1>Access Denied</h1>
            <p>The request was blocked by the WAF security policy.</p>
            <p>Request ID: {request_id or 'unavailable'}</p>
        </body>
    </html>
    """
    return Response(
        content=html,
        status_code=status_code,
        media_type="text/html; charset=utf-8",
        headers=headers,
    )


def waf_error_response(
    *,
    request: Request | None = None,
    status_code: int = 502,
    request_id: str | None = None,
    degraded: bool = False,
) -> Response:
    payload = {
        "status": "error",
        "request_id": request_id,
        "message": "The WAF could not process the request safely.",
        "degraded_mode": degraded,
    }
    headers = {}
    if request_id:
        headers["X-Request-ID"] = request_id
    if degraded:
        headers["X-WAF-Degraded"] = "true"

    if _wants_json(request):
        return JSONResponse(content=payload, status_code=status_code, headers=headers)

    return Response(
        content="WAF processing error",
        status_code=status_code,
        media_type="text/plain; charset=utf-8",
        headers=headers,
    )
