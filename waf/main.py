import asyncio
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse
from waf.api.admin_auth import admin_network_allowed, router as admin_auth_router
from waf.api.admin_pages import router as admin_pages_router
from waf.api.observability import public_router as observability_public_router
from waf.api.observability import router as observability_router
from waf.core.proxy import forward_request
from waf.core.rate_limiter import is_rate_limited
from waf.core.ban_manager import is_banned, ban_ip
from waf.core.background_tasks import drain_background_tasks, schedule_background_task
from waf.core.combined_guard import track_combined_block, should_ban
from waf.core.response_factory import generic_block_response, waf_error_response
from waf.core.helpers import filter_response_headers
from waf.core.db import init_db
from waf.core.admin_store import ensure_bootstrap_admin
from waf.core.request_pipeline import process_request_layers, log_detection_layers
from waf.core.runtime_status import get_runtime_status
from waf.core.telegram_alerts import maybe_send_security_alert
from waf.observability.metrics import metrics_registry
from waf.utils.logger import log_event
from waf.config import settings
from waf.api.admin import router as admin_router

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    ensure_bootstrap_admin()
    settings.load_persisted_settings()
    try:
        yield
    finally:
        await drain_background_tasks(timeout_seconds=2.0)


app = FastAPI(
    title="WAF System",
    version="4.2",
    docs_url="/docs" if settings.API_DOCS_ENABLED else None,
    redoc_url="/redoc" if settings.API_DOCS_ENABLED else None,
    openapi_url="/openapi.json" if settings.API_DOCS_ENABLED else None,
    lifespan=lifespan,
)
_ADMIN_ASSETS = Path(__file__).resolve().parent / "admin_ui" / "assets"


@app.middleware("http")
async def admin_network_guard(request: Request, call_next):
    if request.url.path == "/admin" or request.url.path.startswith("/admin/"):
        if not admin_network_allowed(request):
            return Response(
                "Not Found",
                status_code=404,
                headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"},
            )
    return await call_next(request)


@app.middleware("http")
async def request_size_guard(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            declared_length = int(content_length)
            if declared_length < 0:
                return Response("Invalid Content-Length", status_code=400)
            if declared_length > settings.MAX_BODY_BYTES:
                return Response("Request body too large", status_code=413, headers={"X-WAF-Error": "request_too_large"})
        except ValueError:
            return Response("Invalid Content-Length", status_code=400)

    # Content-Length is optional for HTTP/1.1 chunked requests. Buffer only up
    # to MAX_BODY_BYTES + 1 so a client cannot bypass the limit or force an
    # unbounded allocation before the WAF pipeline sees the request.
    if not content_length or int(content_length) <= settings.MAX_BODY_BYTES:
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > settings.MAX_BODY_BYTES:
                return Response("Request body too large", status_code=413, headers={"X-WAF-Error": "request_too_large"})
            if chunk:
                chunks.append(chunk)
        request._body = b"".join(chunks)

    return await call_next(request)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'",
    )
    if request.url.path == "/admin" or request.url.path.startswith("/admin/"):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.get("/admin/assets/{asset_name}", include_in_schema=False)
def admin_asset(asset_name: str):
    asset_path = (_ADMIN_ASSETS / asset_name).resolve()
    if asset_path.parent != _ADMIN_ASSETS.resolve() or not asset_path.is_file():
        return Response(status_code=404)
    return FileResponse(asset_path)


app.include_router(admin_auth_router)
app.include_router(admin_pages_router)
app.include_router(admin_router)
app.include_router(observability_router)
app.include_router(observability_public_router)


@app.get("/health")
async def health():
    runtime = get_runtime_status()
    return {"status": "degraded" if runtime["degraded"] else "ok", **runtime}


@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
)
async def waf_entry(request: Request, path: str):
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    started_at = time.perf_counter()
    try:
        is_admin = request.url.path.startswith("/admin")
        if is_admin:
            return Response("Admin route not handled here", status_code=404)

        data = await process_request_layers(request)

        parsed_request = data["parsed_request"]
        client_ip = data["client_ip"]
        combined = data["combined"]
        degraded = data.get("runtime_status", {}).get("degraded", False)
        metrics_registry.record_runtime_status(data.get("runtime_status", {}))
        metrics_registry.record_detector_findings(combined.get("findings", []))

        if is_banned(client_ip):
            log_event(
                {
                    "ip": client_ip,
                    "type": "ban_block",
                    "message": "blocked بسبب ban",
                    "path": parsed_request["path"],
                    "request_id": request_id,
                }
            )
            metrics_registry.record_request(
                outcome="blocked",
                path=parsed_request["path"],
                method=parsed_request["method"],
                status_code=403,
                latency_ms=(time.perf_counter() - started_at) * 1000,
                degraded=degraded,
                decision_source="ip_ban",
            )
            return generic_block_response(
                request=request,
                request_id=request_id,
                reason_code="ip_banned",
                degraded=degraded,
            )

        if is_rate_limited(client_ip):
            ban_ip(client_ip, settings.BAN_TIME)
            log_event(
                {
                    "ip": client_ip,
                    "type": "ban",
                    "message": "rate limit exceeded",
                    "path": parsed_request["path"],
                    "request_id": request_id,
                }
            )
            metrics_registry.record_request(
                outcome="blocked",
                path=parsed_request["path"],
                method=parsed_request["method"],
                status_code=403,
                latency_ms=(time.perf_counter() - started_at) * 1000,
                degraded=degraded,
                decision_source="rate_limit",
            )
            return generic_block_response(
                request=request,
                request_id=request_id,
                reason_code="rate_limit",
                degraded=degraded,
            )

        log_detection_layers(data)

        if combined["action"] == "BLOCK":
            track_combined_block(client_ip)

            if should_ban(client_ip) and not is_banned(client_ip):
                ban_ip(client_ip, settings.BAN_TIME)
                log_event(
                    {
                        "ip": client_ip,
                        "type": "combined_ban",
                        "path": parsed_request["path"],
                        "score": combined["score"],
                        "reasons": combined["reasons"],
                        "message": "IP banned بسبب تكرار combined_block خلال النافذة الزمنية",
                        "request_id": request_id,
                    }
                )

            metrics_registry.record_request(
                outcome="blocked",
                path=parsed_request["path"],
                method=parsed_request["method"],
                status_code=403,
                latency_ms=(time.perf_counter() - started_at) * 1000,
                degraded=degraded,
                decision_source=combined.get("decision_source", "rules_only"),
            )
            schedule_background_task(
                maybe_send_security_alert,
                data,
                request_id=request_id,
                task_name="telegram-security-alert-blocked",
            )
            return generic_block_response(
                request=request,
                request_id=request_id,
                reason_code="security_policy",
                degraded=degraded,
            )

        backend_response = await forward_request(parsed_request)

        # نحفظ Set-Cookie المتعدّدة (PHPSESSID + security ...) لأنّ dict() يطويها إلى رأس واحد
        excluded = {"content-encoding", "transfer-encoding", "connection", "content-length"}
        plain_headers: dict[str, str] = {}
        set_cookie_values: list[str] = []
        for k, v in backend_response.headers.multi_items():
            kl = k.lower()
            if kl in excluded:
                continue
            if kl == "set-cookie":
                set_cookie_values.append(v)
            else:
                plain_headers[k] = v

        plain_headers["X-Request-ID"] = request_id
        if degraded:
            plain_headers["X-WAF-Degraded"] = "true"

        metrics_registry.record_request(
            outcome="suspicious" if combined["action"] == "SUSPICIOUS" else "allowed",
            path=parsed_request["path"],
            method=parsed_request["method"],
            status_code=backend_response.status_code,
            latency_ms=(time.perf_counter() - started_at) * 1000,
            degraded=degraded,
            decision_source=combined.get("decision_source", "rules_only"),
        )
        if combined["action"] == "SUSPICIOUS":
            schedule_background_task(
                maybe_send_security_alert,
                data,
                request_id=request_id,
                task_name="telegram-security-alert-suspicious",
            )

        response = Response(
            content=backend_response.content,
            status_code=backend_response.status_code,
            headers=plain_headers,
        )
        # نُلحق Set-Cookie كرؤوس خام منفصلة لضمان عدم دمجها
        for cookie_value in set_cookie_values:
            response.raw_headers.append((b"set-cookie", cookie_value.encode("latin-1")))
        return response

    except Exception as e:
        log_event(
            {
                "type": "waf_error",
                "path": request.url.path,
                "message": "Unhandled WAF exception",
                "reason": type(e).__name__,
                "request_id": request_id,
            }
        )
        metrics_registry.record_error(type(e).__name__)
        metrics_registry.record_request(
            outcome="error",
            path=request.url.path,
            method=request.method,
            status_code=502,
            latency_ms=(time.perf_counter() - started_at) * 1000,
            degraded=get_runtime_status()["degraded"],
        )
        return waf_error_response(
            request=request,
            status_code=502,
            request_id=request_id,
            degraded=get_runtime_status()["degraded"],
        )
