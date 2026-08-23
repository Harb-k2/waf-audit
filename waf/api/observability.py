from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from waf.api.admin_auth import (
    get_admin_session,
    redirect_to_login,
    require_admin_access,
    require_csrf,
    require_security_write,
)
from waf.core.admin_store import issue_csrf_token
from waf.config import settings
from waf.core.admin_audit import audit_from_request
from waf.observability.dashboard import render_dashboard_html
from waf.observability.metrics import metrics_registry
from waf.observability.prometheus import build_prometheus_text
from waf.observability.service import (
    build_chart_series,
    build_dashboard_summary,
    build_metrics_payload,
)

router = APIRouter(prefix="/admin", tags=["Observability"])
public_router = APIRouter(tags=["Observability"])


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    session = get_admin_session(request)
    if not session:
        return redirect_to_login(request.url.path)

    return HTMLResponse(
        render_dashboard_html(
            build_dashboard_summary(),
            build_chart_series(),
            current_user=session["sub"],
            csrf_token=issue_csrf_token(session["sid"]),
        )
    )


@router.get("/observability/summary", dependencies=[Depends(require_admin_access)])
def observability_summary():
    return {"status": "success", "data": build_dashboard_summary()}


@router.get("/observability/timeseries", dependencies=[Depends(require_admin_access)])
def observability_timeseries(limit: int = 60):
    return {"status": "success", "data": build_chart_series(limit=limit)}


@router.get("/observability/metrics", dependencies=[Depends(require_admin_access)])
def observability_metrics():
    return {"status": "success", "data": build_metrics_payload()}


@router.get(
    "/observability/prometheus",
    response_class=PlainTextResponse,
    dependencies=[Depends(require_admin_access)],
)
def observability_prometheus():
    return PlainTextResponse(
        build_prometheus_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@public_router.get("/metrics", response_class=PlainTextResponse)
def public_prometheus_metrics():
    if not settings.PROMETHEUS_METRICS_PUBLIC:
        return PlainTextResponse("metrics endpoint disabled\n", status_code=404)
    return PlainTextResponse(
        build_prometheus_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.post("/observability/reset-metrics")
def reset_observability_metrics(
    request: Request,
    admin: dict = Depends(require_security_write),
    _csrf: dict = Depends(require_csrf),
):
    metrics_registry.reset()
    audit_from_request(
        request,
        action="reset_metrics",
        success=True,
        admin=admin,
        message="Admin reset in-memory observability metrics.",
    )
    return {"status": "success", "message": "Observability metrics reset"}
