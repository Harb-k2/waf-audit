from __future__ import annotations

from waf.admin_ui.views import render_dashboard_page


def render_dashboard_html(summary: dict, charts: dict, current_user: str = "admin", csrf_token: str | None = None) -> str:
    return render_dashboard_page(
        {"summary": summary, "charts": charts},
        current_user=current_user,
        csrf_token=csrf_token,
    )
