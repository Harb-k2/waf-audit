from waf.admin_ui.views import _card, _render_layout
from waf.core.admin_store import has_permission, hash_password, role_permissions, verify_password
from waf.observability.metrics import MetricsRegistry


def test_password_hashing_is_one_way_and_verifiable():
    encoded = hash_password("correct horse battery staple")

    assert encoded.startswith("scrypt$")
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)
    assert encoded != hash_password("correct horse battery staple")


def test_rbac_permissions_are_least_privilege():
    assert has_permission("owner", "users:write")
    assert has_permission("analyst", "security:write")
    assert not has_permission("analyst", "users:write")
    assert not has_permission("viewer", "security:write")
    assert role_permissions("viewer") == {"read", "audit:read"}


def test_metrics_include_latency_percentiles_and_decision_sources():
    registry = MetricsRegistry(bucket_window_seconds=60, retention_buckets=2)
    for latency, source in ((10, "rules"), (20, "rules"), (100, "llm"), (200, "rate_limit")):
        registry.record_request(
            outcome="blocked" if source != "rules" else "allowed",
            path="/health",
            method="GET",
            status_code=200,
            latency_ms=latency,
            degraded=False,
            decision_source=source,
        )

    snapshot = registry.snapshot()

    assert snapshot["latency"]["count"] == 4
    assert snapshot["latency"]["p50_ms"] == 20.0
    assert snapshot["latency"]["p95_ms"] == 200.0
    assert snapshot["traffic"]["decision_source:rules"] == 2
    assert snapshot["traffic"]["decision_source:llm"] == 1
    assert snapshot["traffic"]["decision_source:rate_limit"] == 1


def test_cards_render_generated_markup_and_csrf_inside_post_forms():
    card = _card("العنوان", "English Label", "<table><tr><td>safe</td></tr></table>", "ملاحظة")
    assert "<table><tr><td>safe</td></tr></table>" in card
    assert "&lt;table" not in card

    page = _render_layout(
        title="اختبار",
        active_page="users",
        current_user="admin",
        csrf_token="csrf-token",
        content="<form method='post' action='/admin/users/create' class='inline-form'><button>حفظ</button></form>",
    )
    expected = "<form method='post' action='/admin/users/create' class='inline-form'><input type='hidden' name='csrf_token' value='csrf-token'>"
    assert expected in page
    assert "action='/admin/users/create' class='inline-form'>&lt;input" not in page
