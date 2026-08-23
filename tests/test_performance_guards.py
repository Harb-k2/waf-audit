from waf.observability.metrics import MAX_DIMENSION_KEYS, MetricsRegistry


def test_metrics_snapshot_is_cached_until_a_write():
    registry = MetricsRegistry(bucket_window_seconds=60, retention_buckets=2)

    first = registry.snapshot()
    second = registry.snapshot()
    assert first is second

    registry.record_request(
        outcome="allowed",
        path="/health?probe=1",
        method="GET",
        status_code=200,
        latency_ms=1.5,
        degraded=False,
    )
    third = registry.snapshot()
    assert third is not first
    assert third["traffic"]["total"] == 1
    assert third["traffic"]["path:/health"] == 1


def test_metrics_path_dimension_is_bounded():
    registry = MetricsRegistry(bucket_window_seconds=60, retention_buckets=2)

    for index in range(MAX_DIMENSION_KEYS + 100):
        registry.record_request(
            outcome="allowed",
            path=f"/unique/{index}",
            method="GET",
            status_code=200,
            latency_ms=1.0,
            degraded=False,
        )

    path_keys = [key for key in registry.snapshot()["traffic"] if key.startswith("path:")]
    assert len(path_keys) <= MAX_DIMENSION_KEYS + 1
    assert "path:__other__" in registry.snapshot()["traffic"]
