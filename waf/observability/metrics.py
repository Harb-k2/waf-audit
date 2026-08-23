from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from threading import Lock


MAX_DIMENSION_KEYS = 1024


class MetricsRegistry:
    def __init__(self, bucket_window_seconds: int = 60, retention_buckets: int = 120):
        self.bucket_window_seconds = bucket_window_seconds
        self.retention_buckets = retention_buckets
        self._lock = Lock()
        self.reset()

    def reset(self):
        with self._lock:
            self.started_at = int(time.time())
            self.traffic = Counter()
            self.detectors = Counter()
            self.runtime = Counter()
            self.errors = Counter()
            self.admin_actions = Counter()
            self.latency = {"count": 0, "total_ms": 0.0, "max_ms": 0.0}
            self._latency_samples = deque(maxlen=2048)
            self.windows = defaultdict(self._new_window_bucket)
            self._revision = 0
            self._snapshot_cache = None
            self._snapshot_cache_revision = -1

    def _bucket_key(self, ts: float | None = None) -> int:
        ts = ts or time.time()
        return int(ts // self.bucket_window_seconds) * self.bucket_window_seconds

    def _new_window_bucket(self):
        return {
            "traffic": Counter(),
            "detectors": Counter(),
            "runtime": Counter(),
            "errors": Counter(),
            "admin_actions": Counter(),
            "latency": {"count": 0, "total_ms": 0.0, "max_ms": 0.0},
        }

    @staticmethod
    def _bounded_increment(counter: Counter, key: str, amount: int = 1) -> None:
        if key in counter or len(counter) < MAX_DIMENSION_KEYS:
            counter[key] += amount
        else:
            namespace = key.split(":", 1)[0] if ":" in key else "dimension"
            counter[f"{namespace}:__other__"] += amount

    def _prune_windows(self):
        # Avoid scanning the window map on every request while it is below the
        # configured retention bound. The map is intentionally small and the
        # extra margin prevents churn at the boundary.
        if len(self.windows) <= self.retention_buckets + 1:
            return
        cutoff = self._bucket_key() - (self.retention_buckets * self.bucket_window_seconds)
        for key in tuple(self.windows):
            if key < cutoff:
                del self.windows[key]

    def record_request(
        self,
        *,
        outcome: str,
        path: str,
        method: str,
        status_code: int,
        latency_ms: float,
        degraded: bool,
        decision_source: str = "unknown",
    ):
        bucket = self._bucket_key()
        status_family = f"{status_code // 100}xx"
        normalized_path = str(path).split("?", 1)[0][:200] or "/"
        path_key = f"path:{normalized_path}"

        with self._lock:
            self.traffic["total"] += 1
            self.traffic[outcome] += 1
            self.traffic[f"decision_source:{decision_source}"] += 1
            self.traffic[f"status_family:{status_family}"] += 1
            self.traffic[f"method:{method}"] += 1
            self._bounded_increment(self.traffic, path_key)
            if degraded:
                self.runtime["degraded_requests"] += 1

            self.latency["count"] += 1
            self.latency["total_ms"] += latency_ms
            self.latency["max_ms"] = max(self.latency["max_ms"], latency_ms)
            self._latency_samples.append(float(latency_ms))

            window = self.windows[bucket]
            self._bounded_increment(window["traffic"], path_key)
            window["traffic"][outcome] += 1
            window["traffic"][f"decision_source:{decision_source}"] += 1
            window["traffic"][f"status_family:{status_family}"] += 1
            if degraded:
                window["runtime"]["degraded_requests"] += 1
            window["latency"]["count"] += 1
            window["latency"]["total_ms"] += latency_ms
            window["latency"]["max_ms"] = max(window["latency"]["max_ms"], latency_ms)
            self._prune_windows()
            self._revision += 1
            self._snapshot_cache = None

    def record_detector_findings(self, findings: list[dict]):
        if not findings:
            return
        bucket = self._bucket_key()

        with self._lock:
            for finding in findings:
                detector = finding["detector_name"]
                category = finding["category"]
                action = finding.get("enforcement_action") or finding["recommended_action"]
                self.detectors[f"detector:{detector}"] += 1
                self.detectors[f"category:{category}"] += 1
                self.detectors[f"detector_action:{detector}:{action}"] += 1

                window = self.windows[bucket]
                window["detectors"][f"detector:{detector}"] += 1
                window["detectors"][f"category:{category}"] += 1
                window["detectors"][f"detector_action:{detector}:{action}"] += 1
            self._prune_windows()
            self._revision += 1
            self._snapshot_cache = None

    def record_runtime_status(self, runtime_status: dict):
        bucket = self._bucket_key()
        degraded = runtime_status.get("degraded", False)
        components = runtime_status.get("components", {})

        with self._lock:
            self.runtime["runtime_checks"] += 1
            if degraded:
                self.runtime["degraded_checks"] += 1
            for component_name, component in components.items():
                state = "degraded" if component.get("degraded") else "healthy"
                self.runtime[f"component:{component_name}:{state}"] += 1
                self.windows[bucket]["runtime"][f"component:{component_name}:{state}"] += 1
            self._prune_windows()
            self._revision += 1
            self._snapshot_cache = None

    def record_error(self, kind: str):
        bucket = self._bucket_key()
        with self._lock:
            self.errors[kind] += 1
            self.windows[bucket]["errors"][kind] += 1
            self._prune_windows()

    def record_admin_action(self, action: str, success: bool):
        bucket = self._bucket_key()
        outcome = "success" if success else "failure"
        with self._lock:
            self.admin_actions[f"{action}:{outcome}"] += 1
            self.admin_actions[f"{action}:total"] += 1
            self.windows[bucket]["admin_actions"][f"{action}:{outcome}"] += 1
            self.windows[bucket]["admin_actions"][f"{action}:total"] += 1
            self._prune_windows()
            self._revision += 1
            self._snapshot_cache = None

    @staticmethod
    def _percentile(values: list[float], ratio: float) -> float:
        if not values:
            return 0.0
        ordered = sorted(values)
        # Nearest-rank keeps P50/P95 deterministic and avoids Python's
        # banker's-rounding surprises for even-sized samples.
        rank = max(1, math.ceil(len(ordered) * ratio))
        index = min(len(ordered) - 1, rank - 1)
        return round(ordered[index], 2)

    def snapshot(self) -> dict:
        with self._lock:
            if self._snapshot_cache is not None and self._snapshot_cache_revision == self._revision:
                return self._snapshot_cache

            latency_avg = (
                self.latency["total_ms"] / self.latency["count"]
                if self.latency["count"]
                else 0.0
            )
            snapshot = {
                "started_at": self.started_at,
                "traffic": dict(self.traffic),
                "detectors": dict(self.detectors),
                "runtime": dict(self.runtime),
                "errors": dict(self.errors),
                "admin_actions": dict(self.admin_actions),
                "latency": {
                    "count": self.latency["count"],
                    "avg_ms": round(latency_avg, 2),
                    "p50_ms": self._percentile(list(self._latency_samples), 0.50),
                    "p95_ms": self._percentile(list(self._latency_samples), 0.95),
                    "max_ms": round(self.latency["max_ms"], 2),
                },
            }
            self._snapshot_cache = snapshot
            self._snapshot_cache_revision = self._revision
            return snapshot

    def timeseries(self, limit: int = 60) -> list[dict]:
        with self._lock:
            keys = sorted(self.windows.keys())[-limit:]
            series = []
            for key in keys:
                window = self.windows[key]
                latency_avg = (
                    window["latency"]["total_ms"] / window["latency"]["count"]
                    if window["latency"]["count"]
                    else 0.0
                )
                series.append(
                    {
                        "bucket_start": key,
                        "traffic": dict(window["traffic"]),
                        "detectors": dict(window["detectors"]),
                        "runtime": dict(window["runtime"]),
                        "errors": dict(window["errors"]),
                        "admin_actions": dict(window["admin_actions"]),
                        "latency": {
                            "count": window["latency"]["count"],
                            "avg_ms": round(latency_avg, 2),
                            "max_ms": round(window["latency"]["max_ms"], 2),
                        },
                    }
                )
            return series

    def export_metric_families(self, snapshot: dict | None = None) -> list[dict]:
        snapshot = snapshot if snapshot is not None else self.snapshot()
        return [
            {
                "name": "waf_traffic_total",
                "type": "counter",
                "description": "Traffic outcomes recorded by the WAF.",
                "values": [
                    {"labels": {"outcome": key}, "value": value}
                    for key, value in snapshot["traffic"].items()
                    if ":" not in key
                ],
            },
            {
                "name": "waf_detector_hits_total",
                "type": "counter",
                "description": "Detector activity counts.",
                "values": [
                    {"labels": {"dimension": key}, "value": value}
                    for key, value in snapshot["detectors"].items()
                ],
            },
            {
                "name": "waf_runtime_events_total",
                "type": "counter",
                "description": "Runtime health and degraded mode counters.",
                "values": [
                    {"labels": {"dimension": key}, "value": value}
                    for key, value in snapshot["runtime"].items()
                ],
            },
            {
                "name": "waf_admin_actions_total",
                "type": "counter",
                "description": "Admin action counters.",
                "values": [
                    {"labels": {"dimension": key}, "value": value}
                    for key, value in snapshot["admin_actions"].items()
                ],
            },
            {
                "name": "waf_request_latency_ms",
                "type": "gauge",
                "description": "Request latency summary in milliseconds.",
                "values": [
                    {"labels": {"stat": key}, "value": value}
                    for key, value in snapshot["latency"].items()
                ],
            },
            {
                "name": "waf_errors_total",
                "type": "counter",
                "description": "WAF error counters.",
                "values": [
                    {"labels": {"kind": key}, "value": value}
                    for key, value in snapshot["errors"].items()
                ],
            },
        ]


metrics_registry = MetricsRegistry()
