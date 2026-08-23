from __future__ import annotations

import json
import time

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding
from waf.core.path_sensitivity import get_path_sensitivity
from waf.core.redis_client import redis_db, safe_redis_call

REQUEST_PREFIX = "behavior:requests:"
PARAM_PREFIX = "behavior:params:"
TIME_WINDOW = 10


def track_request(ip: str, path: str, params: dict[str, list[str]]):
    now = time.time()

    def _write():
        request_key = f"{REQUEST_PREFIX}{ip}"
        redis_db.zadd(request_key, {json.dumps({"path": path, "ts": now}): now})
        redis_db.expire(request_key, TIME_WINDOW)

        param_key = f"{PARAM_PREFIX}{ip}"
        for param, values in params.items():
            for value in values:
                item = {"param": param, "value": str(value), "ts": now}
                redis_db.zadd(param_key, {json.dumps(item): now})

        redis_db.expire(param_key, TIME_WINDOW)

    safe_redis_call(_write)


def reset_behavior(ip: str):
    safe_redis_call(lambda: redis_db.delete(f"{REQUEST_PREFIX}{ip}"))
    safe_redis_call(lambda: redis_db.delete(f"{PARAM_PREFIX}{ip}"))


def _clean_old(ip: str):
    now = time.time()
    safe_redis_call(
        lambda: redis_db.zremrangebyscore(f"{REQUEST_PREFIX}{ip}", 0, now - TIME_WINDOW)
    )
    safe_redis_call(
        lambda: redis_db.zremrangebyscore(f"{PARAM_PREFIX}{ip}", 0, now - TIME_WINDOW)
    )


def load_behavior_snapshot(ip: str) -> dict:
    _clean_old(ip)

    request_items = safe_redis_call(
        lambda: redis_db.zrange(f"{REQUEST_PREFIX}{ip}", 0, -1), default=[]
    )
    param_items = safe_redis_call(
        lambda: redis_db.zrange(f"{PARAM_PREFIX}{ip}", 0, -1), default=[]
    )

    requests = [json.loads(item) for item in request_items]
    params = [json.loads(item) for item in param_items]

    request_count = len(requests)
    unique_paths = len({item["path"] for item in requests})
    unique_param_values = len({item["value"] for item in params})
    unique_param_names = len({item["param"] for item in params})

    return {
        "requests": requests,
        "params": params,
        "stats": {
            "request_count": request_count,
            "unique_paths": unique_paths,
            "unique_param_values": unique_param_values,
            "unique_param_names": unique_param_names,
            "window_seconds": TIME_WINDOW,
            "path_sensitivity": get_path_sensitivity(requests[-1]["path"]) if requests else 0,
        },
    }


class BehavioralDetector(BaseDetector):
    name = "behavioral"

    def detect(self, context: RequestContext) -> list[dict]:
        snapshot = load_behavior_snapshot(context.client_ip)
        stats = snapshot["stats"]
        findings: list[dict] = []

        if stats["unique_paths"] >= 12:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="behavior",
                    severity="medium" if stats["unique_paths"] < 20 else "high",
                    confidence=0.7,
                    matched_evidence=[f"unique_paths={stats['unique_paths']}"],
                    explanation="Client is touching many distinct paths in a short time window, consistent with scanning.",
                    recommended_action="SUSPICIOUS",
                    score=4 if stats["unique_paths"] < 20 else 5,
                    metadata={"flags": ["SCANNING"], "stats": stats},
                )
            )

        if stats["request_count"] >= 25:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="behavior",
                    severity="medium" if stats["request_count"] < 40 else "high",
                    confidence=0.6,
                    matched_evidence=[f"request_count={stats['request_count']}"],
                    explanation="Client is sending requests at an abnormal rate for the configured behavior window.",
                    recommended_action="SUSPICIOUS",
                    score=3 if stats["request_count"] < 40 else 4,
                    metadata={"flags": ["HIGH_RATE"], "stats": stats},
                )
            )

        if stats["unique_param_values"] >= 18:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="behavior",
                    severity="medium",
                    confidence=0.68,
                    matched_evidence=[f"unique_param_values={stats['unique_param_values']}"],
                    explanation="Client is cycling through many parameter values, which is consistent with fuzzing.",
                    recommended_action="SUSPICIOUS",
                    score=4,
                    metadata={"flags": ["FUZZING"], "stats": stats},
                )
            )

        if stats["unique_param_names"] >= 6:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="behavior",
                    severity="low",
                    confidence=0.45,
                    matched_evidence=[f"unique_param_names={stats['unique_param_names']}"],
                    explanation="Request stream contains an unusual breadth of parameter names.",
                    recommended_action="SUSPICIOUS",
                    score=2,
                    metadata={"flags": ["PARAM_ABUSE"], "stats": stats},
                )
            )

        return findings
