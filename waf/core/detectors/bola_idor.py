from __future__ import annotations

import re

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding
from waf.core.detectors.behavioral import load_behavior_snapshot

ID_PATTERN = re.compile(r"\b(?:\d{2,}|[0-9a-f]{8}-[0-9a-f-]{27,})\b", re.I)
OBJECT_PARAM_NAMES = {"id", "user_id", "account_id", "order_id", "profile_id", "document_id"}


def _extract_ids_from_path(path: str) -> list[str]:
    return ID_PATTERN.findall(path)


class BOLAIDORDetector(BaseDetector):
    name = "bola_idor"

    def detect(self, context: RequestContext) -> list[dict]:
        snapshot = load_behavior_snapshot(context.client_ip)
        path_ids = set()
        param_ids = set()

        for request in snapshot["requests"]:
            path_ids.update(_extract_ids_from_path(request["path"]))

        for param in snapshot["params"]:
            if param["param"].lower() in OBJECT_PARAM_NAMES or ID_PATTERN.fullmatch(param["value"]):
                param_ids.add(param["value"])

        unique_ids = len(path_ids | param_ids)
        if unique_ids < 6:
            return []

        return [
            make_finding(
                detector_name=self.name,
                category="access",
                severity="medium" if unique_ids < 12 else "high",
                confidence=0.68 if unique_ids < 12 else 0.82,
                matched_evidence=[f"unique_object_ids={unique_ids}", f"path={context.path}"],
                explanation="Client is iterating through many object identifiers within a short window, consistent with BOLA/IDOR probing.",
                recommended_action="SUSPICIOUS" if unique_ids < 12 else "BLOCK",
                score=4 if unique_ids < 12 else 6,
            )
        ]
