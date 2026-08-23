from __future__ import annotations

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding
from waf.core.detectors.behavioral import load_behavior_snapshot
from waf.core.path_sensitivity import is_auth_related_path

AUTH_PARAM_NAMES = {"username", "user", "email", "login"}


class BruteForceDetector(BaseDetector):
    name = "bruteforce"

    def detect(self, context: RequestContext) -> list[dict]:
        if not is_auth_related_path(context.path, context.params):
            return []

        snapshot = load_behavior_snapshot(context.client_ip)
        auth_values = {
            item["value"]
            for item in snapshot["params"]
            if item["param"].lower() in AUTH_PARAM_NAMES
        }
        attempts = snapshot["stats"]["request_count"]

        if attempts < 8:
            return []

        focused_target = len(auth_values) <= 3 if auth_values else True
        if attempts >= 10 and focused_target:
            severity = "high"
            confidence = 0.9
            action = "BLOCK"
            score = 6
        elif attempts >= 16:
            severity = "high"
            confidence = 0.86
            action = "BLOCK"
            score = 6
        else:
            severity = "medium"
            confidence = 0.65
            action = "SUSPICIOUS"
            score = 4

        return [
            make_finding(
                detector_name=self.name,
                category="auth",
                severity=severity,
                confidence=confidence,
                matched_evidence=[
                    f"auth_attempts={attempts}",
                    f"unique_auth_identities={len(auth_values)}",
                    f"focused_target={focused_target}",
                    f"path={context.path}",
                ],
                explanation="Client is making repeated requests to an auth-sensitive path, consistent with brute force activity.",
                recommended_action=action,
                score=score,
            )
        ]
