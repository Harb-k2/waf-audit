from __future__ import annotations

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding
from waf.core.detectors.behavioral import load_behavior_snapshot
from waf.core.path_sensitivity import is_auth_related_path

IDENTITY_FIELDS = {"username", "user", "email", "login", "account", "identifier"}


class AuthAbuseDetector(BaseDetector):
    name = "auth_abuse"

    def detect(self, context: RequestContext) -> list[dict]:
        if not is_auth_related_path(context.path, context.params):
            return []

        snapshot = load_behavior_snapshot(context.client_ip)
        unique_identities = {
            item["value"]
            for item in snapshot["params"]
            if item["param"].lower() in IDENTITY_FIELDS
        }

        if len(unique_identities) < 5:
            return []

        return [
            make_finding(
                detector_name=self.name,
                category="auth",
                severity="medium" if len(unique_identities) < 10 else "high",
                confidence=0.7,
                matched_evidence=[
                    f"unique_auth_identities={len(unique_identities)}",
                    f"path={context.path}",
                ],
                explanation="Client is trying multiple identities on an auth-sensitive endpoint, consistent with enumeration or credential stuffing.",
                recommended_action="SUSPICIOUS" if len(unique_identities) < 10 else "BLOCK",
                score=4 if len(unique_identities) < 10 else 6,
            )
        ]
