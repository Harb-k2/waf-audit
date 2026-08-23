from __future__ import annotations

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding


class APIMisuseDetector(BaseDetector):
    name = "api_misuse"

    def detect(self, context: RequestContext) -> list[dict]:
        findings: list[dict] = []
        method_override = context.first_header("x-http-method-override")
        if method_override:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="api",
                    severity="low",
                    confidence=0.4,
                    matched_evidence=[f"x-http-method-override={method_override}"],
                    explanation="Method override header is present. This can be legitimate but is often used to bypass filters.",
                    recommended_action="SUSPICIOUS",
                    score=1,
                )
            )

        if context.path.startswith("/api") and context.method in {"TRACE", "CONNECT"}:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="api",
                    severity="medium",
                    confidence=0.75,
                    matched_evidence=[f"method={context.method}", f"path={context.path}"],
                    explanation="Unusual HTTP method used against an API path.",
                    recommended_action="SUSPICIOUS",
                    score=4,
                )
            )

        limit_values = context.params.get("limit", []) + context.params.get("per_page", [])
        oversized = [value for value in limit_values if value.isdigit() and int(value) > 1000]
        if oversized:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="api",
                    severity="low",
                    confidence=0.45,
                    matched_evidence=oversized,
                    explanation="API request asks for an unusually large page size, which may indicate scraping or misuse.",
                    recommended_action="SUSPICIOUS",
                    score=2,
                )
            )

        return findings
