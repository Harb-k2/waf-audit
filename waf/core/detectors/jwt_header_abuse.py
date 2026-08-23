from __future__ import annotations

import base64
import json

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding


def _decode_jwt_header(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None

    header = parts[0]
    padding = "=" * (-len(header) % 4)
    try:
        raw = base64.urlsafe_b64decode(header + padding)
        return json.loads(raw.decode())
    except Exception:
        return None


class JWTHeaderAbuseDetector(BaseDetector):
    name = "jwt_header_abuse"

    def detect(self, context: RequestContext) -> list[dict]:
        findings: list[dict] = []

        auth_header = context.first_header("authorization")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
            header = _decode_jwt_header(token)
            if header is None:
                findings.append(
                    make_finding(
                        detector_name=self.name,
                        category="header",
                        severity="medium",
                        confidence=0.7,
                        matched_evidence=["malformed-bearer-token"],
                        explanation="Bearer token does not parse as a valid JWT header.",
                        recommended_action="SUSPICIOUS",
                        score=4,
                    )
                )
            elif str(header.get("alg", "")).lower() == "none":
                findings.append(
                    make_finding(
                        detector_name=self.name,
                        category="header",
                        severity="high",
                        confidence=0.95,
                        matched_evidence=["jwt.alg=none"],
                        explanation="JWT advertises alg=none, which is a high-confidence abuse indicator.",
                        recommended_action="BLOCK",
                        score=7,
                    )
                )

        for header_name in ("x-original-url", "x-rewrite-url", "x-forwarded-host"):
            value = context.first_header(header_name)
            if value:
                findings.append(
                    make_finding(
                        detector_name=self.name,
                        category="header",
                        severity="low",
                        confidence=0.5,
                        matched_evidence=[f"{header_name}={value}"],
                        explanation="Header can influence upstream routing and is useful context for abuse analysis.",
                        recommended_action="SUSPICIOUS",
                        score=2,
                    )
                )

        return findings
