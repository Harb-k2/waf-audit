from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding

URL_RE = re.compile(r"\b(?:https?|ftp|file|gopher)://[^\s\"']+", re.I)
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}
LOOPBACK_HOSTS = {"localhost", "localhost.localdomain"}


def _classify_internal_host(host: str) -> str | None:
    normalized = host.rstrip(".").lower()
    if normalized in LOOPBACK_HOSTS:
        return "loopback"
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return None
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.is_unspecified:
        return "unspecified"
    if address.is_private or address.is_reserved:
        return "private"
    return None


class SSRFDetector(BaseDetector):
    name = "ssrf"

    def detect(self, context: RequestContext) -> list[dict]:
        values = [context.body_text, context.query]
        for param_values in context.params.values():
            values.extend(str(value) for value in param_values)

        urls: list[str] = []
        for value in values:
            urls.extend(URL_RE.findall(value))

        findings: list[dict] = []
        for candidate in sorted(set(urls)):
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower()
            scheme = parsed.scheme.lower()

            if scheme in {"file", "gopher"} or host in METADATA_HOSTS:
                findings.append(
                    make_finding(
                        detector_name=self.name,
                        category="network",
                        severity="high",
                        confidence=0.92,
                        matched_evidence=[candidate],
                        explanation="Request contains a URL targeting a local file, gopher endpoint, or cloud metadata service.",
                        recommended_action="BLOCK",
                        score=7,
                    )
                )
                continue

            host_class = _classify_internal_host(host)
            if host_class:
                is_loopback = host_class == "loopback"
                findings.append(
                    make_finding(
                        detector_name=self.name,
                        category="network",
                        severity="high" if is_loopback else "medium",
                        confidence=0.9 if is_loopback else 0.78,
                        matched_evidence=[candidate],
                        explanation="Request references an internal/loopback target, a strong SSRF indicator.",
                        recommended_action="BLOCK" if is_loopback else "SUSPICIOUS",
                        score=7 if is_loopback else 5,
                    )
                )

        return findings
