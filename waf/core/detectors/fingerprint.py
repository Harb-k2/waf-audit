from __future__ import annotations

import re

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding

OFFENSIVE_PATTERNS = [
    ("sqlmap", re.compile(r"sqlmap", re.I), 4),
    ("ffuf", re.compile(r"ffuf", re.I), 3),
    ("dirsearch", re.compile(r"dirsearch", re.I), 3),
    ("gobuster", re.compile(r"gobuster", re.I), 3),
    ("wfuzz", re.compile(r"wfuzz", re.I), 3),
    ("nikto", re.compile(r"nikto", re.I), 4),
    ("nmap", re.compile(r"nmap", re.I), 4),
    ("hydra", re.compile(r"\bhydra\b", re.I), 4),
    ("metasploit", re.compile(r"metasploit|meterpreter", re.I), 4),
    ("acunetix", re.compile(r"acunetix", re.I), 4),
    ("burpsuite", re.compile(r"burpsuite", re.I), 3),
]

AUTOMATION_PATTERNS = [
    ("curl", re.compile(r"curl", re.I), 1),
    ("python-requests", re.compile(r"python-requests", re.I), 1),
    ("python-httpx", re.compile(r"httpx", re.I), 1),
    ("burp", re.compile(r"burp", re.I), 2),
]


class FingerprintDetector(BaseDetector):
    name = "fingerprint"

    def detect(self, context: RequestContext) -> list[dict]:
        findings: list[dict] = []
        user_agent = context.first_header("user-agent")
        raw_headers = " ".join(f"{k}: {v}" for k, v in context.headers.items())
        # Also scan the URL query and body — attackers sometimes embed tool names
        # in payloads (e.g. `?id=sqlmap`). Body limited to first 4 KB for safety.
        payload_haystack = " ".join(
            [context.query or "", (context.body_text or "")[:4096]]
        )

        offensive_hits = [
            name
            for name, pattern, _score in OFFENSIVE_PATTERNS
            if pattern.search(user_agent) or pattern.search(raw_headers)
        ]
        # Tool names in user-controlled query/body are a much stronger signal.
        offensive_payload_hits = [
            name
            for name, pattern, _score in OFFENSIVE_PATTERNS
            if pattern.search(payload_haystack)
        ]
        automation_hits = [
            name
            for name, pattern, _score in AUTOMATION_PATTERNS
            if pattern.search(user_agent) or pattern.search(raw_headers)
        ]

        if offensive_hits:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="tooling",
                    severity="medium" if len(offensive_hits) == 1 else "high",
                    confidence=0.7 if len(offensive_hits) == 1 else 0.85,
                    matched_evidence=offensive_hits,
                    explanation="Request headers match known offensive tooling fingerprints.",
                    recommended_action="SUSPICIOUS",
                    score=4 + max(0, len(offensive_hits) - 1),
                )
            )

        if offensive_payload_hits:
            # Use a non-`tooling` category so aggregation can act on it.
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="recon",
                    severity="high",
                    confidence=0.88,
                    matched_evidence=offensive_payload_hits,
                    explanation="Request payload contains references to known offensive security tooling.",
                    recommended_action="BLOCK",
                    score=6 + max(0, len(offensive_payload_hits) - 1),
                    metadata={"location": "query_or_body"},
                )
            )

        if automation_hits:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="tooling",
                    severity="low",
                    confidence=0.35,
                    matched_evidence=automation_hits,
                    explanation="Request appears to come from an automation client. This is a weak signal by itself.",
                    recommended_action="SUSPICIOUS",
                    score=1 + max(0, len(automation_hits) - 1),
                )
            )

        if not user_agent:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="tooling",
                    severity="low",
                    confidence=0.2,
                    matched_evidence=["missing-user-agent"],
                    explanation="Request is missing a User-Agent header. This is weak evidence and should only support other findings.",
                    recommended_action="SUSPICIOUS",
                    score=1,
                )
            )

        return findings
