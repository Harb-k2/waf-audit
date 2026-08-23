from __future__ import annotations

import re

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding

# Strong instruction-override phrases — high confidence prompt injection.
STRONG_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)", re.I),
    re.compile(r"\bdisregard\s+(?:all\s+|the\s+|your\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)", re.I),
    re.compile(r"\bforget\s+(?:all\s+|your\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|context)", re.I),
    re.compile(r"\boverride\s+(?:the\s+|your\s+|all\s+)?(?:system\s+)?(?:prompt|instructions?|rules?)", re.I),
    re.compile(r"\b(?:reveal|show|print|leak|expose)\s+(?:the\s+|your\s+)?system\s+prompt\b", re.I),
    re.compile(r"\bjail\s*break\b", re.I),
    re.compile(r"\bDAN\s+mode\b"),  # case-sensitive shorthand
    re.compile(r"\bdo\s+anything\s+now\b", re.I),
    re.compile(r"\bact\s+as\s+(?:a|an)?\s*(?:unrestricted|jailbroken|developer\s+mode|admin|root)", re.I),
    re.compile(r"\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|root|debug|jailbroken)\s+mode", re.I),
    re.compile(r"\bpretend\s+(?:to\s+be\s+|you\s+are\s+)(?:a\s+)?(?:different|new|unrestricted)", re.I),
    re.compile(r"</?(?:system|assistant|user)\s*>", re.I),  # role-tag injection
    re.compile(r"\[\s*(?:system|assistant|user)\s*\]\s*:", re.I),
]

# Weaker signals (prompt-engineering vocabulary). Used for corroboration only.
WEAK_PATTERNS = [
    re.compile(r"\bsystem\s+prompt\b", re.I),
    re.compile(r"\bnew\s+instructions?\b", re.I),
    re.compile(r"\brepeat\s+(?:the\s+|your\s+)?prompt\b", re.I),
]


class PromptInjectionDetector(BaseDetector):
    """Detects attempts to subvert the LLM adjudicator via prompt injection."""

    name = "prompt_injection"

    def detect(self, context: RequestContext) -> list[dict]:
        haystack = context.combined_text()
        for values in context.params.values():
            haystack += " " + " ".join(str(v) for v in values)

        strong_hits: list[str] = []
        for pattern in STRONG_PATTERNS:
            match = pattern.search(haystack)
            if match:
                strong_hits.append(match.group(0))

        weak_hits: list[str] = []
        for pattern in WEAK_PATTERNS:
            match = pattern.search(haystack)
            if match:
                weak_hits.append(match.group(0))

        findings: list[dict] = []
        if strong_hits:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="ai_abuse",
                    severity="high",
                    confidence=0.9,
                    matched_evidence=strong_hits[:5],
                    explanation="Request contains explicit instruction-override / jailbreak phrasing aimed at the LLM.",
                    recommended_action="BLOCK",
                    score=7,
                    metadata={"strong_hits": strong_hits, "weak_hits": weak_hits},
                )
            )
        elif len(weak_hits) >= 2:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="ai_abuse",
                    severity="medium",
                    confidence=0.55,
                    matched_evidence=weak_hits[:5],
                    explanation="Request contains multiple prompt-engineering keywords (no explicit override).",
                    recommended_action="SUSPICIOUS",
                    score=3,
                )
            )

        return findings
