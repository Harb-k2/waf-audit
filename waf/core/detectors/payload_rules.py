from __future__ import annotations

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding
from waf.core.evasion import normalize_evasion
from waf.core.normalization import normalize_input
from waf.core.rules.cmdi import detect_cmdi
from waf.core.rules.lfi import detect_lfi
from waf.core.rules.sqli import detect_sqli
from waf.core.rules.xss import detect_xss

STRONG_SQLI = {
    "UNION_SELECT", "UNION_FUZZY", "UNION_ALL_SELECT", "UNION_SPLIT",
    "TIME_BASED", "PG_SLEEP", "WAITFOR_DELAY", "BOOLEAN_TAUTOLOGY",
    "QUOTE_COMMENT", "QUOTED_TAUTOLOGY", "ORDER_BY_COMMENT", "STACKED_QUERY",
    "DROP_TABLE", "ALTER_TABLE", "INSERT_INTO", "DELETE_FROM", "UPDATE_SET",
    "XP_CMDSHELL", "OUTFILE", "LOAD_FILE",
}
WEAK_SQLI = {"SQL_COMMENT", "SQL_KEYWORDS", "BOOLEAN_COMPARISON", "SELECT_FROM", "CONCAT_FUNC", "HEX_LITERAL", "CHAR_FUNC", "CASE_WHEN"}
STRONG_XSS = {"SCRIPT_TAG", "EVENT_HANDLER", "JS_PROTOCOL"}
STRONG_LFI = {"PASSWD_FILE", "ENV_FILE", "WIN_INI"}
STRONG_CMDI = {"SHELL_SEPARATOR_COMMAND", "PASSWD_READ_COMMAND", "COMMAND_SUBSTITUTION"}


class PayloadRulesDetector(BaseDetector):
    name = "payload_rules"

    def detect(self, context: RequestContext) -> list[dict]:
        findings: list[dict] = []
        normalized = normalize_input(context.combined_text())
        evasion_normalized = normalize_evasion(normalized)

        # SQLi/XSS/LFI rely on rules that match BOTH raw (with quotes/comments) and
        # evasion-normalized (anti-bypass) forms — pass both layers.
        findings.extend(self._build_sqli_findings(normalized, evasion_normalized))
        findings.extend(self._build_xss_findings(normalized, evasion_normalized))
        findings.extend(self._build_lfi_findings(evasion_normalized))
        findings.extend(self._build_cmdi_findings(normalized))

        return findings

    @staticmethod
    def _merge_rule_results(*results):
        """يدمج (score, matches) من عدة طبقات نص مع إزالة التكرار."""
        total_score = 0
        seen: set[str] = set()
        merged: list[str] = []
        for score, matches in results:
            total_score += score
            for m in matches:
                if m not in seen:
                    seen.add(m); merged.append(m)
        return total_score, merged

    def _build_sqli_findings(self, raw: str, evaded: str) -> list[dict]:
        score, matches = self._merge_rule_results(detect_sqli(raw), detect_sqli(evaded))
        if not matches:
            return []

        strong_hits = [item for item in matches if item in STRONG_SQLI]
        weak_hits = [item for item in matches if item in WEAK_SQLI]
        # One direct exploit primitive is sufficient for a block. Generic SQL
        # vocabulary, comments, or a single comparison remains review-only;
        # this prevents ordinary documentation/search text from being blocked.
        if strong_hits:
            severity = "high"
            confidence = 0.93
            action = "BLOCK"
            explanation = "Payload contains a direct SQL injection or database-impact indicator."
        elif len(weak_hits) >= 3 and score >= 10:
            severity = "high"
            confidence = 0.82
            action = "SUSPICIOUS"
            explanation = "Payload contains several independent SQL-like indicators and requires review."
        else:
            severity = "medium"
            confidence = 0.42
            action = "SUSPICIOUS"
            explanation = "Payload contains SQL-like syntax, but evidence is not strong enough to block by itself."

        return [
            make_finding(
                detector_name=self.name,
                category="payload",
                severity=severity,
                confidence=confidence,
                matched_evidence=matches,
                explanation=explanation,
                recommended_action=action,
                score=max(2, min(score, 8)),
                metadata={"attack_type": "SQLi", "strong_hits": strong_hits, "weak_hits": weak_hits},
            )
        ]

    def _build_xss_findings(self, raw: str, evaded: str) -> list[dict]:
        score, matches = self._merge_rule_results(detect_xss(raw), detect_xss(evaded))
        if not matches:
            return []

        strong_hits = [item for item in matches if item in STRONG_XSS]
        # A script tag, event handler, or javascript: URL is executable input;
        # generic markup rules are intentionally kept review-only.
        action = "BLOCK" if strong_hits else "SUSPICIOUS"
        severity = "high" if action == "BLOCK" else "medium"
        confidence = 0.94 if action == "BLOCK" else 0.55
        explanation = (
            "Payload contains executable browser-side XSS syntax."
            if action == "BLOCK"
            else "Payload contains markup or script-like content associated with XSS."
        )

        return [
            make_finding(
                detector_name=self.name,
                category="payload",
                severity=severity,
                confidence=confidence,
                matched_evidence=matches,
                explanation=explanation,
                recommended_action=action,
                score=max(2, min(score, 8)),
                metadata={"attack_type": "XSS", "strong_hits": strong_hits},
            )
        ]

    def _build_lfi_findings(self, data: str) -> list[dict]:
        score, matches = detect_lfi(data)
        if not matches:
            return []

        strong_hits = [item for item in matches if item in STRONG_LFI]
        action = "BLOCK" if strong_hits or len(matches) >= 2 else "SUSPICIOUS"
        severity = "high" if action == "BLOCK" else "medium"
        confidence = 0.9 if action == "BLOCK" else 0.65
        explanation = (
            "Payload contains direct local file inclusion or sensitive file access indicators."
            if action == "BLOCK"
            else "Payload contains path traversal syntax that is suspicious but not decisive alone."
        )

        return [
            make_finding(
                detector_name=self.name,
                category="payload",
                severity=severity,
                confidence=confidence,
                matched_evidence=matches,
                explanation=explanation,
                recommended_action=action,
                score=max(2, min(score, 8)),
                metadata={"attack_type": "LFI", "strong_hits": strong_hits},
            )
        ]

    def _build_cmdi_findings(self, data: str) -> list[dict]:
        score, matches = detect_cmdi(data)
        if not matches:
            return []

        strong_hits = [item for item in matches if item in STRONG_CMDI]
        action = "BLOCK" if strong_hits else "SUSPICIOUS"
        severity = "high" if action == "BLOCK" else "medium"
        confidence = 0.9 if action == "BLOCK" else 0.6
        explanation = (
            "Payload contains shell metacharacters followed by executable command patterns."
            if action == "BLOCK"
            else "Payload contains shell-like command syntax that requires review."
        )

        return [
            make_finding(
                detector_name=self.name,
                category="payload",
                severity=severity,
                confidence=confidence,
                matched_evidence=matches,
                explanation=explanation,
                recommended_action=action,
                score=max(2, min(score, 8)),
                metadata={"attack_type": "CMDI", "strong_hits": strong_hits},
            )
        ]
