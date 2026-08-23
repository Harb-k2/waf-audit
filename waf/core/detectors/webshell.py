from __future__ import annotations

import re

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding

# Well-known webshell filenames (case-insensitive).
KNOWN_WEBSHELLS = re.compile(
    r"\b("
    r"c99|r57|wso|b374k|webshell|backdoor|"
    r"shell|cmd|cmdshell|jspshell|phpshell|aspshell|miniweb|antsword|"
    r"alfa|alfashell|0byt3m1n1|p0wny|h4xor|filemanager|adminer"
    r")\."
    r"(?:php|phtml|php5|php7|phar|pht|jsp|jspx|asp|aspx|cfm|cgi|pl|py)\b",
    re.I,
)

# Suspicious raw extensions in user-controlled input even without a known name.
SUSPICIOUS_EXT = re.compile(
    r"\.(?:php|phtml|php5|php7|phar|pht|jsp|jspx|asp|aspx|cfm)\b", re.I
)

# Common code-execution sinks that often appear inside uploaded shells.
CODE_SINKS = re.compile(
    r"\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|"
    r"base64_decode|str_rot13|gzinflate|create_function|preg_replace\s*\(\s*[/'\"].*?/e)\b",
    re.I,
)


class WebshellDetector(BaseDetector):
    """Detects references to (or attempts to drop) classic webshells."""

    name = "webshell"

    def detect(self, context: RequestContext) -> list[dict]:
        findings: list[dict] = []
        haystack = context.combined_text()
        for values in context.params.values():
            haystack += " " + " ".join(str(v) for v in values)

        # 1) Known webshell file names (e.g. shell.php, c99.php) → strong block
        known = sorted(set(KNOWN_WEBSHELLS.findall(haystack)))
        if known:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="file_abuse",
                    severity="critical",
                    confidence=0.93,
                    matched_evidence=[f"{name}.*" for name in known],
                    explanation="Request references a well-known webshell filename.",
                    recommended_action="BLOCK",
                    score=8,
                    metadata={"shells": known},
                )
            )

        # 2) Code-execution sinks in body / params (likely uploaded shell content)
        sinks = sorted(set(CODE_SINKS.findall(haystack)))
        if sinks:
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="file_abuse",
                    severity="high",
                    confidence=0.82,
                    matched_evidence=sinks,
                    explanation="Request payload contains server-side code execution sinks frequently used by webshells.",
                    recommended_action="BLOCK",
                    score=7,
                )
            )

        # 3) Bare server-side scripting extension in a user value, without a known name —
        #    weaker signal, used for corroboration.
        if not known and SUSPICIOUS_EXT.search(haystack):
            findings.append(
                make_finding(
                    detector_name=self.name,
                    category="file_abuse",
                    severity="medium",
                    confidence=0.55,
                    matched_evidence=SUSPICIOUS_EXT.findall(haystack)[:3],
                    explanation="Request payload references a server-executable script extension.",
                    recommended_action="SUSPICIOUS",
                    score=3,
                )
            )

        return findings
