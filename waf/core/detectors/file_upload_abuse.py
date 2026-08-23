from __future__ import annotations

import re

from waf.core.detectors.base import BaseDetector, RequestContext, make_finding

FILENAME_RE = re.compile(r'filename="([^"]+)"', re.I)
DANGEROUS_EXTENSIONS = (".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".exe", ".dll", ".sh", ".pl")


class FileUploadAbuseDetector(BaseDetector):
    name = "file_upload_abuse"

    def detect(self, context: RequestContext) -> list[dict]:
        if "multipart/form-data" not in context.content_type and "filename=" not in context.body_text.lower():
            return []

        matches = [name.lower() for name in FILENAME_RE.findall(context.body_text)]
        if not matches:
            return []

        dangerous = [name for name in matches if name.endswith(DANGEROUS_EXTENSIONS) or ".php." in name]
        if dangerous:
            return [
                make_finding(
                    detector_name=self.name,
                    category="upload",
                    severity="high",
                    confidence=0.88,
                    matched_evidence=dangerous,
                    explanation="Upload request includes dangerous executable or server-side script file names.",
                    recommended_action="BLOCK",
                    score=7,
                )
            ]

        return [
            make_finding(
                detector_name=self.name,
                category="upload",
                severity="low",
                confidence=0.35,
                matched_evidence=matches[:5],
                explanation="Multipart upload detected. This is logged as context for other detectors.",
                recommended_action="SUSPICIOUS",
                score=1,
            )
        ]
