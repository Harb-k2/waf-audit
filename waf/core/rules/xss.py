import re

XSS_RULES = [
    {"name": "SCRIPT_TAG", "pattern": re.compile(r"<script\b[^>]*>", re.I), "score": 7},
    {"name": "EVENT_HANDLER", "pattern": re.compile(r"\bon(?:abort|afterprint|animation\w*|before\w*|change|click|error|focus|input|load|mouse\w*|reset|submit|toggle|wheel)\s*=", re.I), "score": 7},
    {"name": "JS_PROTOCOL", "pattern": re.compile(r"(?:javascript|vbscript)\s*:", re.I), "score": 6},
    {"name": "ALERT_FUNC", "pattern": re.compile(r"\b(?:alert|confirm|prompt)\s*\(", re.I), "score": 3},
    # The tag alone may be valid application markup. These rules only fire
    # when the element carries a script-capable URL or handler.
    {"name": "SVG_XSS", "pattern": re.compile(r"<svg\b[^>]*(?:\bon\w+\s*=|(?:xlink:)?href\s*=|javascript\s*:)", re.I), "score": 6},
    {"name": "IMG_XSS", "pattern": re.compile(r"<img\b[^>]*(?:\bon\w+\s*=|src\s*=\s*[\"']?\s*(?:javascript:|data:text/html))", re.I), "score": 6},
]


def detect_xss(data: str):
    score = 0
    matches = []
    for rule in XSS_RULES:
        if rule["pattern"].search(data):
            score += rule["score"]
            matches.append(rule["name"])
    return score, matches
