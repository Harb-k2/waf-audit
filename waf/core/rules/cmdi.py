import re

CMDI_RULES = [
    {
        "name": "SHELL_SEPARATOR_COMMAND",
        "pattern": re.compile(
            r"(?:;|&&|\|\||\|)\s*(?:/usr/bin/)?(?:id|whoami|uname|cat|ls|pwd|nc|bash|sh)\b",
            re.I,
        ),
        "score": 7,
    },
    {
        "name": "PASSWD_READ_COMMAND",
        "pattern": re.compile(
            r"(?:;|&&|\|\||\|)\s*(?:/usr/bin/)?cat\s+(?:/etc/passwd|/etc/shadow|/proc/self/environ)\b",
            re.I,
        ),
        "score": 8,
    },
    {
        "name": "COMMAND_SUBSTITUTION",
        "pattern": re.compile(
            r"\$\(\s*(?:/usr/bin/)?(?:id|whoami|uname|cat|ls|pwd)\b[^)]*\)",
            re.I,
        ),
        "score": 7,
    },
]


def detect_cmdi(data: str):
    score = 0
    matches = []

    for rule in CMDI_RULES:
        if rule["pattern"].search(data):
            score += rule["score"]
            matches.append(rule["name"])

    return score, matches
