import re

LFI_RULES = [
    # 🔥 traversal
    {"name": "TRAVERSAL_UNIX", "pattern": re.compile(r"\.\./"), "score": 5},
    {"name": "TRAVERSAL_WIN", "pattern": re.compile(r"\.\.\\\\"), "score": 5},
    # 🔥 encoded traversal
    {
        "name": "ENCODED_TRAVERSAL",
        "pattern": re.compile(r"%2e%2e%2f", re.I),
        "score": 6,
    },
    # 🔥 sensitive files
    {"name": "PASSWD_FILE", "pattern": re.compile(r"/etc/passwd", re.I), "score": 7},
    {
        "name": "ENV_FILE",
        "pattern": re.compile(r"/proc/self/environ", re.I),
        "score": 7,
    },
    {"name": "WIN_INI", "pattern": re.compile(r"win.ini", re.I), "score": 6},
]


def detect_lfi(data: str):
    score = 0
    matches = []

    for rule in LFI_RULES:
        if rule["pattern"].search(data):
            score += rule["score"]
            matches.append(rule["name"])

    return score, matches
