# =========================
# 🔹 Sensitive Paths Store
# =========================
SENSITIVE_PATHS = {
    "/login": 3,
    "/admin": 4,
    "/auth": 3,
    "/reset-password": 4,
    "/vulnerabilities/brute/": 4,
}

AUTH_PATH_HINTS = (
    "/login",
    "/signin",
    "/auth",
    "/reset-password",
    "/vulnerabilities/brute/",
)
AUTH_PARAM_HINTS = {"username", "user", "email", "login", "password"}


# =========================
# 🔹 Get score boost for path
# =========================
def get_path_sensitivity(path: str) -> int:
    for sensitive_path, score in SENSITIVE_PATHS.items():
        if path.startswith(sensitive_path):
            return score
    return 0


# =========================
# 🔹 Get all sensitive paths
# =========================
def get_sensitive_paths():
    return dict(SENSITIVE_PATHS)


def is_auth_related_path(path: str, params: dict[str, list[str]] | None = None) -> bool:
    lowered_path = path.lower()
    if get_path_sensitivity(lowered_path) > 0:
        return True

    if any(hint in lowered_path for hint in AUTH_PATH_HINTS):
        return True

    if params and any(name.lower() in AUTH_PARAM_HINTS for name in params):
        return True

    return False


# =========================
# 🔹 Add / Update sensitive path
# =========================
def set_sensitive_path(path: str, score: int):
    SENSITIVE_PATHS[path] = score


# =========================
# 🔹 Remove sensitive path
# =========================
def remove_sensitive_path(path: str) -> bool:
    if path in SENSITIVE_PATHS:
        del SENSITIVE_PATHS[path]
        return True
    return False


def replace_sensitive_paths(paths: dict[str, int]) -> None:
    """Replace custom paths atomically after validating their shape and score."""
    normalized: dict[str, int] = {}
    for raw_path, raw_score in (paths or {}).items():
        path = str(raw_path).strip()
        if not path.startswith("/") or len(path) > 512:
            continue
        try:
            score = int(raw_score)
        except (TypeError, ValueError):
            continue
        if 1 <= score <= 100:
            normalized[path] = score
    SENSITIVE_PATHS.clear()
    SENSITIVE_PATHS.update(normalized)
