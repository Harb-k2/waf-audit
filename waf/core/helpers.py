def filter_response_headers(headers: dict) -> dict:
    excluded_headers = {
        "content-encoding",
        "transfer-encoding",
        "connection",
        "content-length",
    }
    return {k: v for k, v in headers.items() if k.lower() not in excluded_headers}


def get_behavior_reason(flags: list[str]) -> str:
    reasons = []
    for candidate in ["FUZZING", "SCANNING", "HIGH_RATE", "PARAM_ABUSE"]:
        if candidate in flags:
            reasons.append(candidate)
    return ", ".join(reasons) if reasons else "UNKNOWN"


def get_sensitive_path(flags: list[str]):
    for flag in flags:
        if flag.startswith("SENSITIVE_PATH:"):
            return flag.split(":", 1)[1]
    return None
