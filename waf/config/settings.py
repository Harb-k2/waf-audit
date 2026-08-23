import logging
import os
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

load_dotenv()


def _as_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name, "")
    if not value:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}

TARGET_URL = os.getenv("TARGET_URL", "http://127.0.0.1:42001")
WAF_PORT = int(os.getenv("WAF_PORT", 8000))
API_DOCS_ENABLED = _as_bool("API_DOCS_ENABLED", False)
BAN_TIME = int(os.getenv("BAN_TIME", 60))
REQUEST_LIMIT = int(os.getenv("REQUEST_LIMIT", 20))
TIME_WINDOW = int(os.getenv("TIME_WINDOW", 10))
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", 1_048_576))
PROXY_TIMEOUT_SECONDS = float(os.getenv("PROXY_TIMEOUT_SECONDS", "10.0"))
FORWARD_SENSITIVE_HEADERS = _as_bool("FORWARD_SENSITIVE_HEADERS", False)
REDIS_HOST = os.getenv("REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
REDIS_DB = int(os.getenv("REDIS_DB", 0))
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
ADMIN_SESSION_SECRET = os.getenv("ADMIN_SESSION_SECRET", "")
ADMIN_SESSION_COOKIE_NAME = os.getenv("ADMIN_SESSION_COOKIE_NAME", "waf_admin_session")
ADMIN_SESSION_TTL_SECONDS = int(os.getenv("ADMIN_SESSION_TTL_SECONDS", 43200))
LOGIN_RATE_LIMIT_MAX = max(1, int(os.getenv("LOGIN_RATE_LIMIT_MAX", 5)))
LOGIN_RATE_LIMIT_WINDOW_SECONDS = max(30, int(os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)))
ADMIN_SESSION_SECURE = _as_bool("ADMIN_SESSION_SECURE")
# Administrative UI is loopback-only unless an explicit CIDR allowlist is configured.
ADMIN_ALLOWED_CIDRS = os.getenv("ADMIN_ALLOWED_CIDRS", "127.0.0.1/32,::1/128")
ADMIN_TRUSTED_PROXY_CIDRS = os.getenv("ADMIN_TRUSTED_PROXY_CIDRS", "")
ADMIN_TOTP_REQUIRED = _as_bool("ADMIN_TOTP_REQUIRED", False)
ADMIN_TOTP_SECRET = os.getenv("ADMIN_TOTP_SECRET", "").replace(" ", "").strip().upper()
ADMIN_ROLE = os.getenv("ADMIN_ROLE", "owner").strip().lower() or "owner"
PROMETHEUS_METRICS_PUBLIC = _as_bool("PROMETHEUS_METRICS_PUBLIC")
# DeepSeek settings (retained for backward compatibility)
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "")

# LLM Provider selection
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "ollama").strip().lower() or "ollama"  # "ollama" or "deepseek"
LLM_ENABLED = _as_bool("LLM_ENABLED", True)

# Ollama settings
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_ALLOWED_HOSTS = {
    item.strip().lower()
    for item in os.getenv(
        "OLLAMA_ALLOWED_HOSTS",
        "localhost,127.0.0.1,ollama,host.docker.internal",
    ).split(",")
    if item.strip()
}
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3:9b")

# DeepSeek settings (fallback)
DEEPSEEK_API_URL = os.getenv("DEEPSEEK_API_URL", "https://api.deepseek.com/chat/completions")

# Common LLM settings
LLM_DECISION_MODE = os.getenv("LLM_DECISION_MODE", "advisory").strip().lower() or "advisory"
LLM_BLOCKING_ENABLED = _as_bool("LLM_BLOCKING_ENABLED", False)
LLM_MIN_CONFIDENCE = float(os.getenv("LLM_MIN_CONFIDENCE", "0.92"))
LLM_REQUIRE_CORROBORATION = _as_bool("LLM_REQUIRE_CORROBORATION", True)
LLM_MIN_CORROBORATING_SIGNALS = int(os.getenv("LLM_MIN_CORROBORATING_SIGNALS", "1"))
LLM_ELIGIBLE_EVENT_TYPES = {
    item.strip().lower()
    for item in os.getenv("LLM_ELIGIBLE_EVENT_TYPES", "payload,auth,ssrf,jwt,api,behavior").split(",")
    if item.strip()
}
LLM_MODEL_NAME = os.getenv("LLM_MODEL_NAME", "llama3:9b")  # Updated default for Ollama
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "30.0"))  # Increased for local model
# إذا True: يُقيّد مراجعة LLM حصرياً بالفئات في LLM_ELIGIBLE_EVENT_TYPES
# إذا False (افتراضي): أي طلب SUSPICIOUS من كاشف غير-tooling مؤهل تلقائياً في gated_block
LLM_STRICT_CATEGORIES = _as_bool("LLM_STRICT_CATEGORIES", False)
TELEGRAM_ALERTS_ENABLED = _as_bool("TELEGRAM_ALERTS_ENABLED", False)
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
TELEGRAM_NOTIFY_ON_BLOCKED = _as_bool("TELEGRAM_NOTIFY_ON_BLOCKED", True)
TELEGRAM_NOTIFY_ON_SUSPICIOUS = _as_bool("TELEGRAM_NOTIFY_ON_SUSPICIOUS", False)
TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK = _as_bool("TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK", True)
TELEGRAM_MESSAGE_MAX_LENGTH = int(os.getenv("TELEGRAM_MESSAGE_MAX_LENGTH", "1800"))

_enabled_detectors = os.getenv("ENABLED_DETECTORS", "").strip()
ENABLED_DETECTORS = {
    item.strip().lower() for item in _enabled_detectors.split(",") if item.strip()
}
DETECTOR_OVERRIDES: dict[str, bool] = {}
DETECTOR_MODES: dict[str, str] = {}
DETECTOR_POLICY_VERSION = os.getenv("DETECTOR_POLICY_VERSION", "builtin-v1").strip()[:80] or "builtin-v1"
DETECTOR_ROLLOUTS: dict[str, int] = {}
VALID_DETECTOR_MODES = {"enforce", "monitor"}


def is_detector_enabled(detector_name: str) -> bool:
    name = detector_name.lower()
    if name in DETECTOR_OVERRIDES:
        return DETECTOR_OVERRIDES[name]
    if not ENABLED_DETECTORS:
        return True
    return name in ENABLED_DETECTORS


def set_detector_enabled(detector_name: str, enabled: bool) -> None:
    DETECTOR_OVERRIDES[detector_name.lower()] = bool(enabled)


def clear_detector_override(detector_name: str) -> None:
    DETECTOR_OVERRIDES.pop(detector_name.lower(), None)


def get_detector_overrides() -> dict[str, bool]:
    return dict(DETECTOR_OVERRIDES)


def normalize_detector_mode(mode: str | None) -> str:
    normalized = (mode or "enforce").strip().lower()
    if normalized not in VALID_DETECTOR_MODES:
        raise ValueError("detector mode must be enforce or monitor")
    return normalized


def get_detector_mode(detector_name: str) -> str:
    return DETECTOR_MODES.get(detector_name.lower(), "enforce")


def set_detector_mode(detector_name: str, mode: str) -> None:
    DETECTOR_MODES[detector_name.lower()] = normalize_detector_mode(mode)


def get_detector_modes() -> dict[str, str]:
    return dict(DETECTOR_MODES)


def normalize_rollout_percent(value: Any) -> int:
    try:
        return min(100, max(0, int(value)))
    except (TypeError, ValueError):
        raise ValueError("rollout percent must be an integer between 0 and 100")


def get_detector_rollouts() -> dict[str, int]:
    return dict(DETECTOR_ROLLOUTS)


def set_detector_rollout(detector_name: str, percent: int) -> None:
    DETECTOR_ROLLOUTS[detector_name.lower()] = normalize_rollout_percent(percent)


def clear_detector_rollout(detector_name: str) -> None:
    DETECTOR_ROLLOUTS.pop(detector_name.lower(), None)


def get_detector_policy_settings() -> dict[str, Any]:
    return {
        "version": DETECTOR_POLICY_VERSION,
        "detectors": {
            name: {"rollout_percent": percent}
            for name, percent in DETECTOR_ROLLOUTS.items()
        },
    }


def set_detector_policy_version(version: str) -> None:
    global DETECTOR_POLICY_VERSION
    normalized = str(version or "").strip()[:80]
    if not normalized:
        raise ValueError("policy version is required")
    DETECTOR_POLICY_VERSION = normalized


def admin_network_settings() -> dict[str, str]:
    return {
        "ADMIN_ALLOWED_CIDRS": ADMIN_ALLOWED_CIDRS,
        "ADMIN_TRUSTED_PROXY_CIDRS": ADMIN_TRUSTED_PROXY_CIDRS,
    }


def admin_auth_enabled() -> bool:
    base_enabled = bool(ADMIN_USERNAME and ADMIN_PASSWORD and ADMIN_SESSION_SECRET)
    if ADMIN_TOTP_REQUIRED and not ADMIN_TOTP_SECRET:
        return False
    return base_enabled


def admin_api_enabled() -> bool:
    return admin_auth_enabled()


def set_runtime_settings(
    *,
    ban_time: int,
    request_limit: int,
    time_window: int,
    prometheus_metrics_public: bool,
) -> None:
    global BAN_TIME
    global REQUEST_LIMIT
    global TIME_WINDOW
    global PROMETHEUS_METRICS_PUBLIC

    BAN_TIME = int(ban_time)
    REQUEST_LIMIT = int(request_limit)
    TIME_WINDOW = int(time_window)
    PROMETHEUS_METRICS_PUBLIC = bool(prometheus_metrics_public)


def get_runtime_settings() -> dict:
    return {
        "BAN_TIME": BAN_TIME,
        "REQUEST_LIMIT": REQUEST_LIMIT,
        "TIME_WINDOW": TIME_WINDOW,
        "MAX_BODY_BYTES": MAX_BODY_BYTES,
        "PROXY_TIMEOUT_SECONDS": PROXY_TIMEOUT_SECONDS,
        "LOGIN_RATE_LIMIT_MAX": LOGIN_RATE_LIMIT_MAX,
        "LOGIN_RATE_LIMIT_WINDOW_SECONDS": LOGIN_RATE_LIMIT_WINDOW_SECONDS,
        "FORWARD_SENSITIVE_HEADERS": FORWARD_SENSITIVE_HEADERS,
        "REDIS_HOST": REDIS_HOST,
        "REDIS_PORT": REDIS_PORT,
        "REDIS_DB": REDIS_DB,
        "PROMETHEUS_METRICS_PUBLIC": PROMETHEUS_METRICS_PUBLIC,
        "ADMIN_USERNAME": ADMIN_USERNAME,
        "ADMIN_ROLE": ADMIN_ROLE,
        "ADMIN_AUTH_ENABLED": admin_auth_enabled(),
        "ADMIN_API_ENABLED": admin_api_enabled(),
        "ADMIN_ALLOWED_CIDRS": ADMIN_ALLOWED_CIDRS,
        "ADMIN_TRUSTED_PROXY_CIDRS": ADMIN_TRUSTED_PROXY_CIDRS,
        "DETECTOR_MODES": get_detector_modes(),
        "DETECTOR_POLICY_VERSION": DETECTOR_POLICY_VERSION,
        "DETECTOR_ROLLOUTS": get_detector_rollouts(),
    }


def load_persisted_settings() -> None:
    """Load non-secret runtime overrides after the database is initialized."""
    try:
        from waf.core.admin_store import get_all_persisted_settings

        saved = get_all_persisted_settings()
    except Exception:
        return

    runtime = saved.get("runtime") or {}
    if runtime:
        try:
            set_runtime_settings(
                ban_time=int(runtime.get("BAN_TIME", BAN_TIME)),
                request_limit=int(runtime.get("REQUEST_LIMIT", REQUEST_LIMIT)),
                time_window=int(runtime.get("TIME_WINDOW", TIME_WINDOW)),
                prometheus_metrics_public=bool(runtime.get("PROMETHEUS_METRICS_PUBLIC", PROMETHEUS_METRICS_PUBLIC)),
            )
        except (TypeError, ValueError) as exc:
            logger.warning("Ignoring invalid persisted runtime settings: %s", type(exc).__name__)

    llm = saved.get("llm") or {}
    if llm:
        try:
            set_llm_settings(
                enabled=bool(llm.get("enabled", LLM_ENABLED)),
                mode=str(llm.get("mode", LLM_DECISION_MODE)),
                blocking_enabled=bool(llm.get("blocking_enabled", LLM_BLOCKING_ENABLED)),
                min_confidence=float(llm.get("min_confidence", LLM_MIN_CONFIDENCE)),
                require_corroboration=bool(llm.get("require_corroboration", LLM_REQUIRE_CORROBORATION)),
                min_corroborating_signals=int(llm.get("min_corroborating_signals", LLM_MIN_CORROBORATING_SIGNALS)),
                eligible_event_types=set(llm.get("eligible_event_types", LLM_ELIGIBLE_EVENT_TYPES)),
                model_name=str(llm.get("model_name", LLM_MODEL_NAME)),
                timeout_seconds=float(llm.get("timeout_seconds", LLM_TIMEOUT_SECONDS)),
                provider=llm.get("provider", LLM_PROVIDER),
                ollama_base_url=llm.get("ollama_base_url", OLLAMA_BASE_URL),
                strict_categories=bool(llm.get("strict_categories", LLM_STRICT_CATEGORIES)),
            )
        except (TypeError, ValueError) as exc:
            logger.warning("Ignoring invalid persisted LLM settings: %s", type(exc).__name__)

    telegram = saved.get("telegram") or {}
    if telegram:
        try:
            set_telegram_settings(
                enabled=bool(telegram.get("enabled", TELEGRAM_ALERTS_ENABLED)),
                chat_id=str(telegram.get("chat_id", TELEGRAM_CHAT_ID)),
                notify_on_blocked=bool(telegram.get("notify_on_blocked", TELEGRAM_NOTIFY_ON_BLOCKED)),
                notify_on_suspicious=bool(telegram.get("notify_on_suspicious", TELEGRAM_NOTIFY_ON_SUSPICIOUS)),
                notify_on_llm_gated_block=bool(telegram.get("notify_on_llm_gated_block", TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK)),
                message_max_length=int(telegram.get("message_max_length", TELEGRAM_MESSAGE_MAX_LENGTH)),
            )
        except (TypeError, ValueError) as exc:
            logger.warning("Ignoring invalid persisted Telegram settings: %s", type(exc).__name__)

    global DETECTOR_OVERRIDES
    detector_overrides = saved.get("detector_overrides")
    if isinstance(detector_overrides, dict):
        DETECTOR_OVERRIDES = {str(key): bool(value) for key, value in detector_overrides.items()}

    global DETECTOR_MODES
    detector_modes = saved.get("detector_modes")
    if isinstance(detector_modes, dict):
        DETECTOR_MODES = {
            str(key).lower(): str(value).strip().lower()
            for key, value in detector_modes.items()
            if str(value).strip().lower() in VALID_DETECTOR_MODES
        }

    global DETECTOR_POLICY_VERSION
    policy = saved.get("detector_policy")
    if isinstance(policy, dict):
        try:
            set_detector_policy_version(str(policy.get("version", DETECTOR_POLICY_VERSION)))
            detector_rollouts = policy.get("detectors") or {}
            global DETECTOR_ROLLOUTS
            if isinstance(detector_rollouts, dict):
                DETECTOR_ROLLOUTS = {
                    str(name).lower(): normalize_rollout_percent((value or {}).get("rollout_percent", 100))
                    for name, value in detector_rollouts.items()
                    if isinstance(value, dict)
                }
        except (TypeError, ValueError) as exc:
            logger.warning("Ignoring invalid persisted detector policy: %s", type(exc).__name__)

    sensitive_paths = saved.get("sensitive_paths")
    if isinstance(sensitive_paths, dict):
        try:
            from waf.core.path_sensitivity import replace_sensitive_paths

            replace_sensitive_paths(sensitive_paths)
        except (TypeError, ValueError, KeyError) as exc:
            logger.warning("Ignoring invalid persisted sensitive paths: %s", type(exc).__name__)


def persist_settings(section: str, value: Any, updated_by: str | None = None) -> None:
    """Persist a sanitized settings section without exposing secrets."""
    from waf.core.admin_store import set_persisted_setting

    set_persisted_setting(section, value, updated_by=updated_by)


def set_llm_api_key(value: str) -> None:
    global DEEPSEEK_API_KEY
    DEEPSEEK_API_KEY = value.strip()


def masked_llm_api_key() -> str:
    if not DEEPSEEK_API_KEY:
        return ""
    if len(DEEPSEEK_API_KEY) <= 8:
        return "*" * len(DEEPSEEK_API_KEY)
    return f"{DEEPSEEK_API_KEY[:4]}...{DEEPSEEK_API_KEY[-4:]}"


def set_llm_settings(
    *,
    enabled: bool = True,
    mode: str,
    blocking_enabled: bool,
    min_confidence: float,
    require_corroboration: bool,
    min_corroborating_signals: int,
    eligible_event_types: set[str],
    model_name: str,
    timeout_seconds: float,
    provider: str | None = None,
    ollama_base_url: str | None = None,
    strict_categories: bool | None = None,
) -> None:
    global LLM_DECISION_MODE
    global LLM_BLOCKING_ENABLED
    global LLM_MIN_CONFIDENCE
    global LLM_REQUIRE_CORROBORATION
    global LLM_MIN_CORROBORATING_SIGNALS
    global LLM_ELIGIBLE_EVENT_TYPES
    global LLM_MODEL_NAME
    global LLM_TIMEOUT_SECONDS
    global LLM_PROVIDER
    global LLM_ENABLED
    global OLLAMA_BASE_URL
    global LLM_STRICT_CATEGORIES

    if provider is not None:
        normalized_provider = provider.strip().lower()
        if normalized_provider in {"ollama", "deepseek"}:
            LLM_PROVIDER = normalized_provider
    if ollama_base_url is not None and ollama_base_url.strip():
        candidate = ollama_base_url.strip()
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        if (
            len(candidate) > 2048
            or parsed.scheme not in {"http", "https"}
            or not host
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or host not in OLLAMA_ALLOWED_HOSTS
        ):
            raise ValueError("ollama_base_url must use an allowed HTTP(S) host without credentials or query data")
        OLLAMA_BASE_URL = candidate.rstrip("/")

    LLM_ENABLED = bool(enabled)
    LLM_DECISION_MODE = mode
    LLM_BLOCKING_ENABLED = bool(blocking_enabled)
    LLM_MIN_CONFIDENCE = float(min_confidence)
    LLM_REQUIRE_CORROBORATION = bool(require_corroboration)
    LLM_MIN_CORROBORATING_SIGNALS = int(min_corroborating_signals)
    LLM_ELIGIBLE_EVENT_TYPES = {item.lower() for item in eligible_event_types if item}
    LLM_MODEL_NAME = model_name.strip()
    LLM_TIMEOUT_SECONDS = float(timeout_seconds)
    if strict_categories is not None:
        LLM_STRICT_CATEGORIES = bool(strict_categories)


def llm_review_enabled() -> bool:
    if not LLM_ENABLED:
        return False
    if LLM_PROVIDER == "ollama":
        return bool(LLM_DECISION_MODE in {"advisory", "shadow", "gated_block"})
    else:  # deepseek
        return bool(DEEPSEEK_API_KEY and LLM_DECISION_MODE in {"advisory", "shadow", "gated_block"})


def get_llm_settings() -> dict:
    settings_dict = {
        "enabled": LLM_ENABLED,
        "provider": LLM_PROVIDER,
        "mode": LLM_DECISION_MODE,
        "blocking_enabled": LLM_BLOCKING_ENABLED,
        "min_confidence": LLM_MIN_CONFIDENCE,
        "require_corroboration": LLM_REQUIRE_CORROBORATION,
        "min_corroborating_signals": LLM_MIN_CORROBORATING_SIGNALS,
        "eligible_event_types": sorted(LLM_ELIGIBLE_EVENT_TYPES),
        "model_name": LLM_MODEL_NAME,
        "timeout_seconds": LLM_TIMEOUT_SECONDS,
        "strict_categories": LLM_STRICT_CATEGORIES,
        "review_enabled": llm_review_enabled(),
    }
    
    if LLM_PROVIDER == "ollama":
        settings_dict.update({
            "base_url": OLLAMA_BASE_URL,
            "model": OLLAMA_MODEL,
        })
    else:  # deepseek
        settings_dict.update({
            "api_key_masked": masked_llm_api_key(),
            "api_key_configured": bool(DEEPSEEK_API_KEY),
            "api_url": DEEPSEEK_API_URL,
        })
    
    return settings_dict


def set_telegram_bot_token(value: str) -> None:
    global TELEGRAM_BOT_TOKEN
    TELEGRAM_BOT_TOKEN = value.strip()


def mask_secret(value: str, *, keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix:
        return "*" * len(value)
    return f"{value[:keep_prefix]}...{value[-keep_suffix:]}"


def masked_telegram_bot_token() -> str:
    return mask_secret(TELEGRAM_BOT_TOKEN)


def masked_telegram_chat_id() -> str:
    return mask_secret(TELEGRAM_CHAT_ID, keep_prefix=2, keep_suffix=2)


def set_telegram_settings(
    *,
    enabled: bool,
    chat_id: str,
    notify_on_blocked: bool,
    notify_on_suspicious: bool,
    notify_on_llm_gated_block: bool,
    message_max_length: int,
) -> None:
    global TELEGRAM_ALERTS_ENABLED
    global TELEGRAM_CHAT_ID
    global TELEGRAM_NOTIFY_ON_BLOCKED
    global TELEGRAM_NOTIFY_ON_SUSPICIOUS
    global TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK
    global TELEGRAM_MESSAGE_MAX_LENGTH

    TELEGRAM_ALERTS_ENABLED = bool(enabled)
    TELEGRAM_CHAT_ID = chat_id.strip()
    TELEGRAM_NOTIFY_ON_BLOCKED = bool(notify_on_blocked)
    TELEGRAM_NOTIFY_ON_SUSPICIOUS = bool(notify_on_suspicious)
    TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK = bool(notify_on_llm_gated_block)
    TELEGRAM_MESSAGE_MAX_LENGTH = int(message_max_length)


def telegram_alerting_enabled() -> bool:
    return bool(TELEGRAM_ALERTS_ENABLED and TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID)


def get_telegram_settings() -> dict:
    return {
        "enabled": TELEGRAM_ALERTS_ENABLED,
        "bot_token_masked": masked_telegram_bot_token(),
        "bot_token_configured": bool(TELEGRAM_BOT_TOKEN),
        "chat_id_masked": masked_telegram_chat_id(),
        "chat_id_configured": bool(TELEGRAM_CHAT_ID),
        "notify_on_blocked": TELEGRAM_NOTIFY_ON_BLOCKED,
        "notify_on_suspicious": TELEGRAM_NOTIFY_ON_SUSPICIOUS,
        "notify_on_llm_gated_block": TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK,
        "message_max_length": TELEGRAM_MESSAGE_MAX_LENGTH,
        "delivery_enabled": telegram_alerting_enabled(),
    }
