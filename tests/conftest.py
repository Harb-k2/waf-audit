import fnmatch
import time

import pytest

from waf.config import settings
from waf.observability.metrics import metrics_registry


class FakePipeline:
    def __init__(self, redis_obj):
        self.redis_obj = redis_obj
        self.operations = []

    def zremrangebyscore(self, key, minimum, maximum):
        self.operations.append(("zremrangebyscore", key, minimum, maximum))
        return self

    def zadd(self, key, mapping):
        self.operations.append(("zadd", key, mapping))
        return self

    def zcard(self, key):
        self.operations.append(("zcard", key))
        return self

    def expire(self, key, seconds):
        self.operations.append(("expire", key, seconds))
        return self

    def execute(self):
        results = []
        for op in self.operations:
            name = op[0]
            if name == "zremrangebyscore":
                results.append(self.redis_obj.zremrangebyscore(op[1], op[2], op[3]))
            elif name == "zadd":
                results.append(self.redis_obj.zadd(op[1], op[2]))
            elif name == "zcard":
                results.append(self.redis_obj.zcard(op[1]))
            elif name == "expire":
                results.append(self.redis_obj.expire(op[1], op[2]))
        self.operations.clear()
        return results


class FakeRedis:
    def __init__(self):
        self.sorted_sets = {}
        self.values = {}

    def _cleanup(self, key):
        items = self.sorted_sets.setdefault(key, [])
        now = time.time()
        self.sorted_sets[key] = [(member, score) for member, score in items if score >= now - 3600]

    def pipeline(self):
        return FakePipeline(self)

    def zremrangebyscore(self, key, minimum, maximum):
        items = self.sorted_sets.get(key, [])
        kept = [(member, score) for member, score in items if not (minimum <= score <= maximum)]
        removed = len(items) - len(kept)
        self.sorted_sets[key] = kept
        return removed

    def zadd(self, key, mapping):
        items = self.sorted_sets.setdefault(key, [])
        for member, score in mapping.items():
            items = [(m, s) for m, s in items if m != member]
            items.append((member, score))
        self.sorted_sets[key] = items
        return len(mapping)

    def zcard(self, key):
        return len(self.sorted_sets.get(key, []))

    def expire(self, key, seconds):
        return True

    def zrange(self, key, start, end):
        items = sorted(self.sorted_sets.get(key, []), key=lambda item: item[1])
        members = [member for member, _score in items]
        if end == -1:
            return members[start:]
        return members[start : end + 1]

    def delete(self, key):
        deleted = 0
        if key in self.sorted_sets:
            del self.sorted_sets[key]
            deleted += 1
        if key in self.values:
            del self.values[key]
            deleted += 1
        return deleted

    def setex(self, key, duration, value):
        self.values[key] = value
        return True

    def exists(self, key):
        return 1 if key in self.values else 0

    def keys(self, pattern):
        return [key for key in self.values if fnmatch.fnmatch(key, pattern)]

    def get(self, key):
        return self.values.get(key)

    def ping(self):
        return True


@pytest.fixture
def fake_redis(monkeypatch):
    fake = FakeRedis()

    import waf.core.ban_manager as ban_manager
    import waf.core.combined_guard as combined_guard
    import waf.core.detectors.behavioral as behavioral
    import waf.core.rate_limiter as rate_limiter
    import waf.core.redis_client as redis_client

    monkeypatch.setattr(redis_client, "redis_db", fake)
    monkeypatch.setattr(behavioral, "redis_db", fake)
    monkeypatch.setattr(rate_limiter, "redis_db", fake)
    monkeypatch.setattr(ban_manager, "redis_db", fake)
    monkeypatch.setattr(combined_guard, "redis_db", fake)
    return fake


@pytest.fixture
def admin_credentials(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_USERNAME", "admin")
    monkeypatch.setattr(settings, "ADMIN_PASSWORD", "change-me")
    monkeypatch.setattr(settings, "ADMIN_SESSION_SECRET", "test-session-secret")
    monkeypatch.setattr(settings, "ADMIN_SESSION_COOKIE_NAME", "waf_admin_session")
    monkeypatch.setattr(settings, "ADMIN_SESSION_TTL_SECONDS", 3600)
    monkeypatch.setattr(settings, "ADMIN_SESSION_SECURE", False)
    return {
        "username": "admin",
        "password": "change-me",
        "cookie_name": "waf_admin_session",
    }


@pytest.fixture(autouse=True)
def reset_metrics_registry():
    metrics_registry.reset()
    yield
    metrics_registry.reset()


@pytest.fixture(autouse=True)
def reset_detector_overrides():
    settings.DETECTOR_OVERRIDES.clear()
    yield
    settings.DETECTOR_OVERRIDES.clear()


@pytest.fixture(autouse=True)
def reset_detector_modes():
    original = dict(getattr(settings, "DETECTOR_MODES", {}))
    settings.DETECTOR_MODES.clear()
    settings.DETECTOR_MODES.update({name: "enforce" for name in original})
    yield
    settings.DETECTOR_MODES.clear()
    settings.DETECTOR_MODES.update(original)


@pytest.fixture(autouse=True)
def reset_llm_settings():
    original = {
        "DEEPSEEK_API_KEY": settings.DEEPSEEK_API_KEY,
        "LLM_PROVIDER": settings.LLM_PROVIDER,
        "LLM_DECISION_MODE": settings.LLM_DECISION_MODE,
        "LLM_BLOCKING_ENABLED": settings.LLM_BLOCKING_ENABLED,
        "LLM_MIN_CONFIDENCE": settings.LLM_MIN_CONFIDENCE,
        "LLM_REQUIRE_CORROBORATION": settings.LLM_REQUIRE_CORROBORATION,
        "LLM_MIN_CORROBORATING_SIGNALS": settings.LLM_MIN_CORROBORATING_SIGNALS,
        "LLM_ELIGIBLE_EVENT_TYPES": set(settings.LLM_ELIGIBLE_EVENT_TYPES),
        "LLM_MODEL_NAME": settings.LLM_MODEL_NAME,
        "LLM_TIMEOUT_SECONDS": settings.LLM_TIMEOUT_SECONDS,
        "DEEPSEEK_API_URL": settings.DEEPSEEK_API_URL,
    }
    # افتراضياً نُعطّل LLM في الاختبارات حتى لا تستدعي خدمة حقيقية (Ollama/DeepSeek).
    # الاختبارات التي تحتاج LLM تضبط LLM_PROVIDER + المفاتيح صراحةً.
    settings.LLM_PROVIDER = "deepseek"
    settings.DEEPSEEK_API_KEY = ""
    yield
    settings.DEEPSEEK_API_KEY = original["DEEPSEEK_API_KEY"]
    settings.LLM_PROVIDER = original["LLM_PROVIDER"]
    settings.LLM_DECISION_MODE = original["LLM_DECISION_MODE"]
    settings.LLM_BLOCKING_ENABLED = original["LLM_BLOCKING_ENABLED"]
    settings.LLM_MIN_CONFIDENCE = original["LLM_MIN_CONFIDENCE"]
    settings.LLM_REQUIRE_CORROBORATION = original["LLM_REQUIRE_CORROBORATION"]
    settings.LLM_MIN_CORROBORATING_SIGNALS = original["LLM_MIN_CORROBORATING_SIGNALS"]
    settings.LLM_ELIGIBLE_EVENT_TYPES = original["LLM_ELIGIBLE_EVENT_TYPES"]
    settings.LLM_MODEL_NAME = original["LLM_MODEL_NAME"]
    settings.LLM_TIMEOUT_SECONDS = original["LLM_TIMEOUT_SECONDS"]
    settings.DEEPSEEK_API_URL = original["DEEPSEEK_API_URL"]


@pytest.fixture(autouse=True)
def reset_telegram_settings():
    original = {
        "TELEGRAM_ALERTS_ENABLED": settings.TELEGRAM_ALERTS_ENABLED,
        "TELEGRAM_BOT_TOKEN": settings.TELEGRAM_BOT_TOKEN,
        "TELEGRAM_CHAT_ID": settings.TELEGRAM_CHAT_ID,
        "TELEGRAM_NOTIFY_ON_BLOCKED": settings.TELEGRAM_NOTIFY_ON_BLOCKED,
        "TELEGRAM_NOTIFY_ON_SUSPICIOUS": settings.TELEGRAM_NOTIFY_ON_SUSPICIOUS,
        "TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK": settings.TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK,
        "TELEGRAM_MESSAGE_MAX_LENGTH": settings.TELEGRAM_MESSAGE_MAX_LENGTH,
    }
    yield
    settings.TELEGRAM_ALERTS_ENABLED = original["TELEGRAM_ALERTS_ENABLED"]
    settings.TELEGRAM_BOT_TOKEN = original["TELEGRAM_BOT_TOKEN"]
    settings.TELEGRAM_CHAT_ID = original["TELEGRAM_CHAT_ID"]
    settings.TELEGRAM_NOTIFY_ON_BLOCKED = original["TELEGRAM_NOTIFY_ON_BLOCKED"]
    settings.TELEGRAM_NOTIFY_ON_SUSPICIOUS = original["TELEGRAM_NOTIFY_ON_SUSPICIOUS"]
    settings.TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK = original["TELEGRAM_NOTIFY_ON_LLM_GATED_BLOCK"]
    settings.TELEGRAM_MESSAGE_MAX_LENGTH = original["TELEGRAM_MESSAGE_MAX_LENGTH"]
