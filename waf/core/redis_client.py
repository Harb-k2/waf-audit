import redis
from redis.backoff import NoBackoff
from redis.retry import Retry

from waf.config import settings
from waf.core.runtime_status import mark_component_degraded, mark_component_healthy

redis_db = redis.Redis(
    host=settings.REDIS_HOST,
    port=settings.REDIS_PORT,
    db=settings.REDIS_DB,
    decode_responses=True,
    socket_connect_timeout=0.05,
    socket_timeout=0.05,
    retry=Retry(NoBackoff(), 0),
)


def safe_redis_call(func, default=None):
    try:
        result = func()
        mark_component_healthy("redis")
        return result
    except Exception as exc:
        mark_component_degraded("redis", exc)
        return default
