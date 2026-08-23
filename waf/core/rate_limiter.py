import time
from waf.core.redis_client import redis_db, safe_redis_call
from waf.config import settings

RATE_PREFIX = "rate:"


def is_rate_limited(ip: str) -> bool:
    key = f"{RATE_PREFIX}{ip}"
    now = time.time()

    def _run():
        pipe = redis_db.pipeline()
        pipe.zremrangebyscore(key, 0, now - settings.TIME_WINDOW)
        pipe.zadd(key, {str(now): now})
        pipe.zcard(key)
        pipe.expire(key, settings.TIME_WINDOW)
        _, _, count, _ = pipe.execute()
        return count > settings.REQUEST_LIMIT

    return safe_redis_call(_run, default=False)


def reset_rate_limit(ip: str) -> bool:
    deleted = safe_redis_call(lambda: redis_db.delete(f"{RATE_PREFIX}{ip}"), default=0)
    return deleted > 0
