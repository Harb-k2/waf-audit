import time
from waf.core.redis_client import redis_db, safe_redis_call

COMBINED_PREFIX = "combined:"
WINDOW = 30
THRESHOLD = 3


def track_combined_block(ip: str):
    key = f"{COMBINED_PREFIX}{ip}"
    now = time.time()

    def _run():
        pipe = redis_db.pipeline()
        pipe.zremrangebyscore(key, 0, now - WINDOW)
        pipe.zadd(key, {str(now): now})
        pipe.expire(key, WINDOW)
        pipe.execute()

    safe_redis_call(_run)


def should_ban(ip: str) -> bool:
    key = f"{COMBINED_PREFIX}{ip}"
    now = time.time()

    def _run():
        pipe = redis_db.pipeline()
        pipe.zremrangebyscore(key, 0, now - WINDOW)
        pipe.zcard(key)
        result = pipe.execute()
        count = result[-1]
        return count >= THRESHOLD

    return safe_redis_call(_run, default=False)


def reset_combined_history(ip: str):
    safe_redis_call(lambda: redis_db.delete(f"{COMBINED_PREFIX}{ip}"))
