import time
from waf.core.redis_client import redis_db, safe_redis_call

BAN_PREFIX = "ban:"


def ban_ip(ip: str, duration: int):
    expire_time = time.time() + duration
    safe_redis_call(lambda: redis_db.setex(f"{BAN_PREFIX}{ip}", duration, str(expire_time)))


def is_banned(ip: str) -> bool:
    return safe_redis_call(lambda: redis_db.exists(f"{BAN_PREFIX}{ip}") == 1, default=False)


def unban_ip(ip: str) -> bool:
    deleted = safe_redis_call(lambda: redis_db.delete(f"{BAN_PREFIX}{ip}"), default=0)
    return deleted > 0


def get_banned_ips() -> dict:
    def _read_bans() -> dict:
        keys = list(redis_db.scan_iter(match=f"{BAN_PREFIX}*", count=100))
        if not keys:
            return {}
        pipe = redis_db.pipeline()
        for key in keys:
            pipe.get(key)
        values = pipe.execute()
        return {
            key.replace(BAN_PREFIX, "", 1): value
            for key, value in zip(keys, values)
            if value is not None
        }

    return safe_redis_call(_read_bans, default={})
