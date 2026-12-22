"""Rate-limit backend selection.

Redis is required in production. The memory backend exists solely for an
explicit development configuration and must not be used across workers.
"""
from collections import defaultdict, deque
import time


class MemoryRateLimiter:
    mode = "development-memory"
    def __init__(self): self._windows = defaultdict(deque)
    def allow(self, key, limit, seconds):
        now, events = time.monotonic(), self._windows[key]
        while events and events[0] <= now - seconds: events.popleft()
        if len(events) >= limit: return False
        events.append(now); return True

    def healthy(self):
        """Expose the backend state to readiness checks without mutating it."""
        return True


class RedisRateLimiter:
    mode = "redis"
    def __init__(self, url):
        import redis
        self.client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=2)
        self.client.ping()
    def allow(self, key, limit, seconds):
        bucket = f"cyberdefense:rate:{key}:{int(time.time() // seconds)}"
        with self.client.pipeline() as pipeline:
            pipeline.incr(bucket); pipeline.expire(bucket, seconds + 1)
            count, _ = pipeline.execute()
        return count <= limit

    def healthy(self):
        """Confirm the shared production limiter remains reachable."""
        return bool(self.client.ping())


def build_rate_limiter(environment, redis_url, allow_memory):
    if redis_url: return RedisRateLimiter(redis_url)
    if environment == "production" or not allow_memory:
        raise RuntimeError("REDIS_URL is required unless CYBERDEFENSE_ALLOW_MEMORY_LIMITER=true in development.")
    return MemoryRateLimiter()
