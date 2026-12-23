"""Sliding-window counters for aggregations and correlations.

Windows use *event time*, so replaying old logs detects the same attacks. The Redis
store lets several workers share state; the in-memory store serves tests and rule dry-runs.
"""

from collections import defaultdict
from typing import Protocol

from redis.asyncio import Redis

# Members are pruned only once they are this much older than the window. Counting still uses
# the exact window, so an event a few minutes ahead (clock skew, which the worker clamps to
# 10 minutes) no longer evicts the members other hosts are still counting.
PRUNE_SLACK = 900.0


class WindowStore(Protocol):
    async def add(self, key: str, member: str, ts: float, window: float) -> int:
        """Record `member` at `ts` and return how many members fall in (ts - window, ts]."""
        ...

    async def count(self, key: str, since: float, until: float) -> int: ...


class MemoryWindowStore:
    def __init__(self) -> None:
        self._data: dict[str, dict[str, float]] = defaultdict(dict)

    async def add(self, key: str, member: str, ts: float, window: float) -> int:
        bucket = self._data[key]
        bucket[member] = max(ts, bucket.get(member, ts))
        cutoff = ts - window
        for old in [m for m, t in bucket.items() if t <= cutoff - PRUNE_SLACK]:
            del bucket[old]
        return sum(1 for t in bucket.values() if cutoff < t <= ts)

    async def count(self, key: str, since: float, until: float) -> int:
        return sum(1 for t in self._data.get(key, {}).values() if since < t <= until)


class RedisWindowStore:
    def __init__(self, redis: Redis, prefix: str = "sentinel:win:") -> None:
        self.redis = redis
        self.prefix = prefix

    async def add(self, key: str, member: str, ts: float, window: float) -> int:
        k = self.prefix + key
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.zadd(k, {member: ts}, gt=True)
            pipe.zremrangebyscore(k, "-inf", ts - window - PRUNE_SLACK)
            pipe.zcount(k, f"({ts - window}", ts)
            pipe.expire(k, int(window * 2 + PRUNE_SLACK) + 60)
            result = await pipe.execute()
        return int(result[2])

    async def count(self, key: str, since: float, until: float) -> int:
        return int(await self.redis.zcount(self.prefix + key, f"({since}", until))
