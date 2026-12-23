"""Redis Streams buffer between ingestion and detection.

Ingestion only validates and enqueues, so a burst of attack traffic cannot overload the
API; detectors consume through a consumer group, acknowledge after the batch is stored
and reclaim messages left pending by a crashed worker.
"""

import json
from dataclasses import asdict, dataclass
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import ResponseError

from sentinel.config import get_settings


@dataclass(slots=True)
class RawRecord:
    line: str
    source_type: str
    host: str | None = None
    agent_id: str | None = None
    received_at: str | None = None


class RawQueue:
    def __init__(self, redis: Redis) -> None:
        settings = get_settings()
        self.redis = redis
        self.stream = settings.stream_name
        self.group = settings.stream_group
        self.maxlen = settings.stream_maxlen

    async def publish(self, records: list[RawRecord]) -> int:
        if not records:
            return 0
        async with self.redis.pipeline(transaction=False) as pipe:
            for rec in records:
                pipe.xadd(
                    self.stream,
                    {"d": json.dumps(asdict(rec), separators=(",", ":"))},
                    maxlen=self.maxlen,
                    approximate=True,
                )
            await pipe.execute()
        return len(records)

    async def ensure_group(self) -> None:
        try:
            await self.redis.xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    @staticmethod
    def _decode(entries: list[Any]) -> list[tuple[str, RawRecord]]:
        out: list[tuple[str, RawRecord]] = []
        for msg_id, fields in entries:
            raw = fields.get(b"d") or fields.get("d")
            mid = msg_id.decode() if isinstance(msg_id, bytes) else msg_id
            try:
                out.append((mid, RawRecord(**json.loads(raw))))
            except (TypeError, ValueError):
                out.append((mid, RawRecord(line=str(raw), source_type="syslog")))
        return out

    async def read(
        self, consumer: str, count: int = 500, block_ms: int = 1000
    ) -> list[tuple[str, RawRecord]]:
        resp = await self.redis.xreadgroup(
            self.group, consumer, {self.stream: ">"}, count=count, block=block_ms
        )
        if not resp:
            return []
        _, entries = resp[0]  # type: ignore[index]
        return self._decode(entries)  # type: ignore[arg-type]

    async def reclaim(
        self, consumer: str, idle_ms: int = 60_000, count: int = 500
    ) -> list[tuple[str, RawRecord]]:
        resp = await self.redis.xautoclaim(
            self.stream, self.group, consumer, min_idle_time=idle_ms, start_id="0-0", count=count
        )
        return self._decode(resp[1])

    async def deliveries(self, ids: list[str]) -> dict[str, int]:
        """How many times each pending message has been delivered (XPENDING)."""
        if not ids:
            return {}
        out: dict[str, int] = {}
        for mid in ids:
            rows = await self.redis.xpending_range(
                self.stream, self.group, min=mid, max=mid, count=1
            )
            for row in rows:
                raw_id = row["message_id"]
                key = raw_id.decode() if isinstance(raw_id, bytes) else str(raw_id)
                out[key] = int(row["times_delivered"])
        return out

    async def dead_letter(self, mid: str, rec: RawRecord, error: str) -> None:
        """Park a message that keeps failing, with the reason, and take it off the queue."""
        settings = get_settings()
        payload = {"id": mid, "error": error[:500], "record": asdict(rec)}
        await self.redis.xadd(
            settings.dead_letter_stream,
            {"d": json.dumps(payload, separators=(",", ":"))},
            maxlen=10_000,
            approximate=True,
        )
        await self.ack([mid])

    async def ack(self, ids: list[str]) -> None:
        if ids:
            await self.redis.xack(self.stream, self.group, *ids)

    async def lag(self) -> int:
        try:
            groups = await self.redis.xinfo_groups(self.stream)
        except ResponseError:
            return 0
        for g in groups:
            name = g.get("name")
            if (name.decode() if isinstance(name, bytes) else name) == self.group:
                return int(g.get("lag") or 0) + int(g.get("pending") or 0)
        return 0
