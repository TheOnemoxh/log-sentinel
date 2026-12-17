"""Detection worker: stream -> parse -> store -> rules -> alerts -> notifications."""

import asyncio
import contextlib
import json
import os
import socket
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel.config import Settings, get_settings
from sentinel.detection.engine import Detection, Engine
from sentinel.detection.rules import load_rules
from sentinel.detection.store import RedisWindowStore
from sentinel.events import Event
from sentinel.metrics import (
    ALERTS_CREATED,
    DETECTION_LATENCY,
    DETECTIONS,
    EVENTS_PROCESSED,
    QUEUE_LAG,
)
from sentinel.ml.job import score_recent
from sentinel.ml.model import AnomalyModel
from sentinel.parsers import parse_line
from sentinel.services.alerts import (
    AlertCandidate,
    alert_to_dict,
    record_rule_hits,
    upsert_alert,
)
from sentinel.services.notify import send_webhooks
from sentinel.services.queue import RawQueue, RawRecord
from sentinel.services.rule_state import enabled_rule_ids, sync_rule_state
from sentinel.services.storage import drop_old_partitions, ensure_partitions, store_events

log = structlog.get_logger()


def to_event(rec: RawRecord) -> Event:
    event = parse_line(rec.line, rec.source_type, host=rec.host)
    if rec.agent_id:
        with contextlib.suppress(ValueError):
            event.agent_id = uuid.UUID(rec.agent_id)
    return event


class Worker:
    def __init__(
        self,
        redis: Redis,
        sessionmaker: async_sessionmaker[AsyncSession],
        settings: Settings | None = None,
        consumer: str | None = None,
        http: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.redis = redis
        self.sessionmaker = sessionmaker
        self.queue = RawQueue(redis)
        self.consumer = consumer or f"{socket.gethostname()}-{os.getpid()}"
        self.http = http or httpx.AsyncClient()
        self.rules = load_rules(self.settings.rules_dir)
        self.engine = Engine(self.rules, RedisWindowStore(redis), enabled=set())
        self.model: AnomalyModel | None = None
        self._rules_mtime = self._dir_mtime()
        self._stop = asyncio.Event()

    def _dir_mtime(self) -> float:
        paths = list(self.settings.rules_dir.rglob("*.y*ml"))
        return max((p.stat().st_mtime for p in paths), default=0.0)

    async def setup(self) -> None:
        await self.queue.ensure_group()
        async with self.sessionmaker.begin() as session:
            self.engine.set_enabled(await sync_rule_state(session, self.rules))
            await ensure_partitions(session)
        self.model = AnomalyModel.load(self.settings.model_path)
        log.info(
            "worker.ready",
            rules=len(self.rules),
            enabled=len(self.engine.enabled),
            model=self.model.version if self.model else None,
        )

    async def refresh_rules(self) -> None:
        """Hot-reload rule files on change and pick up enable/disable toggles from the API."""
        mtime = self._dir_mtime()
        if mtime != self._rules_mtime:
            try:
                rules = load_rules(self.settings.rules_dir)
            except ValueError as exc:  # keep running with the last good rule set
                log.error("rules.reload_failed", error=str(exc))
            else:
                self.rules = rules
                self._rules_mtime = mtime
                async with self.sessionmaker.begin() as session:
                    enabled = await sync_rule_state(session, rules)
                self.engine.set_rules(rules, enabled)
                log.info("rules.reloaded", rules=len(rules))
                return
        async with self.sessionmaker() as session:
            self.engine.set_enabled(await enabled_rule_ids(session))

    async def handle(self, messages: list[tuple[str, RawRecord]]) -> list[dict[str, Any]]:
        """Process one batch. Returns the alerts that were created or updated."""
        if not messages:
            return []
        received = {}
        events: list[Event] = []
        for _, rec in messages:
            event = to_event(rec)
            events.append(event)
            if rec.received_at:
                received[event.id] = datetime.fromisoformat(rec.received_at)
        events.sort(key=lambda e: e.ts)
        detections: list[Detection] = []
        for event in events:
            detections.extend(await self.engine.process(event))
        changed: list[dict[str, Any]] = []
        created: list[dict[str, Any]] = []
        async with self.sessionmaker.begin() as session:
            await store_events(session, events)
            hits: dict[str, tuple[int, datetime]] = {}
            for d in detections:
                result = await upsert_alert(
                    session,
                    AlertCandidate.from_detection(d),
                    timedelta(minutes=self.settings.dedup_window_minutes),
                )
                n, last = hits.get(d.rule.id, (0, d.ts))
                hits[d.rule.id] = (n + 1, max(last, d.ts))
                DETECTIONS.labels(d.rule.id).inc()
                await session.flush()
                payload = alert_to_dict(result.alert) | {"created": result.created}
                changed.append(payload)
                if result.created:
                    created.append(payload)
                    ALERTS_CREATED.labels(result.alert.severity).inc()
            await record_rule_hits(session, hits)
        await self.queue.ack([mid for mid, _ in messages])
        now = datetime.now(UTC)
        for event in events:
            EVENTS_PROCESSED.labels(event.source).inc()
        for d in detections:
            if (t := received.get(d.event.id)) is not None:
                DETECTION_LATENCY.observe((now - t).total_seconds())
        await self.publish(changed, created)
        return changed

    async def publish(self, changed: list[dict[str, Any]], created: list[dict[str, Any]]) -> None:
        # Only the latest state of each alert goes to the dashboard.
        latest = {a["id"]: a for a in changed}
        for alert in latest.values():
            await self.redis.publish(self.settings.alerts_channel, json.dumps(alert))
        if self.settings.webhook_urls:
            for alert in created:
                await send_webhooks(self.settings.webhook_urls, alert, self.http)

    async def run_anomaly_detection(self, now: datetime | None = None) -> int:
        if self.model is None:
            return 0
        async with self.sessionmaker.begin() as session:
            candidates = await score_recent(
                session, self.model, self.settings.anomaly_interval_seconds, now
            )
            changed, created = [], []
            for cand in candidates:
                result = await upsert_alert(
                    session, cand, timedelta(minutes=self.settings.dedup_window_minutes)
                )
                await session.flush()
                payload = alert_to_dict(result.alert) | {"created": result.created}
                changed.append(payload)
                if result.created:
                    created.append(payload)
        await self.publish(changed, created)
        return len(candidates)

    async def _every(self, seconds: float, fn: Any) -> None:
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=seconds)
            except TimeoutError:
                try:
                    await fn()
                except Exception:  # a periodic job must never kill the worker
                    log.exception("worker.job_failed", job=getattr(fn, "__name__", str(fn)))

    async def maintenance(self) -> None:
        async with self.sessionmaker.begin() as session:
            await ensure_partitions(session)
            dropped = await drop_old_partitions(session, self.settings.retention_days)
        if dropped:
            log.info("retention.dropped", partitions=dropped)
        QUEUE_LAG.set(await self.queue.lag())

    async def run(self) -> None:
        await self.setup()
        background = [
            asyncio.create_task(self._every(30, self.refresh_rules)),
            asyncio.create_task(
                self._every(self.settings.anomaly_interval_seconds, self.run_anomaly_detection)
            ),
            asyncio.create_task(self._every(3600, self.maintenance)),
        ]
        try:
            pending = await self.queue.reclaim(self.consumer)
            if pending:
                log.info("worker.reclaimed", messages=len(pending))
                await self.handle(pending)
            while not self._stop.is_set():
                batch = await self.queue.read(self.consumer, count=500, block_ms=1000)
                if batch:
                    try:
                        await self.handle(batch)
                    except Exception:
                        # Leave the batch unacknowledged; it is reclaimed after the idle timeout.
                        log.exception("worker.batch_failed", size=len(batch))
                        await asyncio.sleep(1)
        finally:
            for task in background:
                task.cancel()
            await self.http.aclose()

    def stop(self) -> None:
        self._stop.set()


async def main() -> None:
    from sentinel.db import get_sessionmaker
    from sentinel.logging import configure_logging

    configure_logging()
    settings = get_settings()
    redis = Redis.from_url(settings.redis_url)
    worker = Worker(redis, get_sessionmaker(), settings)
    await worker.run()
