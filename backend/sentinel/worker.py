"""Detection worker: stream -> parse -> store -> rules -> alerts -> notifications."""

import asyncio
import contextlib
import json
import os
import signal
import socket
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import structlog
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from sentinel.config import Settings, get_settings
from sentinel.detection.engine import Detection, Engine
from sentinel.detection.rules import load_rules, rules_mtime
from sentinel.detection.store import RedisWindowStore
from sentinel.events import Event
from sentinel.metrics import (
    ALERTS_CREATED,
    BATCH_FAILURES,
    DEAD_LETTERED,
    DETECTION_LATENCY,
    DETECTIONS,
    EVENTS_PROCESSED,
    QUEUE_LAG,
)
from sentinel.ml.job import last_closed_bucket, score_bucket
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

# Event ids are derived from stream message ids: reprocessing a message (after a crash or
# a lost ACK) yields the same id, so storage and sliding windows stay idempotent.
_EVENT_NS = uuid.UUID("6f0c3a8e-5b7d-4c1e-9a2f-3d4e5f607182")


def to_event(
    rec: RawRecord, message_id: str | None = None, settings: Settings | None = None
) -> Event:
    settings = settings or get_settings()
    received = _received(rec)
    event = parse_line(rec.line, rec.source_type, host=rec.host, now=received)
    # The timestamp comes from the log line, which the sender controls. One far in the future
    # would land outside every partition and wipe sliding windows; one far in the past would
    # be dropped by retention at once. Use the receive time and keep the original.
    skew = timedelta(minutes=settings.max_clock_skew_minutes)
    if not received - timedelta(days=settings.max_event_age_days) <= event.ts <= received + skew:
        event.fields["event.original_ts"] = event.ts.isoformat()
        event.ts = received
    if message_id:
        event.id = uuid.uuid5(_EVENT_NS, message_id)
    if rec.agent_id:
        with contextlib.suppress(ValueError):
            event.agent_id = uuid.UUID(rec.agent_id)
    return event


def _received(rec: RawRecord) -> datetime:
    if not rec.received_at:
        return datetime.now(UTC)
    try:
        ts = datetime.fromisoformat(rec.received_at)
    except ValueError:
        return datetime.now(UTC)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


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
        self._notifications: set[asyncio.Task[dict[str, bool]]] = set()

    def _dir_mtime(self) -> float:
        return rules_mtime(self.settings.rules_dir)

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
        for mid, rec in messages:
            event = to_event(rec, mid, self.settings)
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
            # One upsert per (rule, entity) per batch: a burst of 500 failed logins from one
            # address is one row lock and one round trip, not 500.
            grouped: dict[tuple[str, str], list[Detection]] = {}
            for d in detections:
                grouped.setdefault((d.rule.id, d.entity), []).append(d)
                n, last = hits.get(d.rule.id, (0, d.ts))
                hits[d.rule.id] = (n + 1, max(last, d.ts))
                DETECTIONS.labels(d.rule.id).inc()
            for group in grouped.values():
                cand = AlertCandidate.from_detection(group[-1])
                cand.count = len(group)
                cand.event_ids = [str(d.event.id) for d in group]
                result = await upsert_alert(
                    session, cand, timedelta(minutes=self.settings.dedup_window_minutes)
                )
                await session.flush()
                payload = alert_to_dict(result.alert) | {"created": result.created}
                changed.append(payload)
                if result.created:
                    result.alert.first_seen = min(d.ts for d in group)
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

    async def process(self, batch: list[tuple[str, RawRecord]]) -> None:
        """Handle a batch; if it fails, isolate the bad message instead of retrying forever.

        The batch is halved until the failing message is alone. A lone message that fails is
        left pending: `recover` retries it and, after `max_deliveries`, dead-letters it.
        """
        try:
            await self.handle(batch)
        except Exception as exc:
            if len(batch) == 1:
                log.warning("worker.message_failed", id=batch[0][0], error=str(exc)[:200])
                return
            BATCH_FAILURES.inc()
            log.warning("worker.batch_failed", size=len(batch), error=str(exc)[:200])
            mid = len(batch) // 2
            await self.process(batch[:mid])
            await self.process(batch[mid:])

    async def recover(self) -> None:
        """Retry messages left pending (by a crash or a failure); dead-letter repeat offenders."""
        pending = await self.queue.reclaim(self.consumer)
        if not pending:
            return
        counts = await self.queue.deliveries([mid for mid, _ in pending])
        retry = []
        for mid, rec in pending:
            if counts.get(mid, 0) > self.settings.max_deliveries:
                await self.queue.dead_letter(mid, rec, "failed too many times")
                DEAD_LETTERED.inc()
                log.error("worker.dead_lettered", id=mid, deliveries=counts.get(mid))
            else:
                retry.append((mid, rec))
        if retry:
            log.info("worker.reclaimed", messages=len(retry))
            await self.process(retry)

    async def publish(self, changed: list[dict[str, Any]], created: list[dict[str, Any]]) -> None:
        # Only the latest state of each alert goes to the dashboard.
        latest = {a["id"]: a for a in changed}
        for alert in latest.values():
            await self.redis.publish(self.settings.alerts_channel, json.dumps(alert))
        if self.settings.webhook_urls:
            # In the background: a slow webhook must not hold up detection.
            for alert in created:
                task = asyncio.create_task(
                    send_webhooks(
                        self.settings.webhook_urls, alert, self.http, self.settings.public_url
                    )
                )
                self._notifications.add(task)
                task.add_done_callback(self._notifications.discard)

    async def run_anomaly_detection(self, now: datetime | None = None) -> int:
        """Score every closed bucket not scored yet (at most the last three)."""
        model = self.model
        if model is None:
            return 0
        size = self.settings.anomaly_interval_seconds
        latest = last_closed_bucket(
            now or datetime.now(UTC), size, self.settings.anomaly_grace_seconds
        )
        raw = await self.redis.get(ML_WATERMARK)
        done = datetime.fromtimestamp(float(raw), UTC) if raw else None
        starts = [latest - timedelta(seconds=size * k) for k in (2, 1, 0)]
        starts = [s for s in starts if done is None or s > done]
        if done is None:
            starts = starts[-1:]
        total = 0
        for start in starts:
            total += await self._score(model, start)
            await self.redis.set(ML_WATERMARK, start.timestamp())
        return total

    async def _score(self, model: AnomalyModel, start: datetime) -> int:
        async with self.sessionmaker.begin() as session:
            candidates = await score_bucket(
                session, model, self.settings.anomaly_interval_seconds, start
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
            asyncio.create_task(self._every(30, self.recover)),
        ]
        try:
            await self.recover()
            while not self._stop.is_set():
                self.heartbeat()
                batch = await self.queue.read(self.consumer, count=500, block_ms=1000)
                if batch:
                    await self.process(batch)
            log.info("worker.stopped")
        finally:
            for task in background:
                task.cancel()
            if self._notifications:  # let in-flight notifications finish
                await asyncio.wait(self._notifications, timeout=20)
            await self.http.aclose()

    def stop(self) -> None:
        self._stop.set()

    def heartbeat(self) -> None:
        """Touch a file the container health check reads: a stuck loop stops touching it."""
        with contextlib.suppress(OSError):
            HEARTBEAT_FILE.touch()


ML_WATERMARK = "sentinel:ml:scored_until"  # start of the last bucket the model scored
HEARTBEAT_FILE = Path(tempfile.gettempdir()) / "worker-heartbeat"


async def main() -> None:
    from prometheus_client import start_http_server

    from sentinel.db import get_sessionmaker
    from sentinel.logging import configure_logging

    configure_logging()
    settings = get_settings()
    start_http_server(settings.metrics_port)
    redis = Redis.from_url(settings.redis_url)
    worker = Worker(redis, get_sessionmaker(), settings)
    # `docker stop` sends SIGTERM: finish the current batch, then exit cleanly.
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, worker.stop)
    try:
        await worker.run()
    finally:
        await redis.aclose()
