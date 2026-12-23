"""Writing events and maintaining the day partitions."""

import ipaddress
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.events import Event
from sentinel.models import EventRecord


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def clean(value: Any) -> Any:
    """Make attacker-controlled text storable.

    PostgreSQL rejects NUL in text and JSONB, so one `GET /?x=%00` would otherwise fail
    the whole batch. NUL becomes U+FFFD, recursively through `fields`.
    """
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd") if "\x00" in value else value
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value]
    return value


def _cut(value: str | None, size: int) -> str | None:
    return clean(value[:size]) if value else None


def _row(event: Event) -> dict[str, Any]:
    src_ip = _valid_ip(event.src_ip)
    if event.src_ip and src_ip is None:
        # Keep what the log said without letting one malformed address fail the batch.
        event.fields["source.address"] = event.src_ip[:255]
    return {
        "id": event.id,
        "ts": event.ts,
        "received_at": datetime.now(UTC),
        "source": clean(event.source[:32]),
        "host": _cut(event.host, 255),
        "category": clean(event.category[:32]),
        "action": clean(event.action[:64]),
        "outcome": clean(event.outcome[:16]),
        "src_ip": src_ip,
        "user": _cut(event.user, 255),
        "message": clean(event.message),
        "fields": clean(event.fields),
        "agent_id": event.agent_id,
    }


async def store_events(session: AsyncSession, events: list[Event]) -> None:
    # Event ids derive from stream message ids, so a redelivered batch is a no-op here.
    if events:
        stmt = insert(EventRecord).on_conflict_do_nothing(index_elements=["id", "ts"])
        await session.execute(stmt, [_row(e) for e in events])


async def ensure_partitions(
    session: AsyncSession, today: date | None = None, ahead: int = 7
) -> None:
    today = today or datetime.now(UTC).date()
    for offset in range(ahead + 1):
        await session.execute(
            text("SELECT ensure_event_partition(:day)"), {"day": today + timedelta(days=offset)}
        )


async def drop_old_partitions(session: AsyncSession, keep_days: int) -> list[str]:
    cutoff = (datetime.now(UTC) - timedelta(days=keep_days)).strftime("%Y%m%d")
    rows = await session.execute(
        text(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'events' "
            "AND c.relname ~ '^events_[0-9]{8}$'"
        )
    )
    dropped = []
    for (name,) in rows:
        if name[len("events_") :] < cutoff:
            # The name comes from the catalog and matched ^events_[0-9]{8}$ above.
            await session.execute(text(f'DROP TABLE "{name}"'))
            dropped.append(name)
    await session.execute(
        text("DELETE FROM events_default WHERE ts < :cutoff"),
        {"cutoff": datetime.now(UTC) - timedelta(days=keep_days)},
    )
    return dropped


async def recent_events(
    session: AsyncSession, since: datetime, limit: int, until: datetime | None = None
) -> list[Event]:
    query = select(EventRecord).where(EventRecord.ts >= since)
    if until is not None:
        query = query.where(EventRecord.ts < until)
    rows = await session.scalars(query.order_by(EventRecord.ts).limit(limit))
    return [record_to_event(r) for r in rows]


def record_to_event(r: EventRecord) -> Event:
    return Event(
        id=r.id,
        ts=r.ts,
        source=r.source,
        category=r.category,
        action=r.action,
        outcome=r.outcome,
        host=r.host,
        src_ip=str(r.src_ip) if r.src_ip is not None else None,
        user=r.user,
        message=r.message,
        fields=dict(r.fields or {}),
        agent_id=r.agent_id,
    )
