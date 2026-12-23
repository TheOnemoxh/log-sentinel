from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from sentinel.api.deps import CurrentUser, SessionDep
from sentinel.models import EventRecord
from sentinel.schemas import EventOut, EventPage
from sentinel.services.search import SearchError, compile_query

router = APIRouter(prefix="/events", tags=["events"])
MAX_RANGE = timedelta(days=31)
STATEMENT_TIMEOUT_MS = 10_000


def event_out(r: EventRecord) -> EventOut:
    return EventOut(
        id=r.id,
        ts=r.ts,
        source=r.source,
        host=r.host,
        category=r.category,
        action=r.action,
        outcome=r.outcome,
        src_ip=str(r.src_ip) if r.src_ip is not None else None,
        user=r.user,
        message=r.message,
        fields=r.fields,
    )


@router.get("", response_model=EventPage)
async def search_events(
    session: SessionDep,
    _: CurrentUser,
    q: Annotated[str, Query(max_length=1000)] = "",
    start: datetime | None = None,
    end: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
) -> EventPage:
    # A time without a zone is read as UTC (comparing naive and aware datetimes is a 500).
    if start is not None and start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    if end is not None and end.tzinfo is None:
        end = end.replace(tzinfo=UTC)
    end = end or datetime.now(UTC)
    start = start or end - timedelta(hours=1)
    if start >= end:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "start must be before end")
    if end - start > MAX_RANGE:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"search at most {MAX_RANGE.days} days at a time"
        )
    try:
        where = compile_query(q)
    except SearchError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    scope = (EventRecord.ts >= start, EventRecord.ts < end, where)
    span = (end - start).total_seconds()
    step = next(s for s in (60, 300, 900, 3600, 21600, 86400) if span / s <= 120 or s == 86400)
    bucket = func.to_timestamp(func.floor(func.extract("epoch", EventRecord.ts) / step) * step)
    try:
        # Free-text search scans messages: cap how long one query may hold a connection.
        await session.execute(text(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}"))
        total = (
            await session.scalar(select(func.count()).select_from(EventRecord).where(*scope)) or 0
        )
        rows = list(
            await session.scalars(
                select(EventRecord)
                .where(*scope)
                .order_by(EventRecord.ts.desc())
                .offset(offset)
                .limit(limit)
            )
        )
        hist = await session.execute(
            select(bucket.label("t"), func.count()).where(*scope).group_by("t").order_by("t")
        )
        counts = {int(t.timestamp()): c for t, c in hist}
    except DBAPIError as exc:
        await session.rollback()
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "the query could not be run (too slow or invalid); narrow the time range or terms",
        ) from exc
    # Every bucket in the range, empty ones included, so the chart's time axis is even.
    first = int(start.timestamp()) // step * step
    return EventPage(
        items=[event_out(r) for r in rows],
        total=total,
        histogram=[
            {"t": datetime.fromtimestamp(t, UTC).isoformat(), "count": counts.get(t, 0)}
            for t in range(first, int(end.timestamp()), step)
        ],
    )
