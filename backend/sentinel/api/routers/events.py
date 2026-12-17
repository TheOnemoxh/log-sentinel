from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select

from sentinel.api.deps import CurrentUser, SessionDep
from sentinel.models import EventRecord
from sentinel.schemas import EventOut, EventPage
from sentinel.services.search import SearchError, compile_query

router = APIRouter(prefix="/events", tags=["events"])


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
    end = end or datetime.now(UTC)
    start = start or end - timedelta(hours=1)
    if start >= end:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "start must be before end")
    try:
        where = compile_query(q)
    except SearchError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    scope = (EventRecord.ts >= start, EventRecord.ts < end, where)
    total = await session.scalar(select(func.count()).select_from(EventRecord).where(*scope)) or 0
    rows = await session.scalars(
        select(EventRecord)
        .where(*scope)
        .order_by(EventRecord.ts.desc())
        .offset(offset)
        .limit(limit)
    )
    span = (end - start).total_seconds()
    step = next(s for s in (60, 300, 900, 3600, 21600, 86400) if span / s <= 120 or s == 86400)
    bucket = func.to_timestamp(func.floor(func.extract("epoch", EventRecord.ts) / step) * step)
    hist = await session.execute(
        select(bucket.label("t"), func.count()).where(*scope).group_by("t").order_by("t")
    )
    counts = {int(t.timestamp()): c for t, c in hist}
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
