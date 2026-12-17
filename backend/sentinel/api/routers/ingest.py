from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import update

from sentinel.api.deps import CurrentAgent, RedisDep, SessionDep, rate_limit
from sentinel.config import get_settings
from sentinel.metrics import EVENTS_INGESTED
from sentinel.models import Agent
from sentinel.schemas import IngestIn, IngestOut
from sentinel.services.queue import RawQueue, RawRecord

router = APIRouter(tags=["ingest"])


@router.post("/ingest", response_model=IngestOut, status_code=status.HTTP_202_ACCEPTED)
async def ingest(
    body: IngestIn, request: Request, agent: CurrentAgent, session: SessionDep, redis: RedisDep
) -> IngestOut:
    """Accept a batch of raw log lines from an agent and queue them for detection."""
    settings = get_settings()
    if len(body.events) > settings.max_batch_events:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"At most {settings.max_batch_events} events per request",
        )
    await rate_limit(redis, f"ingest:{agent.id}", settings.ingest_rate_per_minute)
    now = datetime.now(UTC).isoformat()
    records, rejected = [], 0
    for item in body.events:
        line = item.line.rstrip("\r\n")
        if len(line.encode()) > settings.max_line_bytes or "\x00" in line:
            rejected += 1
            continue
        records.append(
            RawRecord(
                line=line,
                source_type=item.source_type,
                host=item.host,
                agent_id=str(agent.id),
                received_at=now,
            )
        )
    accepted = await RawQueue(redis).publish(records)
    EVENTS_INGESTED.labels("http").inc(accepted)
    await session.execute(
        update(Agent)
        .where(Agent.id == agent.id)
        .values(events_received=Agent.events_received + accepted, last_seen=datetime.now(UTC))
    )
    await session.commit()
    return IngestOut(accepted=accepted, rejected=rejected)
