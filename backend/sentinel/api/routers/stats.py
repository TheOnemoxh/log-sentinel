from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter
from sqlalchemy import func, select, text

from sentinel.config import get_settings
from sentinel.ml.model import AnomalyModel
from sentinel.api.deps import CurrentUser, RedisDep, SessionDep
from sentinel.models import Alert, AlertStatus, EventRecord
from sentinel.services.queue import RawQueue

router = APIRouter(tags=["stats"])
_OPEN = (AlertStatus.new.value, AlertStatus.investigating.value)


@router.get("/stats")
async def stats(session: SessionDep, redis: RedisDep, _: CurrentUser) -> dict[str, Any]:
    now = datetime.now(UTC)
    hour_ago, day_ago = now - timedelta(hours=1), now - timedelta(days=1)
    minute = func.date_trunc("minute", EventRecord.ts)
    per_minute = await session.execute(
        select(minute.label("t"), func.count())
        .where(EventRecord.ts >= hour_ago)
        .group_by("t")
        .order_by("t")
    )
    open_by_severity = await session.execute(
        select(Alert.severity, func.count()).where(Alert.status.in_(_OPEN)).group_by(Alert.severity)
    )
    ip = Alert.group_key["src_ip"].astext
    top_ips = await session.execute(
        select(ip, func.count(), func.sum(Alert.count))
        .where(Alert.last_seen >= day_ago, ip.is_not(None))
        .group_by(ip)
        .order_by(func.sum(Alert.count).desc())
        .limit(8)
    )
    techniques = await session.execute(
        text(
            "SELECT t.value, count(*) FROM alerts, jsonb_array_elements_text(alerts.mitre) AS t(value)"
            " WHERE alerts.last_seen >= :since GROUP BY t.value ORDER BY count(*) DESC"
        ),
        {"since": day_ago},
    )
    by_rule = await session.execute(
        select(Alert.rule_id, Alert.title, func.count())
        .where(Alert.last_seen >= day_ago)
        .group_by(Alert.rule_id, Alert.title)
        .order_by(func.count().desc())
        .limit(10)
    )
    events_hour = await session.scalar(
        select(func.count()).select_from(EventRecord).where(EventRecord.ts >= hour_ago)
    )
    return {
        "generated_at": now.isoformat(),
        "events_last_hour": events_hour or 0,
        "events_per_minute": [{"t": t.isoformat(), "count": c} for t, c in per_minute],
        "open_alerts": {s: c for s, c in open_by_severity},
        "top_sources": [
            {"src_ip": i, "alerts": a, "hits": int(h or 0)} for i, a, h in top_ips
        ],
        "techniques": [{"technique": t, "alerts": c} for t, c in techniques],
        "alerts_by_rule": [{"rule_id": r, "title": t, "alerts": c} for r, t, c in by_rule],
        "queue_lag": await RawQueue(redis).lag(),
    }


@router.get("/model")
async def model_info(_: CurrentUser) -> dict[str, Any]:
    model = AnomalyModel.load(get_settings().model_path)
    return {"loaded": model is not None, **(model.info() if model else {})}
