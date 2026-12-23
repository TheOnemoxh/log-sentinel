"""Periodic anomaly scoring of recent traffic."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.ml.features import featurize
from sentinel.ml.model import AnomalyModel
from sentinel.services.alerts import AlertCandidate
from sentinel.services.storage import recent_events

ML_RULE_ID = "ml-anomalous-behavior"


def last_closed_bucket(now: datetime, bucket_seconds: int, grace_seconds: int = 0) -> datetime:
    """Start of the newest bucket that ended at least `grace_seconds` ago."""
    end = (int(now.timestamp()) - grace_seconds) // bucket_seconds * bucket_seconds
    return datetime.fromtimestamp(end - bucket_seconds, UTC)


async def score_recent(
    session: AsyncSession,
    model: AnomalyModel,
    bucket_seconds: int,
    now: datetime | None = None,
    grace_seconds: int = 0,
) -> list[AlertCandidate]:
    """Score the newest closed bucket (see score_bucket)."""
    start = last_closed_bucket(now or datetime.now(UTC), bucket_seconds, grace_seconds)
    return await score_bucket(session, model, bucket_seconds, start)


async def score_bucket(
    session: AsyncSession, model: AnomalyModel, bucket_seconds: int, start: datetime
) -> list[AlertCandidate]:
    """Score one whole bucket, aligned like the training data (not a sliding last-N-seconds
    window, which would split each address across two half-empty buckets)."""
    end = start + timedelta(seconds=bucket_seconds)
    events = await recent_events(session, start, limit=200_000, until=end)
    windows = featurize(events, bucket_seconds=bucket_seconds)
    candidates: list[AlertCandidate] = []
    for window, exp in zip(windows, model.predict(windows), strict=True):
        if not exp.is_anomaly:
            continue
        drivers = ", ".join(f["label"] for f in exp.top_features)
        candidates.append(
            AlertCandidate(
                rule_id=ML_RULE_ID,
                title="Anomalous behaviour from a source address",
                description=f"The anomaly model flagged this address; main drivers: {drivers}.",
                severity=exp.severity,
                detector="ml",
                entity=f"src_ip={window.src_ip}",
                group_key={"src_ip": window.src_ip},
                mitre=[],
                ts=window.end,
                event_ids=window.event_ids,
                count=window.events,
                explanation={
                    "anomaly_score": round(exp.score, 4),
                    "out_of_range": exp.out_of_range,
                    "model_version": model.version,
                    "top_features": exp.top_features,
                    "features": {k: round(v, 3) for k, v in window.as_dict().items()},
                    "window": {"start": window.start.isoformat(), "end": window.end.isoformat()},
                },
            )
        )
    return candidates
