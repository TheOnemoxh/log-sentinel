"""Periodic anomaly scoring of recent traffic."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.ml.features import featurize
from sentinel.ml.model import AnomalyModel
from sentinel.services.alerts import AlertCandidate
from sentinel.services.storage import recent_events

ML_RULE_ID = "ml-anomalous-behavior"


async def score_recent(
    session: AsyncSession, model: AnomalyModel, bucket_seconds: int, now: datetime | None = None
) -> list[AlertCandidate]:
    now = now or datetime.now(UTC)
    events = await recent_events(session, now - timedelta(seconds=bucket_seconds), limit=200_000)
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
                event_ids=[],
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
