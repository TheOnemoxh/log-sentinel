"""Turning detections into deduplicated, triageable alerts."""

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.detection.engine import Detection
from sentinel.models import Alert, AlertStatus, RuleState

MAX_EVENT_IDS = 50
_OPEN = (AlertStatus.new.value, AlertStatus.investigating.value)


@dataclass(slots=True)
class AlertCandidate:
    rule_id: str
    title: str
    description: str
    severity: str
    detector: str
    entity: str
    group_key: dict[str, Any]
    mitre: list[str]
    ts: datetime
    event_ids: list[str]
    count: int = 1
    explanation: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_detection(cls, d: Detection) -> "AlertCandidate":
        return cls(
            rule_id=d.rule.id,
            title=d.rule.title,
            description=d.rule.description,
            severity=d.rule.level,
            detector="rule",
            entity=d.entity,
            group_key={k: str(v) for k, v in d.group_key.items()},
            mitre=d.rule.mitre,
            ts=d.ts,
            event_ids=[str(d.event.id)],
            count=1,
            explanation={"tactics": d.rule.tactics, **d.explanation},
        )


@dataclass(slots=True)
class UpsertResult:
    alert: Alert
    created: bool


async def upsert_alert(
    session: AsyncSession, cand: AlertCandidate, dedup_window: timedelta
) -> UpsertResult:
    """Merge into an open alert for the same rule and entity seen recently, or open a new one.

    A 2,000-attempt brute force is one alert with a counter, not 200 alerts. `count` adds up
    what each candidate brings: one per rule detection, the window's events for the ML model.
    """
    entity = cand.entity[:255]  # truncated once, so the lookup matches what was stored
    # Two workers may see the same rule and entity at once: serialize on that key so only
    # one of them opens the alert (an open alert has no unique key to conflict on).
    await session.execute(
        select(func.pg_advisory_xact_lock(func.hashtext(f"alert|{cand.rule_id}|{entity}")))
    )
    existing = await session.scalar(
        select(Alert)
        .where(
            Alert.rule_id == cand.rule_id,
            Alert.entity == entity,
            Alert.status.in_(_OPEN),
            Alert.last_seen >= cand.ts - dedup_window,
        )
        .order_by(Alert.last_seen.desc())
        .limit(1)
        .with_for_update()
    )
    if existing is not None:
        existing.count += cand.count
        existing.last_seen = max(existing.last_seen, cand.ts)
        existing.first_seen = min(existing.first_seen, cand.ts)
        if len(existing.event_ids) < MAX_EVENT_IDS:
            existing.event_ids = [*existing.event_ids, *cand.event_ids][:MAX_EVENT_IDS]
        if cand.explanation:
            existing.explanation = {**existing.explanation, **cand.explanation}
        return UpsertResult(existing, created=False)
    alert = Alert(
        id=uuid.uuid4(),
        rule_id=cand.rule_id,
        title=cand.title,
        description=cand.description,
        severity=cand.severity,
        status=AlertStatus.new.value,
        detector=cand.detector,
        entity=entity,
        group_key=cand.group_key,
        mitre=cand.mitre,
        explanation=cand.explanation,
        event_ids=cand.event_ids[:MAX_EVENT_IDS],
        count=cand.count,
        first_seen=cand.ts,
        last_seen=cand.ts,
    )
    session.add(alert)
    return UpsertResult(alert, created=True)


async def record_rule_hits(session: AsyncSession, hits: dict[str, tuple[int, datetime]]) -> None:
    for rule_id, (n, last) in hits.items():
        await session.execute(
            update(RuleState)
            .where(RuleState.rule_id == rule_id)
            .values(hits=RuleState.hits + n, last_hit=last)
        )


def alert_to_dict(alert: Alert) -> dict[str, Any]:
    return {
        "id": str(alert.id),
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "status": alert.status,
        "detector": alert.detector,
        "entity": alert.entity,
        "mitre": alert.mitre,
        "count": alert.count,
        "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(),
    }
