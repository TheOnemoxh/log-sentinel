import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload
from sqlalchemy.sql.elements import ColumnElement

from sentinel.api.deps import AnalystUser, CurrentUser, SessionDep
from sentinel.api.routers.events import event_out
from sentinel.models import Alert, AlertComment, EventRecord, User
from sentinel.schemas import AlertDetail, AlertOut, AlertPage, AlertPatch, CommentIn, CommentOut

router = APIRouter(prefix="/alerts", tags=["alerts"])
_MARGIN = timedelta(days=1)


@router.get("", response_model=AlertPage)
async def list_alerts(
    session: SessionDep,
    _: CurrentUser,
    status_: Annotated[list[str] | None, Query(alias="status")] = None,
    severity: Annotated[list[str] | None, Query()] = None,
    rule_id: str | None = None,
    entity: Annotated[str | None, Query(max_length=255)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertPage:
    filters: list[ColumnElement[bool]] = []
    if status_:
        filters.append(Alert.status.in_(status_))
    if severity:
        filters.append(Alert.severity.in_(severity))
    if rule_id:
        filters.append(Alert.rule_id == rule_id)
    if entity:
        filters.append(Alert.entity.ilike(f"%{entity.replace('%', '').replace('_', '')}%"))
    total = await session.scalar(select(func.count()).select_from(Alert).where(*filters)) or 0
    rows = await session.scalars(
        select(Alert).where(*filters).order_by(Alert.last_seen.desc()).offset(offset).limit(limit)
    )
    return AlertPage(items=[AlertOut.model_validate(a) for a in rows], total=total)


async def _detail(session: SessionDep, alert_id: uuid.UUID) -> AlertDetail:
    alert = await session.scalar(
        select(Alert)
        .where(Alert.id == alert_id)
        .options(selectinload(Alert.comments).selectinload(AlertComment.author))
    )
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    events: list[EventRecord] = []
    if alert.event_ids:
        ids = [uuid.UUID(i) for i in alert.event_ids]
        events = list(
            await session.scalars(
                select(EventRecord)
                .where(
                    EventRecord.id.in_(ids),
                    # Bounds let PostgreSQL prune partitions.
                    EventRecord.ts >= alert.first_seen - _MARGIN,
                    EventRecord.ts <= alert.last_seen + _MARGIN,
                )
                .order_by(EventRecord.ts)
            )
        )
    base = AlertOut.model_validate(alert).model_dump()
    return AlertDetail(
        **base,
        explanation=alert.explanation,
        events=[event_out(e) for e in events],
        comments=[CommentOut.model_validate(c) for c in alert.comments],
    )


@router.get("/{alert_id}", response_model=AlertDetail)
async def get_alert(alert_id: uuid.UUID, session: SessionDep, _: CurrentUser) -> AlertDetail:
    return await _detail(session, alert_id)


@router.patch("/{alert_id}", response_model=AlertDetail)
async def update_alert(
    alert_id: uuid.UUID, body: AlertPatch, session: SessionDep, user: AnalystUser
) -> AlertDetail:
    alert = await session.get(Alert, alert_id, with_for_update=True)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    changes = []
    if body.status is not None and body.status != alert.status:
        changes.append(f"status {alert.status} -> {body.status.value}")
        alert.status = body.status.value
    if body.unassign:
        alert.assignee_id = None
        changes.append("unassigned")
    elif body.assignee_id is not None:
        assignee = await session.get(User, body.assignee_id)
        if assignee is None or not assignee.is_active:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Unknown assignee")
        alert.assignee_id = assignee.id
        changes.append(f"assigned to {assignee.name}")
    if changes:
        session.add(AlertComment(alert_id=alert.id, author_id=user.id, body="; ".join(changes)))
    await session.commit()
    return await _detail(session, alert_id)


@router.post("/{alert_id}/comments", response_model=CommentOut, status_code=201)
async def add_comment(
    alert_id: uuid.UUID, body: CommentIn, session: SessionDep, user: AnalystUser
) -> CommentOut:
    if await session.get(Alert, alert_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    comment = AlertComment(alert_id=alert_id, author_id=user.id, body=body.body)
    session.add(comment)
    await session.commit()
    await session.refresh(comment, ["author"])
    return CommentOut.model_validate(comment)
