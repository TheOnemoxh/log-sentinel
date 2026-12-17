from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from sentinel.api.deps import AdminUser, CurrentUser, SessionDep
from sentinel.api.routers.events import event_out
from sentinel.detection.engine import Engine
from sentinel.detection.matchers import RuleError
from sentinel.detection.rules import Rule, parse_rule, validate_references
from sentinel.models import EventRecord, RuleState
from sentinel.schemas import RuleOut, RulePatch, RuleTestIn, RuleTestMatch, RuleTestOut
from sentinel.services.rule_state import sync_rule_state
from sentinel.services.storage import record_to_event

router = APIRouter(prefix="/rules", tags=["rules"])
DRY_RUN_LIMIT = 20_000


def _rules(request: Request) -> list[Rule]:
    rules: list[Rule] = request.app.state.rules
    return rules


@router.get("", response_model=list[RuleOut])
async def list_rules(request: Request, session: SessionDep, _: CurrentUser) -> list[RuleOut]:
    rules = _rules(request)
    await sync_rule_state(session, rules)
    await session.commit()
    states = {s.rule_id: s for s in await session.scalars(select(RuleState))}
    out = []
    for rule in rules:
        state = states.get(rule.id)
        out.append(
            RuleOut(
                **rule.summary(),
                enabled=state.enabled if state else True,
                hits=state.hits if state else 0,
                last_hit=state.last_hit if state else None,
            )
        )
    return out


@router.patch("/{rule_id}", response_model=RuleOut)
async def toggle_rule(
    rule_id: str, body: RulePatch, request: Request, session: SessionDep, _: AdminUser
) -> RuleOut:
    rule = next((r for r in _rules(request) if r.id == rule_id), None)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
    await sync_rule_state(session, [rule])
    state = await session.get(RuleState, rule_id, with_for_update=True)
    assert state is not None
    state.enabled = body.enabled
    await session.commit()
    # Workers pick the change up on their next refresh (every 30 seconds).
    return RuleOut(
        **rule.summary(), enabled=state.enabled, hits=state.hits, last_hit=state.last_hit
    )


@router.post("/test", response_model=RuleTestOut)
async def test_rule(
    body: RuleTestIn, request: Request, session: SessionDep, _: CurrentUser
) -> RuleTestOut:
    """Dry-run a rule (new or edited YAML) against recent stored events. Nothing is saved."""
    try:
        candidate = parse_rule(body.source)
        others = [r for r in _rules(request) if r.id != candidate.id]
        validate_references([*others, candidate])
    except RuleError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
    since = datetime.now(UTC) - timedelta(minutes=body.minutes)
    rows = list(
        await session.scalars(
            select(EventRecord)
            .where(EventRecord.ts >= since)
            .order_by(EventRecord.ts)
            .limit(DRY_RUN_LIMIT)
        )
    )
    records = {r.id: r for r in rows}
    engine = Engine([*others, candidate], enabled={candidate.id})
    matches = [
        d
        for d in await engine.process_many(record_to_event(r) for r in rows)
        if d.rule.id == candidate.id
    ]
    return RuleTestOut(
        rule_id=candidate.id,
        events_scanned=len(rows),
        matches=[
            RuleTestMatch(
                entity=m.entity, ts=m.ts, count=m.count, event=event_out(records[m.event.id])
            )
            for m in matches[:100]
        ],
    )
