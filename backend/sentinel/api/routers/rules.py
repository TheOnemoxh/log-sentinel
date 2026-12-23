import asyncio
from datetime import UTC, datetime, timedelta

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from sentinel.api.deps import AdminUser, AnalystUser, CurrentUser, RedisDep, SessionDep, rate_limit
from sentinel.api.routers.events import event_out
from sentinel.config import get_settings
from sentinel.detection.engine import Detection, Engine
from sentinel.detection.matchers import RuleError
from sentinel.detection.rules import Rule, load_rules, parse_rule, rules_mtime, validate_references
from sentinel.events import Event
from sentinel.models import EventRecord, RuleState
from sentinel.schemas import RuleOut, RulePatch, RuleTestIn, RuleTestMatch, RuleTestOut
from sentinel.services.audit import audit
from sentinel.services.rule_state import sync_rule_state
from sentinel.services.storage import record_to_event

log = structlog.get_logger()
router = APIRouter(prefix="/rules", tags=["rules"])
DRY_RUN_LIMIT = 5_000
DRY_RUN_SECONDS = 10.0
DRY_RUNS_PER_MINUTE = 10


def _rules(request: Request) -> list[Rule]:
    """The loaded rules, reloaded when a file changes (the workers do the same), so the
    API never shows a different rule set from the one that is detecting."""
    state = request.app.state
    directory = get_settings().rules_dir
    mtime = rules_mtime(directory)
    if mtime != state.rules_mtime:
        try:
            state.rules = load_rules(directory)
        except RuleError:
            log.exception("rules.reload_failed")  # keep serving the last good set
        state.rules_mtime = mtime
    rules: list[Rule] = state.rules
    return rules


@router.get("", response_model=list[RuleOut])
async def list_rules(request: Request, session: SessionDep, _: CurrentUser) -> list[RuleOut]:
    # Read only: workers create missing rule_state rows; a rule without one is enabled.
    rules = _rules(request)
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
    rule_id: str, body: RulePatch, request: Request, session: SessionDep, admin: AdminUser
) -> RuleOut:
    rule = next((r for r in _rules(request) if r.id == rule_id), None)
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
    await sync_rule_state(session, [rule])
    state = await session.get(RuleState, rule_id, with_for_update=True)
    if state is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
    state.enabled = body.enabled
    audit(
        session,
        "rule.toggled",
        actor=admin,
        target=rule_id,
        request=request,
        detail={"enabled": body.enabled},
    )
    await session.commit()
    # Workers pick the change up on their next refresh (every 30 seconds).
    return RuleOut(
        **rule.summary(), enabled=state.enabled, hits=state.hits, last_hit=state.last_hit
    )


@router.post("/test", response_model=RuleTestOut)
async def test_rule(
    body: RuleTestIn, request: Request, session: SessionDep, redis: RedisDep, user: AnalystUser
) -> RuleTestOut:
    """Dry-run a rule (new or edited YAML) against recent stored events. Nothing is saved.

    The YAML is untrusted, so the run is bounded: analysts only, rate limited, alias-free
    YAML, limited condition depth and regex shape, at most DRY_RUN_LIMIT events and
    DRY_RUN_SECONDS of matching.
    """
    await rate_limit(redis, f"ruletest:{user.id}", limit=DRY_RUNS_PER_MINUTE)
    try:
        candidate = parse_rule(body.source)
        others = [r for r in _rules(request) if r.id != candidate.id]
        validate_references([*others, candidate])
    except (RuleError, RecursionError) as exc:
        detail = str(exc) if isinstance(exc, RuleError) else "rule is nested too deeply"
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail) from exc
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
    events = [record_to_event(r) for r in rows]
    engine = Engine([*others, candidate], enabled={candidate.id})
    # Matching is CPU work: run it in a thread so a slow rule cannot freeze the event loop.
    try:
        detections = await asyncio.wait_for(
            asyncio.to_thread(_dry_run, engine, events), DRY_RUN_SECONDS
        )
    except TimeoutError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"rule took longer than {DRY_RUN_SECONDS:.0f}s to evaluate; simplify it",
        ) from exc
    matches = [d for d in detections if d.rule.id == candidate.id]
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


def _dry_run(engine: Engine, events: list[Event]) -> list[Detection]:
    return asyncio.run(engine.process_many(events))
