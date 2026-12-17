from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.detection.rules import Rule
from sentinel.models import RuleState


async def sync_rule_state(session: AsyncSession, rules: list[Rule]) -> set[str]:
    """Create state rows for new rule files and return the ids of enabled rules."""
    if rules:
        await session.execute(
            insert(RuleState)
            .values([{"rule_id": r.id, "enabled": True, "hits": 0} for r in rules])
            .on_conflict_do_nothing(index_elements=["rule_id"])
        )
    return await enabled_rule_ids(session)


async def enabled_rule_ids(session: AsyncSession) -> set[str]:
    rows = await session.scalars(select(RuleState.rule_id).where(RuleState.enabled.is_(True)))
    return set(rows)
