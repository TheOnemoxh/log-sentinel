"""Streaming rule evaluation."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sentinel.detection.rules import Rule
from sentinel.detection.store import MemoryWindowStore, WindowStore
from sentinel.events import Event


@dataclass(slots=True)
class Detection:
    rule: Rule
    event: Event
    entity: str
    group_key: dict[str, Any]
    count: int = 1
    explanation: dict[str, Any] = field(default_factory=dict)

    @property
    def ts(self) -> datetime:
        return self.event.ts


def _group(event: Event, fields: Iterable[str]) -> dict[str, Any] | None:
    values = {f: event.get(f) for f in fields}
    if any(v is None for v in values.values()):
        return None
    return values


def _entity(event: Event, rule: Rule) -> tuple[str, dict[str, Any]]:
    for f in rule.entity_fields:
        value = event.get(f)
        if value is not None:
            return f"{f}={value}", {f: value}
    return f"host={event.host or 'unknown'}", {"host": event.host}


def _key(group: dict[str, Any]) -> str:
    return "|".join(f"{k}={v}" for k, v in sorted(group.items()))


class Engine:
    def __init__(
        self,
        rules: list[Rule],
        store: WindowStore | None = None,
        enabled: set[str] | None = None,
    ) -> None:
        self.store: WindowStore = store or MemoryWindowStore()
        self.set_rules(rules, enabled)

    def set_rules(self, rules: list[Rule], enabled: set[str] | None = None) -> None:
        self.rules = rules
        self.by_id = {r.id: r for r in rules}
        self.enabled = set(enabled) if enabled is not None else {r.id for r in rules}
        self.event_rules = [r for r in rules if r.predicate is not None]
        # rule id -> correlations that use it as a step
        self.correlations_by_step: dict[str, list[Rule]] = defaultdict(list)
        for rule in rules:
            if rule.correlation:
                for step in rule.correlation.steps:
                    self.correlations_by_step[step.rule_id].append(rule)

    def set_enabled(self, enabled: set[str]) -> None:
        self.enabled = set(enabled)

    async def process(self, event: Event) -> list[Detection]:
        detections: list[Detection] = []
        ts = event.ts.timestamp()
        for rule in self.event_rules:
            if not rule.applies_to(event):
                continue
            assert rule.predicate is not None
            if not rule.predicate(event):
                continue
            correlations = [
                c for c in self.correlations_by_step.get(rule.id, ()) if c.id in self.enabled
            ]
            for corr in correlations:
                if (d := await self._correlate(corr, rule, event, ts)) is not None:
                    detections.append(d)
            if rule.id not in self.enabled or not rule.generate:
                continue
            if rule.aggregation is None:
                entity, group = _entity(event, rule)
                detections.append(Detection(rule, event, entity, group))
                continue
            agg = rule.aggregation
            assert rule.timeframe is not None
            agg_group = _group(event, agg.group_by)
            if agg_group is None:
                continue
            group = agg_group
            member = str(event.id)
            if agg.distinct_field:
                value = event.get(agg.distinct_field)
                if value is None:
                    continue
                member = str(value)
            window = rule.timeframe.total_seconds()
            count = await self.store.add(f"agg:{rule.id}:{_key(group)}", member, ts, window)
            if agg.satisfied(count):
                entity = _key(group) if group else _entity(event, rule)[0]
                detections.append(
                    Detection(
                        rule,
                        event,
                        entity,
                        group,
                        count=count,
                        explanation={
                            "aggregation": f"count({agg.distinct_field or ''})"
                            + (f" by {', '.join(agg.group_by)}" if agg.group_by else ""),
                            "value": count,
                            "threshold": f"{agg.op} {agg.threshold}",
                            "timeframe_seconds": int(window),
                        },
                    )
                )
        return detections

    async def _correlate(
        self, corr: Rule, step_rule: Rule, event: Event, ts: float
    ) -> Detection | None:
        spec = corr.correlation
        assert spec is not None
        group = _group(event, spec.group_by)
        if group is None:
            return None
        gkey = _key(group)
        window = spec.timespan.total_seconds()
        await self.store.add(f"cor:{corr.id}:{step_rule.id}:{gkey}", str(event.id), ts, window)
        if spec.steps[-1].rule_id != step_rule.id:
            return None
        # The last step just happened: every earlier step must have reached its count
        # inside the timespan.
        counts: dict[str, int] = {}
        for step in spec.steps[:-1]:
            n = await self.store.count(f"cor:{corr.id}:{step.rule_id}:{gkey}", ts - window, ts)
            if n < step.min_count:
                return None
            counts[step.rule_id] = n
        return Detection(
            corr,
            event,
            gkey,
            group,
            count=sum(counts.values()) + 1,
            explanation={"sequence": counts | {step_rule.id: 1}, "timespan_seconds": int(window)},
        )

    async def process_many(self, events: Iterable[Event]) -> list[Detection]:
        out: list[Detection] = []
        for event in sorted(events, key=lambda e: e.ts):
            out.extend(await self.process(event))
        return out
