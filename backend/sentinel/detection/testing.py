"""Run the test cases embedded in rule files.

    tests:
      - name: ten failures from one address fire
        expect: alert            # or: none
        events:
          - {action: ssh_login, outcome: failure, src_ip: 203.0.113.5, repeat: 10, every: 5s}
        logs:                    # raw lines go through the real parsers
          - source_type: nginx
            lines: ['203.0.113.9 - - [01/Jan/2026:00:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "curl"']

Event entries accept `repeat`, `every` (spacing, default 1s), `after` (a gap before the entry)
and `vary` (field -> list of values cycled across repeats). `source`/`category` default
to the rule's logsource.
"""

import itertools
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel.detection.engine import Engine
from sentinel.detection.matchers import RuleError
from sentinel.detection.rules import _CATEGORY_ALIASES, Rule, parse_duration
from sentinel.events import Event
from sentinel.parsers import parse_line

BASE_TIME = datetime(2026, 1, 1, tzinfo=UTC)
_TOP = {"source", "category", "action", "outcome", "host", "src_ip", "user", "message"}
_CONTROL = {"repeat", "every", "after", "vary"}


@dataclass(slots=True)
class TestResult:
    rule_id: str
    name: str
    passed: bool
    expected: str
    detections: int


def _defaults(rule: Rule, rules: dict[str, Rule]) -> dict[str, Any]:
    source_rule = rule
    if rule.correlation:
        source_rule = rules[rule.correlation.steps[0].rule_id]
    out: dict[str, Any] = {}
    if service := source_rule.logsource.get("service"):
        out["source"] = service
    if category := source_rule.logsource.get("category"):
        out["category"] = _CATEGORY_ALIASES.get(category, category)
    return out


def build_events(case: dict[str, Any], defaults: dict[str, Any]) -> list[Event]:
    now = BASE_TIME
    events: list[Event] = []
    for entry in case.get("events") or []:
        spec = {**defaults, **(case.get("defaults") or {}), **entry}
        repeat = int(spec.get("repeat", 1))
        every = parse_duration(spec.get("every", "1s"))
        if "after" in spec:
            now += parse_duration(spec["after"])
        vary: dict[str, list[Any]] = spec.get("vary") or {}
        cycles = {k: itertools.cycle(v) for k, v in vary.items()}
        for _ in range(repeat):
            data = {k: v for k, v in spec.items() if k not in _CONTROL}
            for k, it in cycles.items():
                data[k] = next(it)
            top = {k: data.pop(k) for k in list(data) if k in _TOP}
            extra = data.pop("fields", {}) or {}
            events.append(
                Event(
                    ts=now,
                    source=top.get("source", "test"),
                    category=top.get("category", "other"),
                    action=top.get("action", "test"),
                    outcome=top.get("outcome", "unknown"),
                    host=top.get("host", "test-host"),
                    src_ip=top.get("src_ip"),
                    user=top.get("user"),
                    message=top.get("message", ""),
                    fields={**data, **extra},
                )
            )
            now += every
    for block in case.get("logs") or []:
        source_type = block.get("source_type", "syslog")
        if "after" in block:
            now += parse_duration(block["after"])
        for _ in range(int(block.get("repeat", 1))):
            for line in block.get("lines") or []:
                events.append(parse_line(line, source_type, host="test-host", now=now))
                now += timedelta(seconds=1)
    if not events:
        raise RuleError(f"test {case.get('name')!r} has no events")
    return events


async def run_rule_tests(rule: Rule, rules: list[Rule]) -> list[TestResult]:
    by_id = {r.id: r for r in rules}
    results: list[TestResult] = []
    for i, case in enumerate(rule.tests):
        name = str(case.get("name", f"case {i + 1}"))
        expect = case.get("expect")
        if expect not in ("alert", "none"):
            raise RuleError(f"{rule.id}: test {name!r} needs expect: alert|none")
        engine = Engine(rules)  # fresh in-memory windows per case
        detections = [
            d
            for d in await engine.process_many(build_events(case, _defaults(rule, by_id)))
            if d.rule.id == rule.id
        ]
        passed = bool(detections) if expect == "alert" else not detections
        results.append(TestResult(rule.id, name, passed, expect, len(detections)))
    return results
