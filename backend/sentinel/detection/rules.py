"""Rule files: YAML in the Sigma layout, plus correlation rules and embedded tests."""

import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from sentinel.detection.condition import Aggregation, Predicate, compile_condition
from sentinel.detection.matchers import RuleError, build_selection
from sentinel.events import Event

LEVELS = ("informational", "low", "medium", "high", "critical")
_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
_TECHNIQUE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,127}$")
# Sigma logsource categories mapped onto our normalized `category` values.
_CATEGORY_ALIASES = {"webserver": "web", "process_creation": "process"}
DEFAULT_ENTITY_FIELDS = ("src_ip", "user", "host")


def parse_duration(text: str) -> timedelta:
    m = _DURATION.match(str(text).strip())
    if not m:
        raise RuleError(f"invalid duration {text!r}; use e.g. 30s, 5m, 1h")
    return timedelta(**{_UNITS[m[2]]: int(m[1])})


@dataclass(frozen=True, slots=True)
class CorrelationStep:
    rule_id: str
    min_count: int = 1


@dataclass(frozen=True, slots=True)
class Correlation:
    type: str
    steps: tuple[CorrelationStep, ...]
    group_by: tuple[str, ...]
    timespan: timedelta


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    level: str
    description: str = ""
    status: str = "stable"
    author: str = ""
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    logsource: dict[str, str] = field(default_factory=dict)
    generate: bool = True
    predicate: Predicate | None = None
    aggregation: Aggregation | None = None
    timeframe: timedelta | None = None
    correlation: Correlation | None = None
    entity_fields: tuple[str, ...] = DEFAULT_ENTITY_FIELDS
    tests: tuple[dict[str, Any], ...] = ()
    source_text: str = ""
    path: Path | None = None

    @property
    def mitre(self) -> list[str]:
        return [m[1].upper() for t in self.tags if (m := _TECHNIQUE.match(t))]

    @property
    def tactics(self) -> list[str]:
        return [
            t.split(".", 1)[1].replace("_", " ").replace("-", " ")
            for t in self.tags
            if t.lower().startswith("attack.") and not _TECHNIQUE.match(t)
        ]

    def applies_to(self, event: Event) -> bool:
        service = self.logsource.get("service")
        if service and event.source != service:
            return False
        category = self.logsource.get("category")
        return not (category and event.category != _CATEGORY_ALIASES.get(category, category))

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "level": self.level,
            "status": self.status,
            "tags": list(self.tags),
            "mitre": self.mitre,
            "tactics": self.tactics,
            "logsource": self.logsource,
            "kind": "correlation" if self.correlation else "event",
            "generate": self.generate,
            "source": self.source_text,
        }


def _strings(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise RuleError(f"{name} must be a string list")


def _parse_correlation(body: Any) -> Correlation:
    if not isinstance(body, dict):
        raise RuleError("correlation must be a map")
    ctype = body.get("type")
    if ctype != "temporal_ordered":
        raise RuleError(f"unsupported correlation type {ctype!r} (supported: temporal_ordered)")
    steps: list[CorrelationStep] = []
    for item in body.get("rules") or []:
        if isinstance(item, str):
            steps.append(CorrelationStep(item))
        elif isinstance(item, dict) and len(item) == 1:
            ((rid, n),) = item.items()
            steps.append(CorrelationStep(str(rid), int(n)))
        else:
            raise RuleError("correlation rules entries are names or {name: min_count}")
    if len(steps) < 2:
        raise RuleError("a temporal_ordered correlation needs at least two rules")
    group_by = _strings(body.get("group-by"), "group-by")
    if not group_by:
        raise RuleError("correlation needs group-by")
    return Correlation(
        type=ctype,
        steps=tuple(steps),
        group_by=group_by,
        timespan=parse_duration(body.get("timespan", "")),
    )


MAX_RULE_BYTES = 64 * 1024


def _load_yaml(text: str) -> Any:
    """safe_load, minus aliases: `*ref` lets a few hundred bytes expand into gigabytes."""
    if len(text.encode()) > MAX_RULE_BYTES:
        raise RuleError(f"a rule file may not exceed {MAX_RULE_BYTES} bytes")
    try:
        if any(isinstance(ev, yaml.AliasEvent) for ev in yaml.parse(text, Loader=yaml.SafeLoader)):
            raise RuleError("YAML aliases (*name) are not allowed in rules")
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"invalid YAML: {exc}") from exc
    except RecursionError as exc:
        raise RuleError("rule is nested too deeply") from exc


def parse_rule(text: str, path: Path | None = None) -> Rule:
    doc = _load_yaml(text)
    if not isinstance(doc, dict):
        raise RuleError("a rule file must be a YAML map")
    rid = str(doc.get("id", ""))
    if not _ID.match(rid):
        raise RuleError(f"rule id {rid!r} must be lowercase letters, digits and dashes")
    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise RuleError(f"{rid}: title is required")
    level = doc.get("level", "medium")
    if level not in LEVELS:
        raise RuleError(f"{rid}: level must be one of {LEVELS}")
    logsource = doc.get("logsource") or {}
    if not isinstance(logsource, dict):
        raise RuleError(f"{rid}: logsource must be a map")
    tests = doc.get("tests") or []
    if not isinstance(tests, list):
        raise RuleError(f"{rid}: tests must be a list")

    rule = Rule(
        id=rid,
        title=title.strip(),
        level=level,
        description=str(doc.get("description", "")).strip(),
        status=str(doc.get("status", "stable")),
        author=str(doc.get("author", "")),
        tags=_strings(doc.get("tags"), "tags"),
        references=_strings(doc.get("references"), "references"),
        falsepositives=_strings(doc.get("falsepositives"), "falsepositives"),
        logsource={str(k): str(v) for k, v in logsource.items()},
        generate=bool(doc.get("generate", True)),
        tests=tuple(tests),
        source_text=text,
        path=path,
    )
    if "entity" in doc:
        rule.entity_fields = _strings(doc["entity"], "entity")

    if "correlation" in doc:
        if "detection" in doc:
            raise RuleError(f"{rid}: a rule has either detection or correlation, not both")
        rule.correlation = _parse_correlation(doc["correlation"])
        rule.entity_fields = rule.correlation.group_by
        return rule

    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError(f"{rid}: detection with a condition is required")
    try:
        selections = {
            name: build_selection(name, body)
            for name, body in detection.items()
            if name not in ("condition", "timeframe")
        }
        condition = detection["condition"]
        if isinstance(condition, list):
            condition = " or ".join(f"({c})" for c in condition)
        rule.predicate, rule.aggregation = compile_condition(str(condition), selections)
    except RuleError as exc:
        raise RuleError(f"{rid}: {exc}") from exc
    timeframe = detection.get("timeframe")
    if rule.aggregation:
        if not timeframe:
            raise RuleError(f"{rid}: an aggregation needs detection.timeframe")
        rule.timeframe = parse_duration(timeframe)
        if rule.aggregation.group_by:
            rule.entity_fields = rule.aggregation.group_by
    return rule


def load_rules(directory: Path) -> list[Rule]:
    rules: list[Rule] = []
    seen: dict[str, Path] = {}
    for path in sorted(directory.rglob("*.y*ml")):
        rule = parse_rule(path.read_text(encoding="utf-8"), path)
        if rule.id in seen:
            raise RuleError(f"duplicate rule id {rule.id!r} in {path} and {seen[rule.id]}")
        seen[rule.id] = path
        rules.append(rule)
    validate_references(rules)
    return rules


def validate_references(rules: list[Rule]) -> None:
    by_id = {r.id: r for r in rules}
    for rule in rules:
        if not rule.correlation:
            continue
        for step in rule.correlation.steps:
            ref = by_id.get(step.rule_id)
            if ref is None:
                raise RuleError(f"{rule.id}: correlation references unknown rule {step.rule_id!r}")
            if ref.correlation is not None:
                raise RuleError(f"{rule.id}: correlations cannot reference correlations")


def rules_mtime(directory: Path) -> float:
    """Newest modification time of the rule files, to notice edits without a restart."""
    return max((p.stat().st_mtime for p in directory.rglob("*.y*ml")), default=0.0)
