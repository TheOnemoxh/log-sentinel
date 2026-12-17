from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinel.detection.condition import compile_condition
from sentinel.detection.engine import Engine
from sentinel.detection.matchers import RuleError, build_selection
from sentinel.detection.rules import load_rules, parse_duration, parse_rule
from sentinel.detection.store import MemoryWindowStore, RedisWindowStore
from sentinel.detection.testing import run_rule_tests
from sentinel.events import Event

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
ALL_RULES = load_rules(RULES_DIR)
T0 = datetime(2026, 1, 1, tzinfo=UTC)


def ev(**kw) -> Event:
    kw.setdefault("ts", T0)
    kw.setdefault("source", "sshd")
    kw.setdefault("category", "authentication")
    kw.setdefault("action", "ssh_login")
    kw.setdefault("message", "")
    return Event(**kw)


CASES = [(r, i) for r in ALL_RULES for i in range(len(r.tests))]


@pytest.mark.parametrize(("rule", "index"), CASES, ids=[f"{r.id}[{i}]" for r, i in CASES])
async def test_rule_file_cases(rule, index):
    results = await run_rule_tests(rule, ALL_RULES)
    result = results[index]
    assert result.passed, (
        f"{rule.id}: {result.name} expected {result.expected}, got {result.detections}"
    )


def test_every_alerting_rule_has_positive_and_negative_tests():
    for rule in ALL_RULES:
        if not rule.generate:
            continue
        expects = {t["expect"] for t in rule.tests}
        assert expects == {"alert", "none"}, rule.id
        assert rule.mitre, f"{rule.id} has no ATT&CK technique"


@pytest.mark.parametrize(
    ("key", "expected", "value", "hit"),
    [
        ("f", "abc", "ABC", True),
        ("f", "a*c", "abbbc", True),
        ("f", "a?c", "abc", True),
        ("f", r"a\*c", "a*c", True),
        ("f", r"a\*c", "abc", False),
        ("f|contains", "OR 1=1", "x or 1=1 y", True),
        ("f|startswith", "/wp", "/wp-admin", True),
        ("f|endswith", ".php", "/x.PHP", True),
        ("f|re", "^a+$", "aaa", True),
        ("f|re", "^A+$", "aaa", False),
        ("f|cidr", "203.0.113.0/24", "203.0.113.9", True),
        ("f|cidr", "203.0.113.0/24", "not-an-ip", False),
        ("f|gte", 400, 404, True),
        ("f|lt", 400, "x", False),
        ("f", 404, 404, True),
        ("f", True, True, True),
        ("f", None, None, True),
        ("f|exists", True, None, False),
        ("f|exists", False, None, True),
    ],
)
def test_value_modifiers(key, expected, value, hit):
    sel = build_selection("s", {key: expected})
    assert sel(ev(fields={"f": value})) is hit


def test_all_modifier_and_lists():
    both = build_selection("s", {"f|contains|all": ["a", "b"]})
    assert both(ev(fields={"f": "xaxbx"}))
    assert not both(ev(fields={"f": "xax"}))
    either = build_selection("s", {"f|contains": ["a", "b"]})
    assert either(ev(fields={"f": "xbx"}))
    alts = build_selection("s", [{"user": "a"}, {"user": "b"}])
    assert alts(ev(user="b")) and not alts(ev(user="c"))
    keywords = build_selection("s", ["Failed password"])
    assert keywords(ev(message="... failed PASSWORD ..."))
    multi = build_selection("s", {"f": "x"})
    assert multi(ev(fields={"f": ["y", "x"]}))


@pytest.mark.parametrize(
    "bad",
    [
        {"f|nope": 1},
        {"f|contains|startswith": "x"},
        {"f|re": "("},
        {"f|cidr": "nonsense"},
        {"f|gt": "x"},
        {"|contains": "x"},
        {"f": []},
    ],
)
def test_bad_selections(bad):
    with pytest.raises(RuleError):
        build_selection("s", bad)


def test_selection_shapes_rejected():
    for body in ({}, [], "text", [{"a": 1}, "b"]):
        with pytest.raises(RuleError):
            build_selection("s", body)


def test_condition_language():
    sels = {
        "a": build_selection("a", {"user": "a"}),
        "b": build_selection("b", {"host": "h"}),
        "sel_x": build_selection("sel_x", {"outcome": "failure"}),
        "sel_y": build_selection("sel_y", {"outcome": "success"}),
    }
    pred, agg = compile_condition("a and not (b or sel_x)", sels)
    assert agg is None
    assert pred(ev(user="a", host="z", outcome="success"))
    assert not pred(ev(user="a", host="h"))
    any_of, _ = compile_condition("1 of sel_*", sels)
    assert any_of(ev(outcome="success"))
    all_of, _ = compile_condition("all of sel_*", sels)
    assert not all_of(ev(outcome="success"))
    them, _ = compile_condition("all of them", sels)
    assert not them(ev(user="a"))
    _, agg = compile_condition("a | count(user) by src_ip, host > 3", sels)
    assert agg is not None
    assert (agg.distinct_field, agg.group_by, agg.op, agg.threshold) == (
        "user",
        ("src_ip", "host"),
        ">",
        3,
    )
    assert agg.satisfied(4) and not agg.satisfied(3)


@pytest.mark.parametrize(
    "condition",
    ["a and", "a or (b", "unknown", "1 of nothing_*", "a | sum(x) > 3", "a )", "a $ b"],
)
def test_condition_errors(condition):
    sels = {"a": build_selection("a", {"user": "a"}), "b": build_selection("b", {"user": "b"})}
    with pytest.raises(RuleError):
        compile_condition(condition, sels)


BASE = """
id: test-rule
title: Test
level: high
logsource: {service: sshd}
detection:
  selection: {action: ssh_login}
  condition: selection
"""


@pytest.mark.parametrize(
    ("patch", "message"),
    [
        ("id: Bad Id", "lowercase"),
        ("title: ''", "title"),
        ("level: severe", "level"),
        ("detection: {selection: {a: 1}}", "condition"),
        ("detection: {selection: {a: 1}, condition: 'selection | count() > 1'}", "timeframe"),
        ("logsource: [1]", "logsource"),
        ("tags: [1, 2]", "tags"),
        ("tests: 3", "tests"),
    ],
)
def test_rule_validation(patch, message):
    key = patch.split(":")[0]
    text = "\n".join(line for line in BASE.splitlines() if not line.startswith(key)) + "\n" + patch
    if key == "detection":
        text = "\n".join(line for line in text.splitlines() if not line.startswith("  ")) + "\n"
    with pytest.raises(RuleError, match=message):
        parse_rule(text)


def test_rule_yaml_must_be_a_map():
    with pytest.raises(RuleError):
        parse_rule("- 1\n- 2")
    with pytest.raises(RuleError):
        parse_rule("id: [unclosed")


def test_correlation_validation():
    corr = "id: c-rule\ntitle: C\nlevel: high\ncorrelation:\n  type: temporal_ordered\n  rules: [a-rule, b-rule]\n  group-by: [src_ip]\n  timespan: 5m\n"
    rule = parse_rule(corr)
    assert rule.correlation is not None and rule.entity_fields == ("src_ip",)
    for bad in (
        corr.replace("temporal_ordered", "event_count"),
        corr.replace("[a-rule, b-rule]", "[a-rule]"),
        corr.replace("  group-by: [src_ip]\n", ""),
        corr.replace("5m", "5 minutes"),
        corr + "detection: {s: {a: 1}, condition: s}\n",
        corr.replace("[a-rule, b-rule]", "[[1]]"),
        "id: c-rule\ntitle: C\ncorrelation: 3\n",
    ):
        with pytest.raises(RuleError):
            parse_rule(bad)


def test_load_rules_rejects_duplicates_and_bad_references(tmp_path):
    (tmp_path / "a.yml").write_text(BASE)
    (tmp_path / "b.yml").write_text(BASE)
    with pytest.raises(RuleError, match="duplicate"):
        load_rules(tmp_path)
    (tmp_path / "b.yml").write_text(
        "id: corr-rule\ntitle: C\nlevel: high\ncorrelation:\n  type: temporal_ordered\n  rules: [test-rule, missing-rule]\n  group-by: [src_ip]\n  timespan: 5m\n"
    )
    with pytest.raises(RuleError, match="unknown rule"):
        load_rules(tmp_path)


def test_duration():
    assert parse_duration("90s") == timedelta(seconds=90)
    assert parse_duration("2h") == timedelta(hours=2)
    with pytest.raises(RuleError):
        parse_duration("soon")


def test_rule_metadata():
    rule = next(r for r in ALL_RULES if r.id == "ssh-brute-force")
    assert rule.mitre == ["T1110.001"]
    assert rule.tactics == ["credential access"]
    summary = rule.summary()
    assert summary["kind"] == "event" and "count()" in summary["source"]


async def test_disabled_rules_do_not_fire():
    engine = Engine(ALL_RULES, enabled={r.id for r in ALL_RULES} - {"ssh-root-login"})
    assert not await engine.process(ev(outcome="success", user="root", src_ip="10.0.0.1"))
    engine.set_enabled({"ssh-root-login"})
    hits = await engine.process(ev(outcome="success", user="root", src_ip="10.0.0.1"))
    assert [d.rule.id for d in hits] == ["ssh-root-login"]
    assert hits[0].entity == "src_ip=10.0.0.1"


async def test_aggregation_detail_and_entity():
    engine = Engine(ALL_RULES)
    detections = []
    for i in range(10):
        detections += await engine.process(
            ev(outcome="failure", user="root", src_ip="203.0.113.5", ts=T0 + timedelta(seconds=i))
        )
    (d,) = [d for d in detections if d.rule.id == "ssh-brute-force"]
    assert d.entity == "src_ip=203.0.113.5"
    assert d.count == 10
    assert d.explanation["threshold"] == ">= 10"
    assert d.explanation["timeframe_seconds"] == 300


async def test_events_missing_group_fields_are_ignored():
    engine = Engine(ALL_RULES)
    for i in range(20):
        assert not [
            d
            for d in await engine.process(ev(outcome="failure", ts=T0 + timedelta(seconds=i)))
            if d.rule.id == "ssh-brute-force"
        ]


async def test_redis_store_matches_memory_store(redis):
    mem, red = MemoryWindowStore(), RedisWindowStore(redis, prefix="t:")
    for i, member in enumerate(["a", "b", "a", "c", "d"]):
        ts = 1000.0 + i * 30
        assert await mem.add("k", member, ts, 60) == await red.add("k", member, ts, 60)
    assert await mem.count("k", 1000, 1200) == await red.count("k", 1000, 1200)


async def test_correlation_with_redis_store(redis):
    engine = Engine(ALL_RULES, store=RedisWindowStore(redis))
    found = []
    for i in range(5):
        found += await engine.process(
            ev(outcome="failure", user="u", src_ip="198.51.100.1", ts=T0 + timedelta(seconds=i))
        )
    found += await engine.process(
        ev(outcome="success", user="u", src_ip="198.51.100.1", ts=T0 + timedelta(seconds=9))
    )
    corr = [d for d in found if d.rule.id == "ssh-success-after-failures"]
    assert len(corr) == 1
    assert corr[0].explanation["sequence"] == {"ssh-login-failed": 5, "ssh-login-success": 1}
    assert corr[0].rule.level == "critical"
