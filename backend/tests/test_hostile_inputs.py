"""Inputs an attacker controls: log lines, timestamps, search queries, rule YAML, bodies.

Each test pins a finding from the security review so it cannot come back.
"""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import select

from sentinel.detection.matchers import RuleError
from sentinel.detection.rules import parse_rule
from sentinel.models import EventRecord
from sentinel.parsers import parse_line
from sentinel.parsers.syslog import _bsd_timestamp
from sentinel.services.queue import RawQueue, RawRecord
from sentinel.worker import Worker, to_event
from tests.conftest import auth

RULE = """
id: test-rule
title: Test
level: low
detection:
  sel:
    message|contains: x
  condition: {condition}
"""


async def test_nul_bytes_are_stored_not_crashing_the_worker(redis, sessionmaker):
    worker = Worker(redis, sessionmaker, consumer="t")
    await worker.setup()
    queue = RawQueue(redis)
    now = datetime.now(UTC).isoformat()
    await queue.publish(
        [
            RawRecord(
                line="sshd[1]: Failed password for ro\x00ot from 1.2.3.4",
                source_type="auth",
                received_at=now,
            ),
            RawRecord(line="normal line", source_type="syslog", received_at=now),
        ]
    )
    await worker.process(await queue.read("t", block_ms=10))
    async with sessionmaker() as session:
        messages = list(await session.scalars(select(EventRecord.message)))
    assert len(messages) == 2 and not any("\x00" in m for m in messages)
    assert await queue.lag() == 0  # nothing left pending


def test_sshd_username_cannot_spoof_the_source_address():
    line = (
        "Dec 17 06:00:01 h sshd[1]: Failed password for invalid user x from 10.20.0.11 port 1 "
        "from 203.0.113.7 port 51022 ssh2"
    )
    event = parse_line(line, "auth", now=datetime(2026, 12, 17, 7, tzinfo=UTC))
    assert event.src_ip == "203.0.113.7"


def test_future_and_ancient_timestamps_are_clamped_to_receive_time():
    received = datetime.now(UTC)
    future = (received + timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = RawRecord(
        line=f"{future} h sshd[1]: hello", source_type="syslog", received_at=received.isoformat()
    )
    event = to_event(rec)
    assert event.ts == received and event.fields["event.original_ts"].startswith(future[:10])


def test_bsd_timestamps_use_the_configured_zone_and_handle_feb_29():
    bogota = ZoneInfo("America/Bogota")
    now = datetime(2027, 3, 1, 12, tzinfo=UTC)
    assert _bsd_timestamp("Mar  1 06:00:00", now, bogota) == datetime(2027, 3, 1, 11, tzinfo=UTC)
    assert _bsd_timestamp("Feb 29 10:00:00", now, UTC).year == 2024  # last leap year


async def test_search_with_naive_times_and_bad_casts_is_never_a_500(app_client, analyst):
    headers = auth(analyst)
    naive = await app_client.get(
        "/api/v1/events",
        params={"start": "2026-12-01T00:00:00", "end": "2026-12-02T00:00:00"},
        headers=headers,
    )
    assert naive.status_code == 200
    for q, code in (
        ("http.user_agent:>5", 200),  # non-numeric values are skipped, not a SQL error
        ("action:>5", 422),  # text column
        ("(" * 200 + "x" + ")" * 200, 422),  # nesting limit
        ("NOT " * 100 + "x", 422),
    ):
        resp = await app_client.get("/api/v1/events", params={"q": q}, headers=headers)
        assert resp.status_code == code, q
    too_long = await app_client.get(
        "/api/v1/events",
        params={"start": "2026-01-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"},
        headers=headers,
    )
    assert too_long.status_code == 422


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("a: &x [1, 2]\nb: *x\n", "aliases"),
        (RULE.format(condition="(" * 40 + "sel" + ")" * 40), "nested"),
        (RULE.format(condition="not " * 40 + "sel"), "nested"),
        (
            RULE.replace("message|contains: x", 'message|re: "(a+)+$"').format(condition="sel"),
            "nested quantifiers",
        ),
        ("x" * 70_000, "exceed"),
    ],
)
def test_hostile_rules_are_refused(source, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(source)


async def test_rule_dry_run_needs_an_analyst_and_is_rate_limited(app_client, viewer, analyst):
    body = {"source": RULE.format(condition="sel"), "minutes": 5}
    forbidden = await app_client.post("/api/v1/rules/test", json=body, headers=auth(viewer))
    assert forbidden.status_code == 403
    codes = [
        (await app_client.post("/api/v1/rules/test", json=body, headers=auth(analyst))).status_code
        for _ in range(11)
    ]
    assert codes[:10] == [200] * 10 and codes[10] == 429


async def test_chunked_bodies_are_limited_by_bytes(app_client, agent_key):
    from sentinel.config import get_settings

    size = get_settings().max_body_bytes + 1

    async def chunks():
        for _ in range(size // 65536 + 1):
            yield b"x" * 65536

    resp = await app_client.post(
        "/api/v1/ingest",
        content=chunks(),
        headers={"X-API-Key": agent_key, "Content-Type": "application/json"},
    )
    assert resp.status_code == 413


async def test_retried_batch_is_queued_once(app_client, agent_key, redis):
    body = {"batch_id": "batch-0001", "events": [{"line": "hello", "source_type": "syslog"}]}
    headers = {"X-API-Key": agent_key}
    first = await app_client.post("/api/v1/ingest", json=body, headers=headers)
    again = await app_client.post("/api/v1/ingest", json=body, headers=headers)
    assert first.json()["accepted"] == 1 and again.json() == {
        "accepted": 0,
        "rejected": 0,
        "duplicate": True,
    }
    assert await RawQueue(redis).lag() <= 1


async def test_readiness_reports_dependencies(app_client):
    resp = await app_client.get("/api/v1/readyz")
    assert resp.status_code == 200 and resp.json()["checks"] == {"postgres": "ok", "redis": "ok"}


async def test_poison_message_is_isolated_then_dead_lettered(redis, sessionmaker, monkeypatch):
    from sentinel.config import get_settings

    worker = Worker(redis, sessionmaker, consumer="t")
    await worker.setup()
    queue = RawQueue(redis)
    now = datetime.now(UTC).isoformat()
    await queue.publish(
        [RawRecord(line=f"line {i}", source_type="syslog", received_at=now) for i in range(4)]
        + [RawRecord(line="poison", source_type="syslog", received_at=now)]
    )
    real = worker.handle

    async def handle(batch):
        if any(rec.line == "poison" for _, rec in batch):
            raise RuntimeError("cannot store this one")
        return await real(batch)

    monkeypatch.setattr(worker, "handle", handle)
    await worker.process(await queue.read("t", block_ms=10))
    async with sessionmaker() as session:
        stored = list(await session.scalars(select(EventRecord.message)))
    assert sorted(stored) == [f"line {i}" for i in range(4)]  # the good ones went through

    monkeypatch.setattr(get_settings(), "max_deliveries", 0)
    original = queue.reclaim
    monkeypatch.setattr(worker.queue, "reclaim", lambda consumer: original(consumer, idle_ms=0))
    await worker.recover()
    assert await redis.xlen(get_settings().dead_letter_stream) == 1
    assert (await redis.xpending(get_settings().stream_name, get_settings().stream_group))[
        "pending"
    ] == 0


async def test_concurrent_workers_open_one_alert(sessionmaker):
    import asyncio

    from sqlalchemy import func

    from sentinel.models import Alert
    from sentinel.services.alerts import AlertCandidate, upsert_alert

    def cand() -> AlertCandidate:
        return AlertCandidate(
            rule_id="ssh-brute-force",
            title="SSH brute force",
            description="",
            severity="high",
            detector="rule",
            entity="src_ip=203.0.113.7",
            group_key={"src_ip": "203.0.113.7"},
            mitre=[],
            ts=datetime.now(UTC),
            event_ids=[],
        )

    async def one() -> None:
        async with sessionmaker.begin() as session:
            await upsert_alert(session, cand(), timedelta(minutes=30))
            await asyncio.sleep(0.05)  # hold the transaction open while the other one runs

    await asyncio.gather(*(one() for _ in range(4)))
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(Alert)) == 1
        assert await session.scalar(select(Alert.count)) == 4
