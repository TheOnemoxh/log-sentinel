import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import respx
from sqlalchemy import func, select

from sentinel.config import get_settings
from sentinel.models import Alert, EventRecord, RuleState
from sentinel.services.queue import RawQueue, RawRecord
from sentinel.worker import Worker, to_event


def _ssh(ts: datetime, ip: str, ok: bool = False, user: str = "root") -> RawRecord:
    stamp = f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')}"
    verb = "Accepted password" if ok else "Failed password"
    return RawRecord(
        line=f"{stamp} bastion sshd[1]: {verb} for {user} from {ip} port 4 ssh2",
        source_type="auth",
        received_at=datetime.now(UTC).isoformat(),
    )


async def _worker(redis, sessionmaker, **kw) -> Worker:
    worker = Worker(redis, sessionmaker, consumer="test", **kw)
    await worker.setup()
    return worker


async def _drain(worker: Worker) -> list:
    changed = []
    while batch := await worker.queue.read("test", block_ms=10):
        changed += await worker.handle(batch)
    return changed


async def test_pipeline_stores_events_and_dedups_alerts(redis, sessionmaker, session):
    worker = await _worker(redis, sessionmaker)
    queue = RawQueue(redis)
    now = datetime.now(UTC).replace(microsecond=0)
    await queue.publish([_ssh(now - timedelta(seconds=60 - i), "203.0.113.7") for i in range(25)])
    await queue.publish([_ssh(now, "203.0.113.7", ok=True, user="deploy")])
    await queue.publish([RawRecord(line="garbage line", source_type="auth")])

    pubsub = redis.pubsub()
    await pubsub.subscribe(get_settings().alerts_channel)
    await pubsub.get_message(timeout=1)
    changed = await _drain(worker)

    assert await session.scalar(select(func.count()).select_from(EventRecord)) == 27
    alerts = {a.rule_id: a for a in await session.scalars(select(Alert))}
    assert set(alerts) == {"ssh-brute-force", "ssh-success-after-failures"}
    brute = alerts["ssh-brute-force"]
    assert brute.count == 16  # 10th..25th failure merged into one alert
    assert brute.entity == "src_ip=203.0.113.7" and brute.mitre == ["T1110.001"]
    assert len(brute.event_ids) == 16
    assert brute.explanation["threshold"] == ">= 10"
    assert alerts["ssh-success-after-failures"].severity == "critical"
    assert any(c["created"] for c in changed)

    state = await session.get(RuleState, "ssh-brute-force")
    assert state is not None and state.hits == 16 and state.last_hit is not None

    message = await pubsub.get_message(timeout=1)
    assert message is not None and json.loads(message["data"])["rule_id"] in alerts
    await pubsub.aclose()
    assert await queue.lag() == 0


async def test_closed_alerts_are_not_reopened(redis, sessionmaker, session):
    worker = await _worker(redis, sessionmaker)
    now = datetime.now(UTC).replace(microsecond=0)
    await RawQueue(redis).publish(
        [_ssh(now - timedelta(seconds=30 - i), "198.51.100.2") for i in range(10)]
    )
    await _drain(worker)
    alert = await session.scalar(select(Alert))
    alert.status = "closed_false_positive"
    await session.commit()
    await RawQueue(redis).publish([_ssh(now, "198.51.100.2")])
    await _drain(worker)
    assert await session.scalar(select(func.count()).select_from(Alert)) == 2


@respx.mock
async def test_new_alerts_trigger_webhooks(redis, sessionmaker, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(
        settings,
        "webhook_urls",
        ["https://hooks.example.com/x", "https://discord.com/api/webhooks/1/abc"],
    )
    generic = respx.post("https://hooks.example.com/x").mock(return_value=httpx.Response(204))
    discord = respx.post("https://discord.com/api/webhooks/1/abc").mock(
        return_value=httpx.Response(204)
    )
    worker = await _worker(redis, sessionmaker, http=httpx.AsyncClient())
    now = datetime.now(UTC).replace(microsecond=0)
    await RawQueue(redis).publish(
        [_ssh(now - timedelta(seconds=20 - i), "192.0.2.9") for i in range(12)]
    )
    await _drain(worker)
    assert generic.call_count == 1  # one new alert, later merges do not notify
    assert json.loads(generic.calls[0].request.content)["alert"]["rule_id"] == "ssh-brute-force"
    assert "SSH brute force" in json.loads(discord.calls[0].request.content)["content"]


async def test_rule_toggle_and_hot_reload(redis, sessionmaker, session, tmp_path, monkeypatch):
    import shutil

    rules_dir = tmp_path / "rules"
    shutil.copytree(get_settings().rules_dir, rules_dir)
    monkeypatch.setattr(get_settings(), "rules_dir", rules_dir)
    worker = await _worker(redis, sessionmaker)
    state = await session.get(RuleState, "ssh-root-login")
    state.enabled = False
    await session.commit()
    await worker.refresh_rules()
    assert "ssh-root-login" not in worker.engine.enabled

    (rules_dir / "linux" / "extra.yml").write_text(
        "id: extra-rule\ntitle: Extra\nlevel: low\nlogsource: {service: sshd}\n"
        "detection:\n  s: {user: nobody}\n  condition: s\n"
    )
    import os

    os.utime(rules_dir / "linux" / "extra.yml", (9e9, 9e9))
    await worker.refresh_rules()
    assert "extra-rule" in worker.engine.by_id and "extra-rule" in worker.engine.enabled

    (rules_dir / "linux" / "extra.yml").write_text("id: broken")
    os.utime(rules_dir / "linux" / "extra.yml", (9.1e9, 9.1e9))
    await worker.refresh_rules()  # keeps the last good set
    assert "extra-rule" in worker.engine.by_id


async def test_reclaim_and_maintenance(redis, sessionmaker, session):
    worker = await _worker(redis, sessionmaker)
    queue = RawQueue(redis)
    await queue.publish([_ssh(datetime.now(UTC), "10.0.0.1")])
    assert len(await queue.read("crashed", block_ms=10)) == 1  # read but never acked
    reclaimed = await queue.reclaim("test", idle_ms=0)
    assert len(reclaimed) == 1
    await worker.handle(reclaimed)
    assert await queue.lag() == 0
    await worker.maintenance()


async def test_run_loop_stops(redis, sessionmaker):
    worker = Worker(redis, sessionmaker, consumer="loop")
    task = asyncio.create_task(worker.run())
    await RawQueue(redis).publish([_ssh(datetime.now(UTC), "10.0.0.1")])
    await asyncio.sleep(1.5)
    worker.stop()
    await asyncio.wait_for(task, 5)
    async with sessionmaker() as s:
        assert await s.scalar(select(func.count()).select_from(EventRecord)) == 1


def test_to_event_tolerates_bad_agent_id():
    event = to_event(RawRecord(line="x", source_type="auth", agent_id="not-a-uuid"))
    assert event.agent_id is None and event.action == "unparsed"


async def test_invalid_ip_does_not_break_batch(redis, sessionmaker, session):
    worker = await _worker(redis, sessionmaker)
    await RawQueue(redis).publish(
        [
            RawRecord(
                line='999.1.1.1 - - [17/Dec/2026:06:00:01 +0000] "GET / HTTP/1.1" 200 1 "-" "x"',
                source_type="nginx",
            ),
            _ssh(datetime.now(UTC), "10.0.0.1"),
        ]
    )
    await _drain(worker)
    rows = list(await session.scalars(select(EventRecord).order_by(EventRecord.source)))
    assert len(rows) == 2
    web = next(r for r in rows if r.source == "nginx")
    assert web.src_ip is None and web.fields["source.address"] == "999.1.1.1"
