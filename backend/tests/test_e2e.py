"""End to end: simulated attacks go through the real HTTP API, queue, worker and database."""

import asyncio
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from sentinel.models import Alert
from sentinel.simulator import Simulator
from sentinel.worker import Worker

EXPECTED = {
    "ssh_brute_force": {"ssh-brute-force"},
    "ssh_compromise": {"ssh-brute-force", "ssh-success-after-failures"},
    "password_spray": {"ssh-password-spraying", "ssh-user-enumeration"},
    "web_scan": {
        "web-scanner-user-agent",
        "web-sql-injection",
        "web-path-traversal",
        "web-directory-enumeration",
        "web-sensitive-path",
    },
    "persistence": {"account-created", "cron-persistence", "indicator-removal"},
}


async def test_every_scenario_is_detected_within_seconds(
    app_client, agent_key, redis, sessionmaker
):
    sim = Simulator(11)
    worker = Worker(redis, sessionmaker, consumer="e2e")
    task = asyncio.create_task(worker.run())
    try:
        now = datetime.now(UTC).replace(microsecond=0)
        lines = sim.normal(now, timedelta(minutes=2))
        for scenario in sim.scenarios().values():
            lines += scenario(now)
        started = time.monotonic()
        for i in range(0, len(lines), 500):
            body = {
                "events": [
                    {"line": s.line, "source_type": s.source_type, "host": s.host}
                    for s in lines[i : i + 500]
                ]
            }
            resp = await app_client.post(
                "/api/v1/ingest", json=body, headers={"X-API-Key": agent_key}
            )
            assert resp.status_code == 202
        wanted = set().union(*EXPECTED.values())
        found: set[str] = set()
        while time.monotonic() - started < 10 and not wanted <= found:
            await asyncio.sleep(0.25)
            async with sessionmaker() as session:
                found = set(await session.scalars(select(Alert.rule_id)))
        assert wanted <= found, f"missing: {wanted - found}"
        # Normal traffic alone raises nothing beyond what the attacks explain.
        assert found - wanted <= {"ssh-root-login"}
    finally:
        worker.stop()
        await asyncio.wait_for(task, 5)
