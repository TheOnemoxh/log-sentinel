import json

import pytest
from starlette.testclient import TestClient

from sentinel.cli import build_parser, main
from sentinel.db import get_engine, get_sessionmaker
from tests.conftest import auth


@pytest.fixture
def fresh_engine():
    """Sync tests run their own event loop; give them their own connection pool."""
    get_sessionmaker.cache_clear()
    get_engine.cache_clear()
    yield
    get_sessionmaker.cache_clear()
    get_engine.cache_clear()


def test_test_rules_command(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["test-rules", "-v"])
    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    assert "16 rules (14 alerting), 37 test cases, 0 failed" in out


def test_test_rules_command_reports_failures(tmp_path, capsys):
    (tmp_path / "r.yml").write_text(
        "id: bad-rule\ntitle: B\nlevel: low\nlogsource: {service: sshd}\n"
        "detection:\n  s: {user: root}\n  condition: s\n"
        "tests:\n  - name: wrong\n    expect: none\n    events: [{user: root}]\n"
    )
    with pytest.raises(SystemExit) as exit_info:
        main(["test-rules", "--rules-dir", str(tmp_path)])
    assert exit_info.value.code == 1
    assert "FAIL bad-rule: wrong" in capsys.readouterr().out


def test_train_command(tmp_path, capsys):
    out, report = tmp_path / "m.joblib", tmp_path / "r.json"
    main(
        [
            "train",
            "--hours",
            "3",
            "--eval-hours",
            "1",
            "--attacks",
            "10",
            "--output",
            str(out),
            "--report",
            str(report),
        ]
    )
    assert out.exists()
    data = json.loads(report.read_text())
    assert data["metrics"]["recall"] >= 0.8
    assert "precision" in capsys.readouterr().err


def test_user_agent_and_seed_commands(fresh_engine, tmp_path, capsys):
    main(["create-user", "x@example.com", "X", "a-long-password", "--role", "admin"])
    main(["create-user", "x@example.com", "X", "a-long-password"])
    assert capsys.readouterr().out.split() == ["created", "already", "exists"]
    main(["create-agent", "web-01"])
    assert capsys.readouterr().out.startswith("lsk_")
    with pytest.raises(SystemExit):
        main(["create-agent", "web-01"])
    key_file = tmp_path / "key"
    main(
        [
            "seed",
            "--admin-password",
            "admin-password-1",
            "--analyst-password",
            "analyst-pass-1",
            "--key-file",
            str(key_file),
        ]
    )
    assert key_file.read_text().startswith("lsk_")
    assert oct(key_file.stat().st_mode)[-3:] == "600"
    main(["retention"])


def test_parser_has_every_command():
    sub = next(a for a in build_parser()._actions if a.dest == "command")
    assert set(sub.choices) == {
        "api",
        "worker",
        "syslog",
        "create-user",
        "create-agent",
        "seed",
        "train",
        "test-rules",
        "simulate",
        "retention",
    }


def test_alert_websocket(fresh_engine, admin):
    from sentinel.api.main import create_app

    with TestClient(create_app()) as client:
        with client.websocket_connect("/api/v1/ws/alerts") as ws:
            ws.send_text("not-a-token")
            with pytest.raises(Exception):  # noqa: B017 - closed with code 4401
                ws.receive_json()
        with client.websocket_connect("/api/v1/ws/alerts") as ws:
            ws.send_text(auth(admin)["Authorization"].split()[1])
            assert ws.receive_json() == {"type": "ready"}
            import redis

            from sentinel.config import get_settings

            r = redis.Redis.from_url(get_settings().redis_url)
            r.publish(get_settings().alerts_channel, json.dumps({"id": "a1", "title": "t"}))
            assert ws.receive_json() == {"id": "a1", "title": "t"}
            r.close()


def test_train_from_stored_traffic(fresh_engine, tmp_path):
    import asyncio
    from datetime import UTC, datetime, timedelta

    from sentinel.parsers import parse_line
    from sentinel.services.storage import store_events
    from sentinel.simulator import Simulator

    start = datetime.now(UTC) - timedelta(hours=2)
    events = [
        parse_line(s.line, s.source_type, host=s.host, now=s.ts + timedelta(seconds=1))
        for s in Simulator(9).normal(start, timedelta(hours=2))
    ]

    async def store() -> None:
        async with get_sessionmaker().begin() as session:
            await store_events(session, events)
        await get_engine().dispose()

    asyncio.run(store())
    get_sessionmaker.cache_clear()
    get_engine.cache_clear()
    out = tmp_path / "m.joblib"
    main(
        [
            "train",
            "--from-db",
            "--hours",
            "3",
            "--eval-hours",
            "1",
            "--attacks",
            "5",
            "--output",
            str(out),
        ]
    )
    assert out.exists() and out.with_name("m.joblib.sha256").exists()
