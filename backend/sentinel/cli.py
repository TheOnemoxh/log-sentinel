"""`sentinel` command line: run services, manage users/agents, train the model, simulate."""

import argparse
import asyncio
import json
import os
import sys
import time
from collections.abc import Coroutine
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sentinel.config import get_settings


def _run_db[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine that uses the database, then close the pool bound to its event loop."""
    from sentinel.db import get_engine, get_sessionmaker

    async def wrapper() -> T:
        try:
            return await coro
        finally:
            await get_engine().dispose()
            get_sessionmaker.cache_clear()
            get_engine.cache_clear()

    return asyncio.run(wrapper())


def _cmd_api(args: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run(
        "sentinel.api.main:app",
        host=args.host,
        port=args.port,
        proxy_headers=True,
        # Only the reverse proxy may set the client address; anyone else could spoof
        # X-Forwarded-For and dodge the per-IP login limit.
        forwarded_allow_ips=get_settings().forwarded_allow_ips,
    )


def _cmd_worker(_: argparse.Namespace) -> None:
    from sentinel.worker import main

    asyncio.run(main())


def _cmd_syslog(_: argparse.Namespace) -> None:
    from sentinel.ingest.syslog_server import serve
    from sentinel.logging import configure_logging

    configure_logging()
    asyncio.run(serve())


async def _create_user(email: str, name: str, password: str, role: str) -> bool:
    from sqlalchemy import select

    from sentinel.db import get_sessionmaker
    from sentinel.models import User
    from sentinel.security import hash_secret

    async with get_sessionmaker().begin() as session:
        if await session.scalar(select(User).where(User.email == email.lower())):
            return False
        session.add(
            User(email=email.lower(), name=name, password_hash=hash_secret(password), role=role)
        )
    return True


async def _create_agent(name: str, replace: bool = False) -> str | None:
    from sqlalchemy import delete, select

    from sentinel.db import get_sessionmaker
    from sentinel.models import Agent
    from sentinel.security import generate_api_key, hash_secret

    async with get_sessionmaker().begin() as session:
        if await session.scalar(select(Agent).where(Agent.name == name)):
            if not replace:
                return None
            await session.execute(delete(Agent).where(Agent.name == name))
        key, prefix = generate_api_key()
        session.add(Agent(name=name, key_prefix=prefix, key_hash=hash_secret(key)))
    return key


def _cmd_create_user(args: argparse.Namespace) -> None:
    created = _run_db(_create_user(args.email, args.name, args.password, args.role))
    print("created" if created else "already exists")


def _cmd_create_agent(args: argparse.Namespace) -> None:
    key = _run_db(_create_agent(args.name))
    if key is None:
        sys.exit(f"agent {args.name!r} already exists")
    print(key)


def _simulated_windows(hours: float, seed: int, attacks: int) -> tuple[list, list[bool]]:  # type: ignore[type-arg]
    from sentinel.ml.features import featurize
    from sentinel.parsers import parse_line
    from sentinel.simulator import ATTACKER_NETS, Simulator

    sim = Simulator(seed)
    start = datetime(2026, 1, 5, tzinfo=UTC)
    if attacks:
        lines = sim.mixed(start, timedelta(hours=hours), attacks=attacks)
    else:
        lines = sim.normal(start, timedelta(hours=hours))
    events = [
        parse_line(s.line, s.source_type, host=s.host, now=s.ts + timedelta(seconds=1))
        for s in lines
    ]
    windows = featurize(events, get_settings().anomaly_interval_seconds)
    return windows, [w.src_ip.startswith(ATTACKER_NETS) for w in windows]


def _db_windows(hours: float) -> list:  # type: ignore[type-arg]
    """Feature windows from the last `hours` of stored events (your own traffic)."""
    from sentinel.db import get_sessionmaker
    from sentinel.ml.features import featurize
    from sentinel.services.storage import recent_events

    async def run() -> list:  # type: ignore[type-arg]
        since = datetime.now(UTC) - timedelta(hours=hours)
        async with get_sessionmaker()() as session:
            events = await recent_events(session, since, limit=5_000_000)
        return featurize(events, get_settings().anomaly_interval_seconds)

    return _run_db(run())


def _cmd_train(args: argparse.Namespace) -> None:
    from sentinel.ml.model import AnomalyModel

    if args.from_db:
        # Real traffic has no labels: train on it (assumed mostly benign), but measure on
        # simulated attacks so the report still says something about recall.
        train = _db_windows(args.hours)
    else:
        train, _ = _simulated_windows(args.hours, seed=args.seed, attacks=0)
    model = AnomalyModel(contamination=args.contamination).fit(train)
    test, labels = _simulated_windows(args.eval_hours, seed=args.seed + 1, attacks=args.attacks)
    metrics = model.evaluate(test, labels)
    path = Path(args.output) if args.output else get_settings().model_path
    model.save(path)
    report = {**model.info(), "evaluation": {"attacks": args.attacks, "hours": args.eval_hours}}
    print(json.dumps(report, indent=2))
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"saved {path} (precision {metrics['precision']}, recall {metrics['recall']})",
        file=sys.stderr,
    )


def _cmd_test_rules(args: argparse.Namespace) -> None:
    from sentinel.detection.rules import load_rules
    from sentinel.detection.testing import run_rule_tests

    rules = load_rules(Path(args.rules_dir) if args.rules_dir else get_settings().rules_dir)

    async def run() -> int:
        failures = total = 0
        for rule in rules:
            for result in await run_rule_tests(rule, rules):
                total += 1
                if not result.passed:
                    failures += 1
                    print(
                        f"FAIL {rule.id}: {result.name} "
                        f"(expected {result.expected}, got {result.detections})"
                    )
                elif args.verbose:
                    print(f"ok   {rule.id}: {result.name}")
        alerting = sum(1 for r in rules if r.generate)
        print(f"{len(rules)} rules ({alerting} alerting), {total} test cases, {failures} failed")
        return failures

    sys.exit(1 if asyncio.run(run()) else 0)


def _cmd_simulate(args: argparse.Namespace) -> None:
    import httpx

    from sentinel.simulator import SimLine, Simulator

    sim = Simulator(args.seed)
    client = httpx.Client(timeout=10)
    api_key = Path(args.key_file).read_text().strip() if args.key_file else args.key
    headers = {"X-API-Key": api_key}
    url = args.url.rstrip("/") + "/api/v1/ingest"
    next_attack = time.monotonic() + args.first_attack
    pending: list[SimLine] = []  # attacks last minutes: hold each line until its timestamp
    print(f"sending to {url}; attack every ~{args.attack_every}s", file=sys.stderr)
    while True:
        now = datetime.now(UTC)
        pending += sim.normal(now, timedelta(seconds=args.tick), web_rps=args.rps)
        if time.monotonic() >= next_attack:
            attack = sim.random_attack(now)
            pending += attack
            print(
                f"{now:%H:%M:%S} attack: {attack[0].scenario} "
                f"from {attack[0].src_ip or attack[0].host}",
                file=sys.stderr,
            )
            next_attack = time.monotonic() + args.attack_every * sim.rng.uniform(0.7, 1.3)
        due = now + timedelta(seconds=args.tick)
        lines = sorted((s for s in pending if s.ts <= due), key=lambda s: s.ts)
        pending = [s for s in pending if s.ts > due]
        for i in range(0, len(lines), 500):
            body = {
                "events": [
                    {"line": s.line, "source_type": s.source_type, "host": s.host}
                    for s in lines[i : i + 500]
                ]
            }
            try:
                client.post(url, json=body, headers=headers).raise_for_status()
            except httpx.HTTPError as exc:
                print(f"send failed: {exc}", file=sys.stderr)
        if args.once:
            return
        time.sleep(args.tick)


def _cmd_retention(_: argparse.Namespace) -> None:
    from sentinel.db import get_sessionmaker
    from sentinel.services.storage import drop_old_partitions, ensure_partitions

    async def run() -> list[str]:
        async with get_sessionmaker().begin() as session:
            await ensure_partitions(session)
            return await drop_old_partitions(session, get_settings().retention_days)

    print(_run_db(run()))


def _secret(value: str | None, env_name: str | None, what: str) -> str:
    """A secret from an environment variable (kept out of `ps`) or, for local use, an argument."""
    if env_name:
        value = os.environ.get(env_name)
    if not value:
        sys.exit(f"{what} is required (--*-password-env NAME or --*-password)")
    return value


def _cmd_seed(args: argparse.Namespace) -> None:
    """Demo users plus an agent for the simulator. Prints the agent key once."""

    admin = _secret(args.admin_password, args.admin_password_env, "admin password")
    analyst = _secret(args.analyst_password, args.analyst_password_env, "analyst password")
    viewer = args.viewer_password or (
        os.environ.get(args.viewer_password_env) if args.viewer_password_env else None
    )

    async def run() -> None:
        await _create_user(args.admin_email, "Admin", admin, "admin")
        await _create_user(args.analyst_email, "Demo Analyst", analyst, "analyst")
        if viewer:
            await _create_user(args.viewer_email, "Demo Viewer", viewer, "viewer")
        out = Path(args.key_file) if args.key_file else None
        if out and out.exists():
            return  # already seeded
        # Without a saved key the old one is unrecoverable (only its hash is stored): rotate it.
        key = await _create_agent("simulator", replace=True)
        if key is None:
            raise RuntimeError("could not create the simulator agent")
        if out:
            out.write_text(key)
            out.chmod(0o600)
        else:
            print(key)

    _run_db(run())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("api", help="run the HTTP API")
    p.add_argument("--host", default="0.0.0.0")  # noqa: S104
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(fn=_cmd_api)
    sub.add_parser("worker", help="run the detection worker").set_defaults(fn=_cmd_worker)
    sub.add_parser("syslog", help="run the syslog receiver").set_defaults(fn=_cmd_syslog)

    p = sub.add_parser("create-user")
    p.add_argument("email")
    p.add_argument("name")
    p.add_argument("password")
    p.add_argument("--role", choices=["admin", "analyst", "viewer"], default="analyst")
    p.set_defaults(fn=_cmd_create_user)

    p = sub.add_parser("create-agent", help="create an agent and print its API key")
    p.add_argument("name")
    p.set_defaults(fn=_cmd_create_agent)

    p = sub.add_parser("seed", help="create demo users and the simulator agent")
    p.add_argument("--admin-email", default="admin@sentinel.local")
    p.add_argument("--admin-password")
    p.add_argument("--admin-password-env", help="read the admin password from this variable")
    p.add_argument("--analyst-email", default="analyst@sentinel.local")
    p.add_argument("--analyst-password")
    p.add_argument("--analyst-password-env")
    p.add_argument("--viewer-email", default="demo@sentinel.local")
    p.add_argument("--viewer-password", help="also create a read-only account")
    p.add_argument("--viewer-password-env")
    p.add_argument("--key-file", help="write the simulator agent key here instead of stdout")
    p.set_defaults(fn=_cmd_seed)

    p = sub.add_parser("train", help="train and evaluate the anomaly model on simulated traffic")
    p.add_argument("--hours", type=float, default=12)
    p.add_argument(
        "--from-db", action="store_true", help="train on the last --hours of stored events"
    )
    p.add_argument("--eval-hours", type=float, default=6)
    p.add_argument("--attacks", type=int, default=60)
    p.add_argument("--contamination", type=float, default=0.001)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--output")
    p.add_argument("--report", help="also write the metrics report to this JSON file")
    p.set_defaults(fn=_cmd_train)

    p = sub.add_parser("test-rules", help="run the test cases embedded in rule files")
    p.add_argument("--rules-dir")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=_cmd_test_rules)

    p = sub.add_parser("simulate", help="send live simulated traffic and attacks to an API")
    p.add_argument("--url", default="http://localhost:8000")
    key = p.add_mutually_exclusive_group(required=True)
    key.add_argument("--key")
    key.add_argument("--key-file", help="read the agent key from this file")
    p.add_argument("--tick", type=float, default=2.0)
    p.add_argument("--rps", type=float, default=2.0)
    p.add_argument("--attack-every", type=float, default=180)
    p.add_argument("--first-attack", type=float, default=20)
    p.add_argument("--seed", type=int)
    p.add_argument("--once", action="store_true")
    p.set_defaults(fn=_cmd_simulate)

    sub.add_parser("retention", help="create upcoming partitions, drop expired ones").set_defaults(
        fn=_cmd_retention
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
