"""Throughput benchmark.

1. detection: parse + rule engine in one process, windows kept in memory.
2. pipeline: lines pushed onto the Redis stream and drained by a running worker
   (parse, PostgreSQL insert, rules with Redis windows, alert upserts).

    uv run python scripts/benchmark.py --lines 50000
    uv run python scripts/benchmark.py --pipeline --lines 20000   # needs `sentinel worker`
"""

from __future__ import annotations

import argparse
import asyncio
import time
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis

from sentinel.config import get_settings
from sentinel.detection.engine import Engine
from sentinel.detection.rules import load_rules
from sentinel.parsers.registry import parse_line
from sentinel.services.queue import RawQueue, RawRecord
from sentinel.simulator import SimLine, Simulator


def make_lines(n: int) -> list[SimLine]:
    sim = Simulator(seed=7)
    start = datetime.now(UTC) - timedelta(hours=1)
    lines: list[SimLine] = []
    while len(lines) < n:
        lines.extend(sim.mixed(start, timedelta(minutes=30), attacks=4, web_rps=4.0))
        start += timedelta(minutes=30)
    return lines[:n]


async def detection(lines: list[SimLine]) -> None:
    engine = Engine(load_rules(get_settings().rules_dir))
    t0 = time.perf_counter()
    events = [parse_line(s.line, s.source_type, s.host) for s in lines]
    t1 = time.perf_counter()
    detections = await engine.process_many(events)
    t2 = time.perf_counter()
    print(f"parse:      {len(lines) / (t1 - t0):>10,.0f} lines/s")
    print(f"rules:      {len(lines) / (t2 - t1):>10,.0f} events/s ({len(engine.rules)} rules)")
    print(f"end to end: {len(lines) / (t2 - t0):>10,.0f} lines/s, {len(detections)} detections")


async def pipeline(lines: list[SimLine]) -> None:
    redis = Redis.from_url(get_settings().redis_url)
    queue = RawQueue(redis)
    await queue.ensure_group()
    records = [RawRecord(line=s.line, source_type=s.source_type, host=s.host) for s in lines]
    t0 = time.perf_counter()
    for i in range(0, len(records), 1000):
        await queue.publish(records[i : i + 1000])
    while await queue.lag() > 0:  # noqa: ASYNC110 - polling another process
        await asyncio.sleep(0.05)
    elapsed = time.perf_counter() - t0
    rate = len(lines) / elapsed
    print(f"pipeline:   {rate:>10,.0f} lines/s ({len(lines):,} lines in {elapsed:.1f}s)")
    await redis.aclose()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lines", type=int, default=50_000)
    parser.add_argument("--pipeline", action="store_true")
    args = parser.parse_args()
    lines = make_lines(args.lines)
    asyncio.run(pipeline(lines) if args.pipeline else detection(lines))


if __name__ == "__main__":
    main()
