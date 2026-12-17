from datetime import UTC, datetime, timedelta

from sentinel.simulator import Simulator


def _employee_logins(lines: list) -> int:  # type: ignore[type-arg]
    return sum("sshd" in s.line and "Accepted" in s.line for s in lines)


def test_short_ticks_keep_the_long_run_rate() -> None:
    # The live simulator calls normal() every couple of seconds; an hour of ticks
    # must look like an hour of traffic, not one login per tick.
    sim = Simulator(seed=3)
    start = datetime(2026, 1, 5, tzinfo=UTC)
    lines = []
    for i in range(1800):
        lines += sim.normal(start + timedelta(seconds=2 * i), timedelta(seconds=2))
    assert 2 <= _employee_logins(lines) <= 14  # about six expected
    assert sum("CRON" in s.line for s in lines) == 1


def test_cron_runs_once_per_hour_boundary() -> None:
    sim = Simulator(seed=1)
    lines = sim.normal(datetime(2026, 1, 5, 0, 30, tzinfo=UTC), timedelta(hours=3))
    cron = [s.ts for s in lines if "CRON" in s.line]
    assert [t.hour for t in cron] == [1, 2, 3]
