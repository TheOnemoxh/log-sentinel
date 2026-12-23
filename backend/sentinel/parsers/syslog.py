"""Syslog envelope parsing (RFC 3164 / BSD and RFC 5424)."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from functools import lru_cache
from zoneinfo import ZoneInfo

_PRI = r"(?:<(?P<pri>\d{1,3})>)?"
_RFC3164 = re.compile(
    _PRI
    + r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+"
    + r"(?P<host>\S+)\s+(?P<prog>[\w./()-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
_RFC5424 = re.compile(
    r"<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<prog>\S+) (?P<pid>\S+) \S+ "
    r"(?:-|(?:\[.*?\])+) ?(?P<msg>.*)$"
)
# ISO timestamp + host + program, as written by rsyslog's high-precision template.
_ISO = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w./()-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)


@dataclass(slots=True)
class SyslogRecord:
    ts: datetime
    host: str | None
    program: str
    pid: int | None
    message: str
    facility: int | None = None
    severity: int | None = None


@lru_cache(maxsize=1)
def _local_zone() -> tzinfo:
    from sentinel.config import get_settings

    return ZoneInfo(get_settings().syslog_tz)


def _bsd_timestamp(text: str, now: datetime, zone: tzinfo | None = None) -> datetime:
    """BSD syslog has no year or zone: read it in SENTINEL_SYSLOG_TZ (rsyslog writes local
    time) and the current year, rolling back a year when that would put the event in the
    future (late-December logs read in January). Feb 29 falls back to the last leap year."""
    zone = zone or _local_zone()
    stamp = " ".join(text.split())
    local_now = now.astimezone(zone)
    for year in (local_now.year, local_now.year - 1, local_now.year - 2, local_now.year - 3):
        try:
            parsed = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # Feb 29 in a non-leap year
        ts = parsed.replace(tzinfo=zone).astimezone(UTC)
        if (ts - now).total_seconds() <= 86_400:
            return ts
    raise ValueError(f"invalid BSD timestamp {text!r}")


def _iso(text: str) -> datetime:
    ts = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def parse_syslog(line: str, now: datetime | None = None) -> SyslogRecord | None:
    now = now or datetime.now(UTC)
    line = line.rstrip("\r\n")
    for pattern in (_RFC5424, _ISO, _RFC3164):
        m = pattern.match(line)
        if not m:
            continue
        groups = m.groupdict()
        try:
            ts = _bsd_timestamp(groups["ts"], now) if pattern is _RFC3164 else _iso(groups["ts"])
        except ValueError:
            continue
        pri = int(groups["pri"]) if groups.get("pri") else None
        pid_text = groups.get("pid")
        return SyslogRecord(
            ts=ts,
            host=None if groups["host"] == "-" else groups["host"],
            program=groups["prog"].split("/")[-1],
            pid=int(pid_text) if pid_text and pid_text.isdigit() else None,
            message=groups["msg"],
            facility=pri // 8 if pri is not None else None,
            severity=pri % 8 if pri is not None else None,
        )
    return None
