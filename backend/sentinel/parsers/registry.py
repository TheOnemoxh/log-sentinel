from datetime import UTC, datetime

from sentinel.events import Event
from sentinel.parsers.linux import parse_record
from sentinel.parsers.nginx import parse_nginx
from sentinel.parsers.syslog import parse_syslog

SOURCE_TYPES = ("syslog", "auth", "nginx")


def parse_line(
    line: str, source_type: str = "syslog", host: str | None = None, now: datetime | None = None
) -> Event:
    """Parse one raw line. Never raises: unknown formats become `unparsed` events."""
    now = now or datetime.now(UTC)
    event: Event | None = None
    if source_type == "nginx":
        event = parse_nginx(line, host=host)
    else:
        record = parse_syslog(line, now=now)
        if record is not None:
            if host and not record.host:
                record.host = host
            event = parse_record(record)
    if event is None:
        event = Event(
            ts=now,
            source=source_type,
            category="other",
            action="unparsed",
            message=line,
            host=host,
        )
    return event
