"""Nginx/Apache combined access log format."""

import re
from datetime import datetime
from urllib.parse import unquote, urlsplit

from sentinel.events import Event

_COMBINED = re.compile(
    r'(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+) (?P<proto>HTTP/[\d.]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_nginx(line: str, host: str | None = None) -> Event | None:
    m = _COMBINED.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    target = m["target"]
    parts = urlsplit(target)
    status = int(m["status"])
    return Event(
        ts=ts,
        host=host,
        source="nginx",
        category="web",
        action="http_request",
        outcome="failure" if status >= 400 else "success",
        src_ip=m["ip"],
        user=None if m["user"] == "-" else m["user"],
        message=line.strip(),
        fields={
            "http.method": m["method"],
            "http.path": parts.path,
            "http.query": parts.query,
            # Decoded once so rules see `../` and `' OR 1=1` rather than %2e%2e%2f.
            "http.url": unquote(target),
            "http.status": status,
            "http.bytes": 0 if m["bytes"] == "-" else int(m["bytes"]),
            "http.referer": m["referer"] if m["referer"] not in (None, "-") else None,
            "http.user_agent": m["ua"] or None,
        },
    )
