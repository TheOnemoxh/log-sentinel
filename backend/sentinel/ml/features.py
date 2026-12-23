"""Behavioural features per source address over a time bucket."""

import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from sentinel.events import Event

FEATURES = (
    "events_log",
    "failure_ratio",
    "distinct_users",
    "distinct_paths_log",
    "http_4xx_log",
    "failures_log",
    "auth_ratio",
    "distinct_user_agents",
    "peak_per_10s_log",
)
EVIDENCE_SAMPLE = 20
UNBOUNDED = frozenset(f for f in FEATURES if not f.endswith("_ratio"))
FEATURE_LABELS = {
    "events_log": "event volume",
    "failure_ratio": "share of failed actions",
    "distinct_users": "distinct usernames tried",
    "distinct_paths_log": "distinct URL paths",
    "http_4xx_log": "number of 4xx responses",
    "failures_log": "number of failed actions",
    "auth_ratio": "share of authentication events",
    "distinct_user_agents": "distinct user agents",
    "peak_per_10s_log": "peak request rate",
}


@dataclass(slots=True)
class EntityWindow:
    src_ip: str
    start: datetime
    end: datetime
    vector: list[float]
    events: int
    event_ids: list[str] = field(default_factory=list)  # a sample, shown as evidence

    def as_dict(self) -> dict[str, float]:
        return dict(zip(FEATURES, self.vector, strict=True))


def featurize(events: Iterable[Event], bucket_seconds: int = 300) -> list[EntityWindow]:
    """Group events by (src_ip, time bucket) and compute one feature vector per group."""
    groups: dict[tuple[str, int], list[Event]] = defaultdict(list)
    for e in events:
        if e.src_ip:
            groups[(e.src_ip, int(e.ts.timestamp()) // bucket_seconds)].append(e)
    out: list[EntityWindow] = []
    for (ip, _), evs in groups.items():
        n = len(evs)
        failures = sum(1 for e in evs if e.outcome == "failure")
        users = {e.user for e in evs if e.user}
        web = [e for e in evs if e.category == "web"]
        paths = {e.fields.get("http.path") for e in web}
        agents = {e.fields.get("http.user_agent") for e in web if e.fields.get("http.user_agent")}
        status_4xx = sum(1 for e in web if 400 <= int(e.fields.get("http.status") or 0) < 500)
        auth = sum(1 for e in evs if e.category == "authentication")
        per_10s: dict[int, int] = defaultdict(int)
        for e in evs:
            per_10s[int(e.ts.timestamp()) // 10] += 1
        ts_sorted = sorted(e.ts for e in evs)
        out.append(
            EntityWindow(
                src_ip=ip,
                start=ts_sorted[0],
                end=ts_sorted[-1],
                events=n,
                event_ids=[str(e.id) for e in evs[:EVIDENCE_SAMPLE]],
                vector=[
                    math.log1p(n),
                    failures / n,
                    float(len(users)),
                    math.log1p(len(paths)),
                    math.log1p(status_4xx),
                    math.log1p(failures),
                    auth / n,
                    float(len(agents)),
                    math.log1p(max(per_10s.values())),
                ],
            )
        )
    return out
