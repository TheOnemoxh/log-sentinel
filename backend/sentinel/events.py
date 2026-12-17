"""The normalized event every parser produces and every detector consumes."""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(slots=True)
class Event:
    ts: datetime
    source: str  # sshd, sudo, nginx, account, cron, shell, syslog
    category: str  # authentication, web, privilege, account, scheduled_task, process, other
    action: str  # e.g. ssh_login, sudo_auth, http_request
    message: str
    outcome: str = "unknown"  # success | failure | unknown
    host: str | None = None
    src_ip: str | None = None
    user: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    agent_id: uuid.UUID | None = None

    def get(self, name: str) -> Any:
        """Field lookup used by detection rules: top-level attributes first, then `fields`."""
        if name in _TOP_LEVEL:
            value = getattr(self, name)
            return value.isoformat() if isinstance(value, datetime) else value
        return self.fields.get(name)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "ts": self.ts.isoformat(),
            "source": self.source,
            "category": self.category,
            "action": self.action,
            "outcome": self.outcome,
            "host": self.host,
            "src_ip": self.src_ip,
            "user": self.user,
            "message": self.message,
            "fields": self.fields,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        ts = data.get("ts")
        parsed_ts = datetime.fromisoformat(ts) if isinstance(ts, str) else datetime.now(UTC)
        if parsed_ts.tzinfo is None:
            parsed_ts = parsed_ts.replace(tzinfo=UTC)
        return cls(
            id=uuid.UUID(data["id"]) if data.get("id") else uuid.uuid4(),
            ts=parsed_ts,
            source=data.get("source", "unknown"),
            category=data.get("category", "other"),
            action=data.get("action", "unknown"),
            outcome=data.get("outcome", "unknown"),
            host=data.get("host"),
            src_ip=data.get("src_ip"),
            user=data.get("user"),
            message=data.get("message", ""),
            fields=dict(data.get("fields") or {}),
        )


_TOP_LEVEL = frozenset(
    {"ts", "source", "category", "action", "outcome", "host", "src_ip", "user", "message"}
)
