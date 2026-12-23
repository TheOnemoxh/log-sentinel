import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from sentinel.models import AlertStatus, Role


class LoginIn(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    user: "UserOut"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    name: str
    role: str


class UserIn(BaseModel):
    email: EmailStr
    name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12, max_length=256)
    role: Role = Role.analyst


class UserPatch(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=256)


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ts: datetime
    actor_email: str | None
    action: str
    target: str | None
    ip: str | None
    detail: dict[str, Any]

    @field_validator("ip", mode="before")
    @classmethod
    def _ip(cls, value: Any) -> str | None:
        return None if value is None else str(value)


class LogLine(BaseModel):
    # Schema bounds stop absurd payloads before parsing; the byte limit per line
    # (SENTINEL_MAX_LINE_BYTES) is checked again in the router.
    line: str = Field(min_length=1, max_length=16_384)
    source_type: Literal["syslog", "auth", "nginx"] = "syslog"
    host: str | None = Field(default=None, max_length=255)


class IngestIn(BaseModel):
    events: list[LogLine] = Field(min_length=1, max_length=10_000)
    # Set by the agent per batch: a retried batch with the same id is accepted only once.
    batch_id: str | None = Field(default=None, min_length=8, max_length=64, pattern=r"^[\w-]+$")


class IngestOut(BaseModel):
    accepted: int
    rejected: int
    duplicate: bool = False


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    ts: datetime
    source: str
    host: str | None
    category: str
    action: str
    outcome: str
    src_ip: str | None
    user: str | None
    message: str
    fields: dict[str, Any]


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    histogram: list[dict[str, Any]]


class CommentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    body: str
    created_at: datetime
    author: UserOut


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    rule_id: str
    title: str
    description: str
    severity: str
    status: str
    detector: str
    entity: str
    group_key: dict[str, Any]
    mitre: list[str]
    count: int
    first_seen: datetime
    last_seen: datetime
    assignee_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class AlertDetail(AlertOut):
    explanation: dict[str, Any]
    events: list[EventOut]
    comments: list[CommentOut]


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int


class AlertPatch(BaseModel):
    status: AlertStatus | None = None
    assignee_id: uuid.UUID | None = None
    unassign: bool = False


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


class RuleOut(BaseModel):
    id: str
    title: str
    description: str
    level: str
    status: str
    tags: list[str]
    mitre: list[str]
    tactics: list[str]
    logsource: dict[str, str]
    kind: str
    generate: bool
    source: str
    enabled: bool
    hits: int
    last_hit: datetime | None


class RulePatch(BaseModel):
    enabled: bool


class RuleTestIn(BaseModel):
    source: str = Field(min_length=1, max_length=20_000)
    minutes: int = Field(default=60, ge=1, le=24 * 60)


class RuleTestMatch(BaseModel):
    entity: str
    ts: datetime
    count: int
    event: EventOut


class RuleTestOut(BaseModel):
    rule_id: str
    events_scanned: int
    matches: list[RuleTestMatch]


class AgentIn(BaseModel):
    name: str = Field(min_length=1, max_length=128, pattern=r"^[\w.-]+$")


class AgentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    key_prefix: str | None  # admins only: it narrows a key guess
    is_active: bool
    events_received: int
    last_seen: datetime | None
    created_at: datetime


class AgentCreated(AgentOut):
    api_key: str
