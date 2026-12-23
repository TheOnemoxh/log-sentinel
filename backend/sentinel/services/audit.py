"""Append-only audit trail of security-relevant actions."""

from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.models import AuditEntry, User


def client_ip(request: Request | None) -> str | None:
    return request.client.host if request is not None and request.client else None


def audit(
    session: AsyncSession,
    action: str,
    *,
    actor: User | None = None,
    actor_email: str | None = None,
    target: str | None = None,
    request: Request | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Stage an entry in the caller's transaction, so it commits with the change it records."""
    session.add(
        AuditEntry(
            actor_id=actor.id if actor else None,
            actor_email=(actor.email if actor else actor_email),
            action=action,
            target=target[:255] if target else None,
            ip=client_ip(request),
            detail=detail or {},
        )
    )
