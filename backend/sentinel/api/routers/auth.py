import asyncio
import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func, select

from sentinel.api.deps import (
    AdminUser,
    AnalystUser,
    CurrentUser,
    RedisDep,
    SessionDep,
    rate_limit,
)
from sentinel.config import get_settings
from sentinel.models import AuditEntry, Role, User
from sentinel.schemas import AuditOut, LoginIn, TokenOut, UserIn, UserOut, UserPatch
from sentinel.security import DUMMY_HASH, create_access_token, hash_secret, verify_secret
from sentinel.services.audit import audit

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenOut)
async def login(body: LoginIn, request: Request, session: SessionDep, redis: RedisDep) -> TokenOut:
    settings = get_settings()
    client = request.client.host if request.client else "unknown"
    await rate_limit(redis, f"login:{client}", limit=10)
    email = body.email.lower()
    # Per-account lockout too, so rotating source addresses does not allow unlimited guesses.
    failures_key = f"sentinel:loginfail:{email}"
    failures = int(await redis.get(failures_key) or 0)
    if failures >= settings.login_max_failures:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many failed attempts; try again later",
            headers={"Retry-After": str(settings.login_lockout_minutes * 60)},
        )
    user = await session.scalar(select(User).where(func.lower(User.email) == email))
    # Argon2 is deliberately slow: run it off the event loop so logins do not stall the API.
    valid = await asyncio.to_thread(
        verify_secret, user.password_hash if user else DUMMY_HASH, body.password
    )
    if user is None or not valid or not user.is_active:
        async with redis.pipeline(transaction=True) as pipe:
            pipe.incr(failures_key)
            pipe.expire(failures_key, settings.login_lockout_minutes * 60)
            await pipe.execute()
        audit(session, "login.failed", actor_email=email[:255], request=request)
        await session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    await redis.delete(failures_key)
    audit(session, "login.succeeded", actor=user, request=request)
    await session.commit()
    return TokenOut(
        access_token=create_access_token(user.id, user.role), user=UserOut.model_validate(user)
    )


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser) -> User:
    return user


users = APIRouter(prefix="/users", tags=["users"])


@users.get("", response_model=list[UserOut])
async def list_users(session: SessionDep, _: AnalystUser) -> list[User]:
    """Assignable people. Viewers (the public demo account) cannot list the directory."""
    return list(await session.scalars(select(User).where(User.is_active).order_by(User.name)))


@users.post("", response_model=UserOut, status_code=201)
async def create_user(
    body: UserIn, request: Request, session: SessionDep, admin: AdminUser
) -> User:
    exists = await session.scalar(select(User).where(func.lower(User.email) == body.email.lower()))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    user = User(
        email=body.email.lower(),
        name=body.name,
        password_hash=hash_secret(body.password),
        role=body.role,
    )
    session.add(user)
    audit(
        session,
        "user.created",
        actor=admin,
        target=user.email,
        request=request,
        detail={"role": body.role},
    )
    await session.commit()
    return user


@users.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID, body: UserPatch, request: Request, session: SessionDep, admin: AdminUser
) -> User:
    """Change a role, deactivate an account or reset a password (admins only)."""
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if user.id == admin.id and (body.role not in (None, Role.admin) or body.is_active is False):
        raise HTTPException(status.HTTP_409_CONFLICT, "Admins cannot demote or disable themselves")
    changes: dict[str, object] = {}
    if body.role is not None:
        user.role = changes["role"] = body.role.value
    if body.is_active is not None:
        user.is_active = changes["is_active"] = body.is_active
    if body.password is not None:
        user.password_hash = await asyncio.to_thread(hash_secret, body.password)
        changes["password_reset"] = True
    audit(session, "user.updated", actor=admin, target=user.email, request=request, detail=changes)
    await session.commit()
    return user


audit_router = APIRouter(prefix="/audit", tags=["audit"])


@audit_router.get("", response_model=list[AuditOut])
async def list_audit(
    session: SessionDep,
    _: AdminUser,
    action: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditEntry]:
    query = select(AuditEntry).order_by(AuditEntry.id.desc()).limit(limit)
    if action:
        query = query.where(AuditEntry.action == action)
    return list(await session.scalars(query))
