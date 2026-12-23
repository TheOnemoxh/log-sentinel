import asyncio
import time
import uuid
from collections.abc import Callable, Coroutine
from typing import Annotated, Any

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel.db import get_session
from sentinel.models import Agent, Role, User
from sentinel.security import api_key_prefix, decode_access_token, fingerprint, verify_secret

SessionDep = Annotated[AsyncSession, Depends(get_session)]
_bearer = HTTPBearer(auto_error=False)


def get_redis(request: Request) -> Redis:
    redis: Redis = request.app.state.redis
    return redis


RedisDep = Annotated[Redis, Depends(get_redis)]


async def user_from_token(session: AsyncSession, token: str) -> User:
    try:
        claims = decode_access_token(token)
        user_id = uuid.UUID(claims["sub"])
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token") from exc
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")
    return user


async def current_user(
    session: SessionDep,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    return await user_from_token(session, creds.credentials)


CurrentUser = Annotated[User, Depends(current_user)]


def require_role(*roles: Role) -> Callable[..., Coroutine[Any, Any, User]]:
    async def checker(user: CurrentUser) -> User:
        if user.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
        return user

    return checker


AdminUser = Annotated[User, Depends(require_role(Role.admin))]
# Can change alerts; viewers can only look.
AnalystUser = Annotated[User, Depends(require_role(Role.admin, Role.analyst))]

# Argon2 is deliberately slow; remember keys that verified recently (by SHA-256 only).
_KEY_CACHE: dict[str, tuple[uuid.UUID, float]] = {}
_KEY_CACHE_TTL = 300.0


async def current_agent(
    session: SessionDep,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> Agent:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")
    if not x_api_key or (prefix := api_key_prefix(x_api_key)) is None:
        raise unauthorized
    fp = fingerprint(x_api_key)
    cached = _KEY_CACHE.get(fp)
    if cached and cached[1] > time.monotonic():
        agent = await session.get(Agent, cached[0])
        if agent is not None and agent.is_active:
            return agent
    agent = await session.scalar(select(Agent).where(Agent.key_prefix == prefix))
    if (
        agent is None
        or not agent.is_active
        or not await asyncio.to_thread(verify_secret, agent.key_hash, x_api_key)
    ):
        raise unauthorized
    if len(_KEY_CACHE) > 1000:
        _KEY_CACHE.clear()
    _KEY_CACHE[fp] = (agent.id, time.monotonic() + _KEY_CACHE_TTL)
    return agent


def forget_agent_keys(agent_id: uuid.UUID) -> None:
    for fp, (aid, _) in list(_KEY_CACHE.items()):
        if aid == agent_id:
            del _KEY_CACHE[fp]


CurrentAgent = Annotated[Agent, Depends(current_agent)]


async def rate_limit(redis: Redis, key: str, limit: int, window: int = 60) -> None:
    bucket = f"sentinel:rl:{key}:{int(time.time()) // window}"
    async with redis.pipeline(transaction=True) as pipe:
        pipe.incr(bucket)
        pipe.expire(bucket, window + 5)
        count, _ = await pipe.execute()
    if int(count) > limit:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Rate limit exceeded",
            headers={"Retry-After": str(window)},
        )
