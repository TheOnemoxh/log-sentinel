import os

os.environ.setdefault(
    "SENTINEL_DATABASE_URL", "postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel_test"
)
os.environ.setdefault("SENTINEL_REDIS_URL", "redis://localhost:6379/15")
os.environ.setdefault("SENTINEL_MODEL_PATH", "/tmp/sentinel-test-model.joblib")  # noqa: S108

import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from sentinel.config import get_settings
from sentinel.models import Agent, User
from sentinel.security import create_access_token, generate_api_key, hash_secret

BACKEND = Path(__file__).resolve().parent.parent
TABLES = "audit_log, alert_comments, alerts, events, agents, users, rule_state"


@pytest.fixture(scope="session", autouse=True)
def migrated_database() -> None:
    subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, check=True)


@pytest.fixture(scope="session")
def sessionmaker() -> async_sessionmaker[AsyncSession]:
    engine = create_async_engine(get_settings().database_url, poolclass=NullPool)
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture(autouse=True)
async def clean(
    sessionmaker: async_sessionmaker[AsyncSession], redis: Redis
) -> AsyncIterator[None]:
    async with sessionmaker.begin() as session:
        await session.execute(text(f"TRUNCATE {TABLES} CASCADE"))
    await redis.flushdb()
    from sentinel.api import deps

    deps._KEY_CACHE.clear()
    yield


@pytest.fixture
async def redis() -> AsyncIterator[Redis]:
    client = Redis.from_url(get_settings().redis_url)
    yield client
    await client.aclose()


@pytest.fixture
async def session(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    async with sessionmaker() as s:
        yield s


@pytest.fixture
async def app_client() -> AsyncIterator[httpx.AsyncClient]:
    from asgi_lifespan import LifespanManager

    from sentinel.api.main import create_app
    from sentinel.db import get_engine

    app = create_app()
    async with LifespanManager(app) as manager:
        transport = httpx.ASGITransport(app=manager.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    await get_engine().dispose()


async def _user(session: AsyncSession, email: str, role: str) -> User:
    user = User(
        email=email,
        name=email.split("@")[0].title(),
        password_hash=hash_secret("correct horse battery"),
        role=role,
    )
    session.add(user)
    await session.commit()
    return user


@pytest.fixture
async def admin(session: AsyncSession) -> User:
    return await _user(session, "admin@example.com", "admin")


@pytest.fixture
async def analyst(session: AsyncSession) -> User:
    return await _user(session, "analyst@example.com", "analyst")


@pytest.fixture
async def viewer(session: AsyncSession) -> User:
    return await _user(session, "viewer@example.com", "viewer")


def auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(user.id, user.role)}"}


@pytest.fixture
async def agent_key(session: AsyncSession) -> str:
    key, prefix = generate_api_key()
    session.add(Agent(name="test-agent", key_prefix=prefix, key_hash=hash_secret(key)))
    await session.commit()
    return key
