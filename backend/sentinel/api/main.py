from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.asyncio import Redis
from sqlalchemy import text

from sentinel import __version__
from sentinel.api.limits import BodyLimitMiddleware
from sentinel.api.routers import agents, alerts, auth, events, ingest, rules, stats, ws
from sentinel.config import get_settings
from sentinel.db import get_sessionmaker
from sentinel.detection.rules import load_rules, rules_mtime
from sentinel.logging import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(json=settings.is_production)
    app.state.redis = Redis.from_url(settings.redis_url)
    app.state.rules = load_rules(settings.rules_dir)
    app.state.rules_mtime = rules_mtime(settings.rules_dir)
    yield
    await app.state.redis.aclose()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Log Sentinel",
        version=__version__,
        description="Lightweight SIEM: log ingestion, Sigma-style detection, ML anomalies, triage.",
        lifespan=lifespan,
        # The interactive docs are for development; production does not advertise its API.
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    for module in (auth, ingest, agents, events, alerts, rules, stats):
        app.include_router(module.router, prefix="/api/v1")
    app.include_router(auth.users, prefix="/api/v1")
    app.include_router(auth.audit_router, prefix="/api/v1")
    app.include_router(ws.router, prefix="/api/v1")

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        """Liveness: the process answers."""
        return {"status": "ok"}

    async def readyz(request: Request) -> JSONResponse:
        """Readiness: PostgreSQL and Redis both answer. Used by health checks and deploys."""
        checks: dict[str, str] = {}
        try:
            async with get_sessionmaker()() as session:
                await session.execute(text("SELECT 1"))
            checks["postgres"] = "ok"
        except Exception as exc:
            checks["postgres"] = type(exc).__name__
        try:
            await request.app.state.redis.ping()
            checks["redis"] = "ok"
        except Exception as exc:
            checks["redis"] = type(exc).__name__
        ready = all(v == "ok" for v in checks.values())
        return JSONResponse(
            {"status": "ready" if ready else "not ready", "checks": checks},
            status_code=200 if ready else 503,
        )

    app.add_api_route("/readyz", readyz, include_in_schema=False)
    app.add_api_route("/api/v1/readyz", readyz, include_in_schema=False)

    @app.get("/metrics", include_in_schema=False)
    async def metrics() -> PlainTextResponse:
        return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app


app = create_app()
