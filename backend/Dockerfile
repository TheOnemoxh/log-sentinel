# syntax=docker/dockerfile:1.7
FROM python:3.13-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project
COPY . .
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev
# Train the anomaly model on simulated traffic (fixed seed) so the image works out of the box.
RUN /app/.venv/bin/sentinel train --output /app/models/anomaly.joblib --report /app/models/report.json

FROM python:3.13-slim AS runtime
RUN useradd --create-home --uid 10001 sentinel \
    && mkdir /shared && chown sentinel:sentinel /shared
WORKDIR /app
# Code and model stay owned by root: the service user can read them but not change them.
COPY --from=builder /app /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
USER sentinel
VOLUME /shared
EXPOSE 8000 5514/udp 5514/tcp
# Health checks are per service in docker-compose.yml (API, worker heartbeat, syslog socket).
CMD ["sentinel", "api"]
