# syntax=docker/dockerfile:1.7
FROM python:3.13-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.8 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project
COPY . .
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev
# Train the anomaly model on simulated traffic so the image works out of the box.
RUN /app/.venv/bin/sentinel train --output /app/models/anomaly.joblib --report /app/models/report.json

FROM python:3.13-slim AS runtime
RUN useradd --create-home --uid 10001 sentinel
WORKDIR /app
COPY --from=builder --chown=sentinel:sentinel /app /app
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
USER sentinel
EXPOSE 8000 5514/udp 5514/tcp
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/healthz')" || exit 1
CMD ["sentinel", "api"]
