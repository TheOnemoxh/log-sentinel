# Configuration

Every backend setting is an environment variable with the `SENTINEL_` prefix (read by
[`config.py`](../backend/sentinel/config.py); a `.env` file in the working directory also works).
Compose passes the ones it needs; see [`.env.example`](../.env.example) for a deployment.

| Variable | Default | What it does |
| --- | --- | --- |
| `SENTINEL_ENVIRONMENT` | `development` | `development`, `test` or `production`. Production refuses weak JWT secrets, hides the API docs and logs JSON. |
| `SENTINEL_DATABASE_URL` | local PostgreSQL | SQLAlchemy async URL (`postgresql+asyncpg://…`). |
| `SENTINEL_REDIS_URL` | `redis://localhost:6379/0` | Redis for the ingest stream, windows, rate limits and pub/sub. Include the password: `redis://:pass@host:6379/0`. |
| `SENTINEL_JWT_SECRET` | dev placeholder | At least 32 random characters in production (`openssl rand -hex 32`). |
| `SENTINEL_JWT_TTL_MINUTES` | `480` | Session length; the live WebSocket closes when the token expires. |
| `SENTINEL_CORS_ORIGINS` | `["http://localhost:5173"]` | JSON list of browser origins allowed to call the API directly. |
| `SENTINEL_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Proxies allowed to set `X-Forwarded-For` (comma-separated IPs or CIDRs). Compose sets the Docker network range. |
| `SENTINEL_RULES_DIR` | `backend/rules` | Rule folder; reloaded when a file changes. |
| `SENTINEL_MODEL_PATH` | `backend/models/anomaly.joblib` | Anomaly model; its `.sha256` file must match. |
| `SENTINEL_MAX_BATCH_EVENTS` | `1000` | Lines per ingest request. |
| `SENTINEL_MAX_LINE_BYTES` | `8192` | Longer lines are rejected by the API and dropped by syslog (the agent cuts them). |
| `SENTINEL_MAX_BODY_BYTES` | `2000000` | Request body limit, counted in bytes. |
| `SENTINEL_INGEST_RATE_PER_MINUTE` | `600` | Ingest requests per agent key per minute. |
| `SENTINEL_LOGIN_MAX_FAILURES` / `SENTINEL_LOGIN_LOCKOUT_MINUTES` | `5` / `15` | Per-account lockout after failed logins (on top of 10 attempts per minute per address). |
| `SENTINEL_SYSLOG_HOST` / `SENTINEL_SYSLOG_PORT` | `0.0.0.0` / `5514` | Syslog listener (UDP and TCP). |
| `SENTINEL_SYSLOG_TZ` | `UTC` | Zone of BSD-style syslog timestamps, which carry none (e.g. `America/Bogota`). |
| `SENTINEL_STREAM_NAME` / `SENTINEL_STREAM_GROUP` | `sentinel:raw` / `detectors` | Ingest stream and consumer group. |
| `SENTINEL_STREAM_MAXLEN` | `1000000` | Approximate stream cap; lower it on small machines (the demo uses 50 000). |
| `SENTINEL_DEAD_LETTER_STREAM` / `SENTINEL_MAX_DELIVERIES` | `sentinel:dlq` / `5` | Messages that fail this often are moved aside. |
| `SENTINEL_MAX_CLOCK_SKEW_MINUTES` / `SENTINEL_MAX_EVENT_AGE_DAYS` | `10` / `7` | Event timestamps outside this range are replaced by the receive time (original kept in `event.original_ts`). |
| `SENTINEL_DEDUP_WINDOW_MINUTES` | `30` | Detections for the same rule and entity within this window merge into one alert. |
| `SENTINEL_RETENTION_DAYS` | `14` | Daily event partitions older than this are dropped. |
| `SENTINEL_ANOMALY_INTERVAL_SECONDS` / `SENTINEL_ANOMALY_GRACE_SECONDS` | `300` / `60` | Model bucket size, and how long to wait after a bucket closes before scoring it. |
| `SENTINEL_WEBHOOK_URLS` | `[]` | JSON list of webhook URLs (Discord and Slack get chat formatting, others JSON). |
| `SENTINEL_PUBLIC_URL` | unset | Dashboard base URL, for links in notifications. |
| `SENTINEL_METRICS_PORT` | `9100` | Prometheus port of the worker and syslog processes (the API serves `/metrics`). |

Compose-only variables: `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, and for the demo profile
`ADMIN_PASSWORD`, `ANALYST_PASSWORD` and `VIEWER_PASSWORD`.
