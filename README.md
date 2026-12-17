# Log Sentinel

[![CI](https://github.com/TheOnemoxh/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/TheOnemoxh/log-sentinel/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-3776ab)
![FastAPI](https://img.shields.io/badge/FastAPI-0.168-009688)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791)
![Redis Streams](https://img.shields.io/badge/Redis-Streams-dc382d)
![React 19](https://img.shields.io/badge/React-19-149eca)

**Live demo:** <https://sentinel.157-137-213-33.sslip.io> (read-only account `demo@sentinel.local` / `sentinel-demo-2026`, with simulated attacks arriving every few minutes)

**Log Sentinel is a lightweight SIEM.** It collects Linux auth logs and nginx access logs, normalizes them into one event schema, runs Sigma-style detection rules and an anomaly model over every event as it arrives, and gives analysts a console to triage the resulting alerts.

It is small enough to run on one free VM, but built the way a real detection pipeline is: a durable queue between ingestion and detection, sliding windows shared across workers, rules that ship with their own tests, and every alert mapped to MITRE ATT&CK.

![Demo: signing in, opening a critical alert, searching failed SSH logins and browsing the rules](docs/img/demo.gif)

## Highlights

| Area | What it does | How |
| --- | --- | --- |
| **Ingestion** | HTTPS agent, syslog over UDP/TCP, batch API | A [tailing agent](backend/sentinel/agent.py) that survives restarts and log rotation without losing or duplicating lines; an RFC 5424/3164 [syslog server](backend/sentinel/ingest/syslog_server.py) with octet-counted TCP framing; per-agent API keys stored as Argon2 hashes; per-key rate limits and size caps |
| **Normalization** | One schema for every source | [Parsers](backend/sentinel/parsers/) for sshd, sudo, account changes, cron, shell history and nginx; lines that match nothing are kept as `unparsed` instead of being dropped |
| **Rule engine** | Sigma-style YAML rules | Field modifiers (`contains`, `re`, `cidr`, `gte`, wildcards...), boolean conditions with `1 of` / `all of`, **aggregations** (`count(user) by src_ip >= 5` within `10m`) and **ordered correlations** ("5 failures, then a success, same IP, within 10 minutes") |
| **Rule tests** | Every rule proves itself | Rules embed positive and negative test cases (raw log lines or events, with `repeat`, `every`, `after`); `sentinel test-rules` runs all 37 cases in CI |
| **Anomaly detection** | Catches behaviour no rule describes | Isolation Forest over per-IP 5-minute windows plus a statistical envelope for volume features; each alert explains which features were unusual and by how much |
| **Alerting** | Few, useful alerts | Deduplication by rule and entity, MITRE ATT&CK mapping, evidence events attached, a short "why this fired", webhooks to Discord/Slack, live push to the console over WebSocket |
| **Console** | Triage, hunt, tune | Overview, alert queue with status and assignee, alert detail with evidence and notes, a search language (`src_ip:203.0.113.0/24 AND http.status:>=400`), a rule dry-run tester |
| **Operations** | Built to run unattended | Daily partitions with retention, consumer-group recovery of stuck messages, rule hot-reload, Prometheus `/metrics`, structured JSON logs |

## Screenshots

| Overview | Alert queue |
| --- | --- |
| ![Overview](docs/img/overview.png) | ![Alerts](docs/img/alerts.png) |
| **Alert detail** | **Event search** |
| ![Alert detail](docs/img/alert-detail.png) | ![Event search](docs/img/events-search.png) |
| **Detection rules** | **Sources** |
| ![Rules](docs/img/rules.png) | ![Sources](docs/img/sources.png) |

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        A[sentinel-agent<br/>tails auth.log, access.log]
        S[syslog senders]
    end
    A -- HTTPS + API key --> API
    S -- UDP/TCP 5514 --> SY[syslog server]
    API[FastAPI<br/>/ingest] --> Q[(Redis Stream<br/>sentinel:raw)]
    SY --> Q
    Q -- consumer group --> W[Worker]
    W --> P[parse + normalize]
    P --> DB[(PostgreSQL<br/>events partitioned by day)]
    P --> R[rule engine]
    R <--> WIN[(Redis sorted sets<br/>sliding windows)]
    R --> AL[alerts: dedup + MITRE]
    ML[anomaly model<br/>every 5 min] --> AL
    DB --> ML
    AL --> DB
    AL --> PS[(Redis pub/sub)] --> WS[WebSocket] --> UI[React console]
    AL --> WH[Discord / Slack webhooks]
    UI -- REST --> API
```

- **Why a queue between ingestion and detection?** The API only validates and enqueues, so a burst of logs or a slow database never makes agents time out. Messages stay in the stream until the worker acknowledges them; if a worker dies mid-batch, another one reclaims its pending messages (`XAUTOCLAIM`).
- **Why Redis for the windows?** Aggregation and correlation state lives in sorted sets keyed by rule and group, so several workers can share it and a restart does not forget the last five minutes of failed logins.
- **Why partitions?** Events are append-only and queried by time. Daily partitions make "last hour" queries cheap and retention a `DROP TABLE` instead of a slow `DELETE`.

## Detection coverage

| Rule | Level | ATT&CK | Type |
| --- | --- | --- | --- |
| SSH brute force from a single address | high | T1110.001 | aggregation |
| SSH password spraying | high | T1110.003 | aggregation (distinct users) |
| SSH login succeeded after repeated failures | critical | T1110, T1078 | ordered correlation |
| Direct SSH login as root | medium | T1078.003 | single event |
| SSH username enumeration | low | T1087 | aggregation |
| Repeated sudo authentication failures | medium | T1548.003 | aggregation |
| Local account created or given admin rights | medium | T1136.001, T1098 | single event |
| Cron used for persistence | medium | T1053.003 | single event |
| Shell history or system logs cleared | high | T1070.002, T1070.003 | single event |
| Web vulnerability scanner detected | medium | T1595.002 | single event |
| SQL injection attempt in a URL | high | T1190 | regex |
| Path traversal or local file inclusion | high | T1190 | single event |
| Web content enumeration (burst of 404s) | medium | T1595.003 | aggregation (distinct paths) |
| Probe for sensitive files or admin panels | low | T1595 | single event |
| Anomalous behaviour from a source address | medium/high | n/a | Isolation Forest + envelope |

### Writing a rule

Rules live in [`backend/rules/`](backend/rules) and are hot-reloaded by the worker. This is the brute-force rule, including its tests:

```yaml
id: ssh-brute-force
title: SSH brute force from a single address
level: high
tags: [attack.credential_access, attack.t1110.001]
logsource: {product: linux, service: sshd}
detection:
  selection:
    action: ssh_login
    outcome: failure
  timeframe: 5m
  condition: selection | count() by src_ip >= 10
tests:
  - name: ten failures in under a minute fire
    expect: alert
    logs:
      - source_type: auth
        repeat: 10
        lines:
          - "Jan  1 00:00:00 bastion sshd[811]: Failed password for root from 203.0.113.7 port 51022 ssh2"
  - name: ten failures spread over an hour stay quiet
    expect: none
    events:
      - {action: ssh_login, outcome: failure, src_ip: 203.0.113.7, user: root, repeat: 10, every: 6m}
```

Correlations reference other rules (which can be marked `generate: false` so they only feed correlations):

```yaml
correlation:
  type: temporal_ordered
  rules:
    - ssh-login-failed: 5     # at least five of these...
    - ssh-login-success       # ...then one of these
  group-by: [src_ip]
  timespan: 10m
```

Check rules before committing with `uv run sentinel test-rules`, or paste a draft into the **Rules > Test a rule** panel to dry-run it against sample lines.

## Anomaly model

The model scores each source IP over 5-minute windows on nine features: event volume, failure ratio, distinct users, distinct paths, 4xx count, failure count, share of auth events, distinct user agents and peak rate per 10 seconds.

An Isolation Forest alone missed the loudest attacks: trained only on normal traffic, it cannot tell "much more than ever seen" from "a little more", so a web scan with 300 requests scored like a busy visitor. The model therefore pairs it with a **statistical envelope**: any unbounded feature more than 3 standard deviations above the 99.9th percentile of training data is flagged and named in the explanation.

Results from `sentinel train` (12 h of simulated normal traffic for training, then a separate 6 h with 60 injected attacks for evaluation):

| Windows | Precision | Recall | F1 |
| --- | --- | --- | --- |
| 2,971 | 1.00 | 0.98 | 0.99 |

The data is simulated, so these numbers show the pipeline works rather than how it would do on a real network. On real logs you would retrain on a week of your own traffic: `sentinel train` accepts the same options.

## Performance

Measured on a 4-core cloud container with [`scripts/benchmark.py`](backend/scripts/benchmark.py):

| Stage | Throughput |
| --- | --- |
| Parsing | ~80,000 lines/s |
| Rule engine (16 rules, in-memory windows) | ~35,000 events/s |
| Parse + rules in one process | ~24,000 lines/s |
| Full pipeline, one worker (Redis stream, PostgreSQL insert, Redis windows, alert upserts) | ~6,600 lines/s |

A small server produces a few lines per second, so one worker has plenty of headroom; more workers can join the same consumer group.

## Running it locally

Requirements: Docker with Compose.

```bash
git clone https://github.com/TheOnemoxh/log-sentinel.git
cd log-sentinel
docker compose --profile demo up --build
```

Open <http://localhost:8080> and sign in as `analyst@sentinel.local` / `sentinel-demo-2026`. The `demo` profile creates the users and starts a simulator that sends normal traffic plus an attack (brute force, password spraying, web scan, persistence, or a successful break-in) every few minutes. Alerts appear in the console as they fire.

To send your own logs instead, create an agent key and run the agent on any Linux machine:

```bash
docker compose exec api sentinel create-agent web-01          # prints the key once
uv tool install ./backend                                     # provides sentinel-agent
sentinel-agent --url https://your-server --key lsk_... \
  --file /var/log/auth.log:auth --file /var/log/nginx/access.log:nginx
```

### Public demo deployment

[`deploy/`](deploy) holds the setup for a small shared VM: [`compose.demo.yml`](deploy/compose.demo.yml) adds memory limits, log rotation and a read-only `demo@sentinel.local` account shown on the login page, and [`deploy.sh`](deploy/deploy.sh) generates the secrets on first run. The [Deploy demo](.github/workflows/deploy.yml) workflow copies the code over SSH and rebuilds after CI passes on `main`.

### Development without Docker

```bash
cd backend
uv sync
export SENTINEL_DATABASE_URL=postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel
uv run alembic upgrade head
uv run sentinel seed --admin-password change-me --analyst-password sentinel-demo-2026 --key-file /tmp/agent.key
uv run sentinel train
uv run sentinel api &          # http://localhost:8000/api/docs
uv run sentinel worker &
uv run sentinel simulate --key "$(cat /tmp/agent.key)"

cd ../frontend
npm install
npm run dev                    # http://localhost:5173, proxies /api to :8000
```

## Tests

| Suite | Command | What it covers |
| --- | --- | --- |
| Backend | `uv run pytest --cov=sentinel` | 164 tests, 92% coverage: parsers, matchers, conditions, aggregation and correlation, API auth and roles, ingestion limits, worker, ML, CLI, WebSocket |
| End to end | included above (`tests/test_e2e.py`) | Each of the five attack scenarios goes through the real API, queue, worker and database and must raise the expected alerts within 10 seconds |
| Rules | `uv run sentinel test-rules` | 37 embedded rule test cases |
| Frontend | `npm test` | API client, formatting, and that hostile log content is only ever rendered as text |
| Stack | `scripts/smoke.sh` | CI starts the full `docker compose` demo and waits for simulated attacks to become alerts |

CI also runs `ruff`, `mypy --strict`, `oxlint`, `tsc`, `pip-audit`, `npm audit` and a Trivy scan of the backend image.

## Project structure

```
backend/
  sentinel/
    api/             FastAPI app, routers, auth dependencies
    detection/       matchers, condition parser, rule loader, engine, window stores, rule tests
    ingest/          syslog server
    ml/              features, model, scoring job
    parsers/         syslog, linux auth, nginx
    services/        queue, storage, alerts, search language, notifications
    agent.py         log shipping agent
    simulator.py     traffic and attack generator
    worker.py        detection worker
    cli.py           `sentinel` command
  rules/             detection rules (YAML)
  alembic/           migrations
  tests/
frontend/            React console (Vite, TanStack Query, Tailwind)
scripts/smoke.sh     compose smoke test
```

## Security

Log Sentinel stores attacker-controlled text, so it treats every log line as hostile:

- Log content is rendered only as text in the console (no HTML), with a strict Content-Security-Policy from nginx.
- The search language compiles to parameterized SQL; field names are validated against an allow-list pattern.
- Agent API keys and user passwords are Argon2 hashes; ingest is rate-limited per key and caps batch size, line length and body size.
- Three roles: viewers can only read (the public demo account), analysts can also triage, and only admins can toggle rules or manage users and agents.
- In production the API refuses to start with the default JWT secret. Syslog is bound to localhost in Compose: remote machines ship logs through the authenticated HTTPS agent.

Known limitations: one tenant only; the JWT lives in `sessionStorage` for 8 hours with no refresh token; syslog has no authentication (by design of the protocol), which is why it is not exposed.

## Author

Built by **Samuel David Molina Romero** ([@TheOnemoxh](https://github.com/TheOnemoxh)), Systems Engineering student in Colombia.

Licensed under the [MIT License](LICENSE).
