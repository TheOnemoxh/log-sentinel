# Security policy

Log Sentinel is a portfolio project, but it ingests attacker-controlled data, so security
reports are welcome.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (**Security → Report a vulnerability**) or
open a minimal issue asking for a contact, without details. You should get an answer within a
week. Please do not test against the public demo beyond normal use: run the stack locally
with `docker compose --profile demo up`.

## Supported versions

Only the `main` branch is maintained.

## Scope

In scope: the API, worker, syslog receiver, agent, dashboard and the Compose and deploy files.
Known limitations are listed in the README and in [docs/threat-model.md](docs/threat-model.md).
