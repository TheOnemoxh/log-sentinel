# Changelog

All notable changes are listed here ([Keep a Changelog](https://keepachangelog.com/)).

## [Unreleased]

### Security
- NUL bytes no longer crash the worker; poison messages are isolated and dead-lettered.
- sshd parsing cannot be tricked into a spoofed source IP.
- `X-Forwarded-For` trusted only from the proxy; per-account login lockout.
- Rule dry-runs bounded (aliases, nesting, regex shape, time) and limited to analysts.
- Model checksum verified before unpickling; strict JWT secret in production.
- Security headers on every dashboard response; API docs hidden in production.
- Containers run without root or capabilities; Redis requires a password.
- Deploy workflow runs only for `main`, with pinned actions, readiness check and rollback.

### Added
- `/readyz`, worker and syslog metrics, audit log, user management, `train --from-db`, batch dedup for agents, configuration docs, threat model and ADRs.

### Fixed
- Naive dates and numeric comparisons in search, concurrent alert upserts, ML bucket alignment, agent batching and rotation, syslog time zones and Feb 29, graceful shutdown.

## [0.1.0] - 2026-12-18
- First public demo.
