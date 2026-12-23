# ADR 0002: Events partitioned by day

**Status:** accepted

**Context.** Events are append-only, queried almost always by time range, and expire after a retention period.

**Decision.** `events` is range-partitioned by day on `ts` (primary key `(id, ts)`). The worker creates partitions a week ahead and drops those older than `SENTINEL_RETENTION_DAYS`. Timestamps outside a sane range are clamped to the receive time so a single bad line cannot fill the default partition.

**Consequences.** "Last hour" queries touch one or two partitions and retention is a `DROP TABLE`. Unique constraints must include `ts`.
