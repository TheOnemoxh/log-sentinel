# ADR 0001: Redis Streams between ingestion and detection

**Status:** accepted

**Context.** Agents and syslog senders produce bursts; detection needs PostgreSQL and can be slow. Agents must not time out because the database is busy, and a crashed worker must not lose messages.

**Decision.** The API and syslog receiver only validate and `XADD` to `sentinel:raw`. Workers read through a consumer group, acknowledge after the events and alerts commit, reclaim messages left pending for a minute (`XAUTOCLAIM` every 30 s), split failing batches and dead-letter messages that fail five times. Event ids are derived from stream ids so redelivery is idempotent. Redis is already needed for sliding windows and pub/sub, so no extra broker is added.

**Consequences.** At-least-once processing with idempotent storage. Kafka or RabbitMQ would add replay and durability guarantees beyond Redis AOF, at the cost of another service on a small VM.
