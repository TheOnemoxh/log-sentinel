from prometheus_client import Counter, Gauge, Histogram

EVENTS_INGESTED = Counter("sentinel_events_ingested_total", "Raw lines accepted", ["channel"])
EVENTS_PROCESSED = Counter(
    "sentinel_events_processed_total", "Events parsed and stored", ["source"]
)
DETECTIONS = Counter("sentinel_detections_total", "Rule and model detections", ["rule_id"])
ALERTS_CREATED = Counter("sentinel_alerts_created_total", "New alerts", ["severity"])
DETECTION_LATENCY = Histogram(
    "sentinel_detection_latency_seconds",
    "From API receipt to detection",
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30),
)
QUEUE_LAG = Gauge("sentinel_queue_lag", "Messages waiting in the ingest stream")
DEAD_LETTERED = Counter(
    "sentinel_dead_lettered_total", "Messages moved to the dead-letter stream after failing"
)
BATCH_FAILURES = Counter("sentinel_batch_failures_total", "Batches that failed and were split")
WEBHOOK_FAILURES = Counter("sentinel_webhook_failures_total", "Alert notifications not delivered")
