"""Syslog receiver (UDP and TCP, RFC 3164 / 5424, octet-counted or newline framing)."""

import asyncio
import signal
from datetime import UTC, datetime

import structlog
from redis.asyncio import Redis

from sentinel.config import get_settings
from sentinel.metrics import EVENTS_INGESTED
from sentinel.services.queue import RawQueue, RawRecord

log = structlog.get_logger()
MAX_LINE = get_settings().max_line_bytes
MAX_CONNECTIONS = 256  # concurrent TCP senders
IDLE_TIMEOUT = 300.0  # seconds a TCP sender may stay silent
MAX_BUFFER = 50_000  # lines held while Redis is unreachable; beyond that, new lines are dropped


class Batcher:
    """Groups lines and flushes every `interval` seconds or `size` lines."""

    def __init__(self, queue: RawQueue, size: int = 500, interval: float = 0.5) -> None:
        self.queue = queue
        self.size = size
        self.interval = interval
        self.buffer: list[RawRecord] = []
        self.lock = asyncio.Lock()

    async def add(self, line: str) -> None:
        line = line.strip("\r\n\x00")
        if not line or len(line.encode()) > MAX_LINE or len(self.buffer) >= MAX_BUFFER:
            return
        self.buffer.append(
            RawRecord(
                line=line,
                source_type="syslog",
                received_at=datetime.now(UTC).isoformat(),
            )
        )
        if len(self.buffer) >= self.size:
            await self.flush()

    async def flush(self) -> None:
        async with self.lock:
            batch, self.buffer = self.buffer, []
            if not batch:
                return
            try:
                await self.queue.publish(batch)
            except Exception:
                self.buffer[:0] = batch[: MAX_BUFFER - len(self.buffer)]  # retry next flush
                raise
        EVENTS_INGESTED.labels("syslog").inc(len(batch))

    async def run(self) -> None:
        while True:
            await asyncio.sleep(self.interval)
            try:
                await self.flush()
            except Exception:
                log.exception("syslog.flush_failed")


class UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, batcher: Batcher) -> None:
        self.batcher = batcher
        self.tasks: set[asyncio.Task[None]] = set()

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            task = asyncio.ensure_future(self.batcher.add(line))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)


async def read_frames(reader: asyncio.StreamReader) -> list[str] | None:
    """Read one frame. RFC 6587 octet counting (`<len> <msg>`) or newline-terminated."""
    first = await reader.read(1)
    if not first:
        return None
    if first.isdigit():
        digits = first + await reader.readuntil(b" ")
        length = int(digits[:-1])
        if length > MAX_LINE:
            await reader.readexactly(length)
            return []
        return [(await reader.readexactly(length)).decode("utf-8", errors="replace")]
    rest = await reader.readuntil(b"\n")
    return [(first + rest).decode("utf-8", errors="replace")]


_connections = 0


async def handle_tcp(
    batcher: Batcher, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    global _connections
    if _connections >= MAX_CONNECTIONS:
        writer.close()
        return
    _connections += 1
    try:
        while (frames := await asyncio.wait_for(read_frames(reader), IDLE_TIMEOUT)) is not None:
            for line in frames:
                await batcher.add(line)
    except (
        TimeoutError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
        ValueError,
        ConnectionError,
    ):
        pass
    finally:
        _connections -= 1
        writer.close()


async def serve() -> None:
    from prometheus_client import start_http_server

    settings = get_settings()
    start_http_server(settings.metrics_port)
    redis = Redis.from_url(settings.redis_url)
    batcher = Batcher(RawQueue(redis))
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: UDPProtocol(batcher), local_addr=(settings.syslog_host, settings.syslog_port)
    )
    server = await asyncio.start_server(
        lambda r, w: handle_tcp(batcher, r, w),
        settings.syslog_host,
        settings.syslog_port,
        limit=MAX_LINE * 2,
    )
    log.info("syslog.listening", port=settings.syslog_port)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    flusher = asyncio.create_task(batcher.run())
    try:
        async with server:
            await stop.wait()
    finally:
        # Stop accepting, then flush what is buffered so `docker stop` loses nothing.
        transport.close()
        server.close()
        flusher.cancel()
        try:
            await batcher.flush()
        except Exception:
            log.exception("syslog.final_flush_failed")
        await redis.aclose()
        log.info("syslog.stopped")
