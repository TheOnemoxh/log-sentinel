"""Syslog receiver (UDP and TCP, RFC 3164 / 5424, octet-counted or newline framing)."""

import asyncio
from datetime import UTC, datetime

import structlog
from redis.asyncio import Redis

from sentinel.config import get_settings
from sentinel.metrics import EVENTS_INGESTED
from sentinel.services.queue import RawQueue, RawRecord

log = structlog.get_logger()
MAX_LINE = 8192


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
        if not line or len(line) > MAX_LINE:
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
        if batch:
            await self.queue.publish(batch)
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


async def handle_tcp(
    batcher: Batcher, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    try:
        while (frames := await read_frames(reader)) is not None:
            for line in frames:
                await batcher.add(line)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError, ConnectionError):
        pass
    finally:
        writer.close()


async def serve() -> None:
    settings = get_settings()
    batcher = Batcher(RawQueue(Redis.from_url(settings.redis_url)))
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
    try:
        async with server:
            await asyncio.gather(server.serve_forever(), batcher.run())
    finally:
        transport.close()
