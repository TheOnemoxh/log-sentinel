"""Log shipping agent: tails files and posts batches to the Log Sentinel API.

    sentinel-agent --url https://siem.example.com --key-file /etc/sentinel/agent.key \\
        --file /var/log/auth.log:auth --file /var/log/nginx/access.log:nginx

Offsets are saved in a state file so restarts resume where they stopped. On rotation the
agent finishes reading the old file through its open handle before switching. Batches are
bounded by count and bytes and carry a batch id, so a batch resent after a lost response is
accepted once (at-least-once delivery, deduplicated by the API). Failed sends are retried
with backoff; lines the server refuses for good go to a local rejects file.
"""

import argparse
import json
import os
import socket
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

import httpx

MAX_LINE_BYTES = 8192  # the server's default limit; longer lines are cut, not dropped
MAX_BATCH_BYTES = 1_500_000  # under the API's 2 MB body limit
RETRYABLE = {408, 425, 429}


@dataclass
class Tail:
    path: Path
    source_type: str
    inode: int | None = None
    offset: int = 0
    partial: bytes = b""
    pending: list[str] = field(default_factory=list)
    acked: int = 0  # offset of the last byte the server accepted
    batch_id: str | None = None  # id of the head batch, reused when it is resent
    fh: IO[bytes] | None = field(default=None, repr=False)

    def read_new(self) -> list[str]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return self._drain_old()
        lines: list[str] = []
        if self.inode != st.st_ino:
            # Rotated: what was written to the old file since the last read is still
            # reachable through the open handle; read it before moving on.
            lines = self._drain_old()
            self.inode, self.offset, self.partial = st.st_ino, 0, b""
        elif st.st_size < self.offset:
            self.offset, self.partial = 0, b""  # truncated in place (copytruncate)
            self._close()
        if st.st_size > self.offset:
            if self.fh is None:
                self.fh = self.path.open("rb")
            self.fh.seek(self.offset)
            chunk = self.fh.read(1_000_000)
            self.offset += len(chunk)
            lines += self._split(chunk)
        return lines

    def _drain_old(self) -> list[str]:
        if self.fh is None:
            return []
        self.fh.seek(self.offset)
        rest = self.fh.read()
        self._close()
        lines = self._split(rest + b"\n" if rest and not rest.endswith(b"\n") else rest)
        return lines

    def _close(self) -> None:
        if self.fh is not None:
            self.fh.close()
            self.fh = None

    def _split(self, chunk: bytes) -> list[str]:
        raw = self.partial + chunk
        complete, newline, self.partial = raw.rpartition(b"\n")
        if not newline:
            return []
        return [
            _cut(line).decode("utf-8", errors="replace")
            for line in complete.split(b"\n")
            if line.strip()
        ]

    def mark_sent(self) -> None:
        # A trailing half-written line is read again after a restart.
        self.acked = self.offset - len(self.partial)


def _cut(line: bytes) -> bytes:
    return line[:MAX_LINE_BYTES].rstrip(b"\r")


class Agent:
    def __init__(
        self,
        url: str,
        key: str,
        tails: list[Tail],
        state_file: Path,
        host: str | None = None,
        batch_size: int = 500,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url.rstrip("/") + "/api/v1/ingest"
        self.key = key
        self.tails = tails
        self.state_file = state_file
        self.host = host or socket.gethostname()
        self.batch_size = batch_size
        self.client = client or httpx.Client(timeout=10)
        self.load_state()

    def load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            state = json.loads(self.state_file.read_text())
            saved = {str(t.path): state.get(str(t.path)) for t in self.tails}
            parsed = {p: (int(v["inode"]), int(v["offset"])) for p, v in saved.items() if v}
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            # A truncated state file (full disk, crash) must not stop the agent: keep a copy
            # and start over from the beginning of each file.
            backup = self.state_file.with_suffix(".bak")
            os.replace(self.state_file, backup)
            print(f"agent: unreadable state ({exc}); moved to {backup}", file=sys.stderr)
            return
        for tail in self.tails:
            if str(tail.path) in parsed:
                tail.inode, tail.offset = parsed[str(tail.path)]
                tail.acked = tail.offset

    def save_state(self) -> None:
        state = {str(t.path): {"inode": t.inode, "offset": t.acked} for t in self.tails}
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        os.replace(tmp, self.state_file)

    def _batch(self, lines: list[str]) -> list[str]:
        """The longest head of `lines` within the count and byte limits (at least one line)."""
        size = 0
        for n, line in enumerate(lines[: self.batch_size]):
            size += len(line.encode()) + 64  # JSON framing, source type and host
            if size > MAX_BATCH_BYTES and n:
                return lines[:n]
        return lines[: self.batch_size]

    def send(self, tail: Tail) -> bool:
        limit = len(tail.pending)
        while tail.pending:
            batch = self._batch(tail.pending[:limit])
            tail.batch_id = tail.batch_id or uuid.uuid4().hex
            body = {
                "batch_id": tail.batch_id,
                "events": [
                    {"line": line, "source_type": tail.source_type, "host": self.host}
                    for line in batch
                ],
            }
            try:
                resp = self.client.post(self.url, json=body, headers={"X-API-Key": self.key})
            except httpx.HTTPError:
                return False
            code = resp.status_code
            if code in (401, 403):
                raise SystemExit("the server rejected the API key")
            if code >= 500 or code in RETRYABLE:
                return False  # the server will take it later
            if code >= 300 and len(batch) > 1:
                # Too large, or one bad line: retry in halves (new batch ids) to isolate it.
                limit = len(batch) // 2
                tail.batch_id = None
                continue
            if code >= 300:
                # One line refused for good: set it aside so the rest of the log keeps flowing.
                self.reject(tail, batch, code)
            del tail.pending[: len(batch)]
            tail.batch_id = None
            limit = len(tail.pending)
        return True

    def reject(self, tail: Tail, lines: list[str], status: int) -> None:
        path = self.state_file.with_name(self.state_file.stem + ".rejected.log")
        with path.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(f"{status}\t{tail.path}\t{line}\n")
        print(f"agent: server refused {len(lines)} line(s) ({status}); see {path}", file=sys.stderr)

    def poll_once(self) -> int:
        sent = 0
        for tail in self.tails:
            if not tail.pending:
                tail.pending = tail.read_new()
            n = len(tail.pending)
            if self.send(tail):
                sent += n
                tail.mark_sent()
        self.save_state()
        return sent

    def run(self, interval: float = 2.0) -> None:
        backoff = interval
        while True:
            try:
                self.poll_once()
                backoff = interval
            except Exception as exc:  # keep shipping after any unexpected error
                print(f"agent: {type(exc).__name__}: {exc}", file=sys.stderr)
                backoff = min(backoff * 2, 60)
            stuck = any(t.pending for t in self.tails)
            time.sleep(min(backoff * 2, 60) if stuck else interval)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Ship log files to Log Sentinel")
    parser.add_argument("--url", required=True)
    parser.add_argument("--key", default=os.environ.get("SENTINEL_AGENT_KEY"))
    parser.add_argument("--key-file", help="read the API key from this file (keeps it out of ps)")
    parser.add_argument("--ca-file", help="CA bundle to verify the server certificate")
    parser.add_argument(
        "--insecure", action="store_true", help="allow http:// (the key travels in clear text)"
    )
    parser.add_argument(
        "--file", action="append", required=True, help="path:source_type (auth|nginx|syslog)"
    )
    parser.add_argument("--state", default=str(Path.home() / ".sentinel-agent.json"))
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args(argv)
    if args.key_file:
        args.key = Path(args.key_file).read_text().strip()
    if not args.key:
        parser.error("--key, --key-file or SENTINEL_AGENT_KEY is required")
    if not args.url.startswith("https://") and not args.insecure:
        parser.error("--url must be https:// (pass --insecure to send the key over http)")
    tails = []
    for spec in args.file:
        path, _, kind = spec.rpartition(":")
        if kind not in ("auth", "nginx", "syslog") or not path:
            parser.error(f"invalid --file {spec!r}; use path:auth|nginx|syslog")
        tails.append(Tail(Path(path), kind))
    client = httpx.Client(timeout=10, verify=args.ca_file or True)
    Agent(args.url, args.key, tails, Path(args.state), client=client).run(args.interval)


if __name__ == "__main__":
    main()
