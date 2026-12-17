"""Log shipping agent: tails files and posts batches to the Log Sentinel API.

    sentinel-agent --url https://siem.example.com --key lsk_... \\
        --file /var/log/auth.log:auth --file /var/log/nginx/access.log:nginx

Offsets are saved in a state file so restarts resume where they stopped; log rotation is
detected by inode change or truncation. Failed sends are retried with backoff and the
lines are kept until the server accepts them.
"""

import argparse
import json
import os
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx


@dataclass
class Tail:
    path: Path
    source_type: str
    inode: int | None = None
    offset: int = 0
    partial: bytes = b""
    pending: list[str] = field(default_factory=list)
    acked: int = 0  # offset of the last byte the server accepted

    def read_new(self) -> list[str]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []
        if self.inode != st.st_ino or st.st_size < self.offset:
            self.inode, self.offset, self.partial = st.st_ino, 0, b""  # rotated or truncated
        if st.st_size == self.offset:
            return []
        with self.path.open("rb") as fh:
            fh.seek(self.offset)
            chunk = fh.read(1_000_000)
            self.offset += len(chunk)
        raw = self.partial + chunk
        complete, _, self.partial = raw.rpartition(b"\n")
        if not _:
            return []
        lines = complete.decode("utf-8", errors="replace").split("\n")
        return [line for line in lines if line.strip()]

    def mark_sent(self) -> None:
        # A trailing half-written line is read again after a restart.
        self.acked = self.offset - len(self.partial)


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
        state = json.loads(self.state_file.read_text())
        for tail in self.tails:
            saved = state.get(str(tail.path))
            if saved:
                tail.inode, tail.offset = saved["inode"], saved["offset"]
                tail.acked = tail.offset

    def save_state(self) -> None:
        state = {str(t.path): {"inode": t.inode, "offset": t.acked} for t in self.tails}
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        os.replace(tmp, self.state_file)

    def send(self, tail: Tail) -> bool:
        while tail.pending:
            batch = tail.pending[: self.batch_size]
            body = {
                "events": [
                    {"line": line, "source_type": tail.source_type, "host": self.host}
                    for line in batch
                ]
            }
            try:
                resp = self.client.post(self.url, json=body, headers={"X-API-Key": self.key})
            except httpx.HTTPError:
                return False
            if resp.status_code in (401, 403):
                raise SystemExit("the server rejected the API key")
            if resp.status_code >= 300:
                return False
            del tail.pending[: len(batch)]
        return True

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
            except OSError as exc:
                print(f"agent: {exc}", file=sys.stderr)
                backoff = min(backoff * 2, 60)
            stuck = any(t.pending for t in self.tails)
            time.sleep(min(backoff * 2, 60) if stuck else interval)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Ship log files to Log Sentinel")
    parser.add_argument("--url", required=True)
    parser.add_argument("--key", default=os.environ.get("SENTINEL_AGENT_KEY"))
    parser.add_argument(
        "--file", action="append", required=True, help="path:source_type (auth|nginx|syslog)"
    )
    parser.add_argument("--state", default=str(Path.home() / ".sentinel-agent.json"))
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args(argv)
    if not args.key:
        parser.error("--key or SENTINEL_AGENT_KEY is required")
    tails = []
    for spec in args.file:
        path, _, kind = spec.rpartition(":")
        if kind not in ("auth", "nginx", "syslog") or not path:
            parser.error(f"invalid --file {spec!r}; use path:auth|nginx|syslog")
        tails.append(Tail(Path(path), kind))
    Agent(args.url, args.key, tails, Path(args.state)).run(args.interval)


if __name__ == "__main__":
    main()
