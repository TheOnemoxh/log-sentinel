import asyncio
import json

import httpx
import pytest
import respx

from sentinel.agent import Agent, Tail
from sentinel.agent import main as agent_main
from sentinel.ingest.syslog_server import Batcher, UDPProtocol, handle_tcp, read_frames
from sentinel.services.notify import format_payload, send_webhooks
from sentinel.services.queue import RawQueue


def _transport(log: list, status: int = 202):
    def handler(request: httpx.Request) -> httpx.Response:
        log.append(json.loads(request.content))
        return httpx.Response(status, json={"accepted": 1, "rejected": 0})

    return httpx.MockTransport(handler)


def test_agent_tails_resumes_and_handles_rotation(tmp_path):
    log_file, state = tmp_path / "auth.log", tmp_path / "state.json"
    log_file.write_text("line one\nline two\npartial")
    sent: list = []
    agent = Agent(
        "http://siem",
        "lsk_x",
        [Tail(log_file, "auth")],
        state,
        host="h1",
        client=httpx.Client(transport=_transport(sent)),
    )
    assert agent.poll_once() == 2
    assert [e["line"] for e in sent[0]["events"]] == ["line one", "line two"]
    assert sent[0]["events"][0] == {"line": "line one", "source_type": "auth", "host": "h1"}

    with log_file.open("a") as fh:
        fh.write(" finished\n")
    again = Agent(
        "http://siem",
        "lsk_x",
        [Tail(log_file, "auth")],
        state,
        host="h1",
        client=httpx.Client(transport=_transport(sent)),
    )
    assert again.poll_once() == 1  # resumed from the saved offset
    assert sent[-1]["events"][0]["line"] == "partial finished"

    log_file.unlink()
    assert again.poll_once() == 0
    log_file.write_text("after rotation\n")
    assert again.poll_once() == 1
    assert sent[-1]["events"][0]["line"] == "after rotation"


def test_agent_keeps_lines_when_server_fails(tmp_path):
    log_file = tmp_path / "access.log"
    log_file.write_text("a\nb\n")
    sent: list = []
    agent = Agent(
        "http://siem",
        "k",
        [Tail(log_file, "nginx")],
        tmp_path / "s.json",
        client=httpx.Client(transport=_transport(sent, status=503)),
    )
    assert agent.poll_once() == 0
    assert agent.tails[0].pending == ["a", "b"]
    agent.client = httpx.Client(transport=_transport(sent))
    assert agent.poll_once() == 2
    rejected = Agent(
        "http://siem",
        "k",
        [Tail(log_file, "nginx")],
        tmp_path / "t.json",
        client=httpx.Client(transport=_transport(sent, status=401)),
    )
    with pytest.raises(SystemExit):
        rejected.poll_once()


def test_agent_cli_validation(tmp_path):
    with pytest.raises(SystemExit):
        agent_main(["--url", "http://x", "--key", "k", "--file", "/var/log/auth.log:windows"])
    with pytest.raises(SystemExit):
        agent_main(["--url", "http://x", "--file", "/var/log/auth.log:auth"])


async def _reader(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


async def test_syslog_framing():
    reader = await _reader(b"11 hello world<14>plain line\n")
    assert await read_frames(reader) == ["hello world"]
    assert await read_frames(reader) == ["<14>plain line\n"]
    assert await read_frames(reader) is None
    big = await _reader(b"9000 " + b"x" * 9000)
    assert await read_frames(big) == []


class _Writer:
    def close(self) -> None:
        self.closed = True


async def test_syslog_tcp_and_udp_reach_the_queue(redis):
    queue = RawQueue(redis)
    await queue.ensure_group()
    batcher = Batcher(queue, size=2)
    reader = await _reader(
        b"<38>Dec 17 06:00:01 h sshd[1]: Invalid user a from 192.0.2.1 port 1\n" * 3
    )
    writer = _Writer()
    await handle_tcp(batcher, reader, writer)  # type: ignore[arg-type]
    assert writer.closed
    proto = UDPProtocol(batcher)
    proto.datagram_received(b"<38>Dec 17 06:00:01 h sshd[1]: x\n\n", ("127.0.0.1", 9))
    await asyncio.gather(*proto.tasks)
    await batcher.add("")
    await batcher.add("y" * 10_000)  # dropped
    await batcher.flush()
    msgs = await queue.read("t", block_ms=10)
    assert len(msgs) == 4
    assert all(m.source_type == "syslog" and m.received_at for _, m in msgs)


def test_webhook_payload_formats():
    alert = {"id": "1", "title": "SSH brute force", "severity": "high", "entity": "src_ip=1.2.3.4"}
    assert format_payload("https://hooks.slack.com/services/x", alert)["text"].startswith("[HIGH]")
    discord = format_payload("https://discord.com/api/webhooks/1/x", alert, "https://siem")
    assert (
        discord["allowed_mentions"] == {"parse": []}
        and "https://siem/alerts/1" in discord["content"]
    )
    assert format_payload("https://example.com/hook", alert) == {
        "type": "alert.created",
        "alert": alert,
        "url": None,
    }


def test_webhook_text_from_logs_cannot_inject_markup():
    alert = {
        "id": "1",
        "title": "SSH brute force",
        "severity": "high",
        "entity": "user=<!channel> [click](https://evil.example) @everyone",
    }
    slack = format_payload("https://hooks.slack.com/services/x", alert)["text"]
    assert "<!channel>" not in slack and "&lt;!channel&gt;" in slack
    discord = format_payload("https://discord.com/api/webhooks/1/x", alert)["content"]
    assert "[click](https" not in discord and "\\@everyone" in discord


@respx.mock
async def test_webhook_retries_then_gives_up():
    route = respx.post("https://example.com/hook").mock(
        side_effect=[httpx.Response(500), httpx.ConnectError("down"), httpx.Response(200)]
    )
    dead = respx.post("https://example.com/dead").mock(return_value=httpx.Response(503))
    alert = {"id": "1", "title": "t", "severity": "low", "entity": "e"}
    async with httpx.AsyncClient() as client:
        result = await send_webhooks(
            ["https://example.com/hook", "https://example.com/dead"], alert, client, backoff=0
        )
    assert result == {"https://example.com/hook": True, "https://example.com/dead": False}
    assert route.call_count == 3 and dead.call_count == 3


def test_agent_does_not_skip_unsent_lines_after_restart(tmp_path):
    log_file, state = tmp_path / "auth.log", tmp_path / "state.json"
    log_file.write_text("a\nb\n")
    sent: list = []
    down = Agent(
        "http://siem",
        "k",
        [Tail(log_file, "auth")],
        state,
        client=httpx.Client(transport=_transport(sent, 503)),
    )
    down.poll_once()
    up = Agent(
        "http://siem",
        "k",
        [Tail(log_file, "auth")],
        state,
        client=httpx.Client(transport=_transport(sent)),
    )
    assert up.poll_once() == 2


def _agent(tmp_path, log_file, handler, name="s.json"):
    return Agent(
        "https://siem",
        "k",
        [Tail(log_file, "auth")],
        tmp_path / name,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_agent_reads_the_rest_of_a_rotated_file(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("one\n")
    sent: list = []
    agent = _agent(
        tmp_path, log_file, lambda r: sent.append(json.loads(r.content)) or httpx.Response(202)
    )
    assert agent.poll_once() == 1
    with log_file.open("a") as fh:
        fh.write("two, written just before rotation\n")
    log_file.rename(tmp_path / "auth.log.1")
    log_file.write_text("three\n")
    agent.poll_once()
    lines = [e["line"] for body in sent for e in body["events"]]
    assert lines == ["one", "two, written just before rotation", "three"]


def test_agent_splits_too_large_batches_and_sets_refused_lines_aside(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("".join(f"line {i}\n" for i in range(8)) + "x" * 20_000 + "\nbad\n")
    sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        events = json.loads(request.content)["events"]
        if len(events) > 4:
            return httpx.Response(413)
        if any(e["line"] == "bad" for e in events):
            return httpx.Response(422)
        assert all(len(e["line"].encode()) <= 8192 for e in events)  # long line was cut
        sizes.append(len(events))
        return httpx.Response(202)

    agent = _agent(tmp_path, log_file, handler)
    agent.poll_once()
    assert agent.tails[0].pending == []
    assert sum(sizes) == 9  # everything but the refused line went through
    assert (tmp_path / "s.rejected.log").read_text().splitlines()[0].endswith("\tbad")


def test_agent_resends_a_batch_with_the_same_id(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("a\n")
    ids: list[str] = []
    codes = iter([503, 202])

    def handler(request: httpx.Request) -> httpx.Response:
        ids.append(json.loads(request.content)["batch_id"])
        return httpx.Response(next(codes))

    agent = _agent(tmp_path, log_file, handler)
    agent.poll_once()
    agent.poll_once()
    assert len(ids) == 2 and ids[0] == ids[1]


def test_agent_survives_a_corrupt_state_file(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text("a\n")
    (tmp_path / "s.json").write_text('{"truncat')
    agent = _agent(tmp_path, log_file, lambda r: httpx.Response(202))
    assert agent.poll_once() == 1
    assert (tmp_path / "s.bak").exists()


def test_agent_requires_https_unless_insecure(tmp_path):
    with pytest.raises(SystemExit):
        agent_main(["--url", "http://siem", "--key", "k", "--file", f"{tmp_path}/a.log:auth"])
