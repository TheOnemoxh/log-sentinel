"""Live alert stream for the dashboard (Redis pub/sub -> WebSocket)."""

import asyncio
import contextlib
import time

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from sentinel.api.deps import user_from_token
from sentinel.config import get_settings
from sentinel.db import get_sessionmaker
from sentinel.security import decode_access_token

router = APIRouter()
MAX_CONNECTIONS = 200  # per API process
PING_SECONDS = 25.0
_open = 0


@router.websocket("/ws/alerts")
async def alerts_ws(websocket: WebSocket) -> None:
    # Browsers cannot set headers on WebSocket requests, so the JWT travels as the first
    # message instead of in the URL (where it would end up in access logs).
    global _open
    await websocket.accept()
    if _open >= MAX_CONNECTIONS:
        await websocket.close(code=1013)  # try again later
        return
    try:
        token = await asyncio.wait_for(websocket.receive_text(), timeout=10)
        async with get_sessionmaker()() as session:
            await user_from_token(session, token)
        expires = float(decode_access_token(token)["exp"])
    except (TimeoutError, HTTPException, WebSocketDisconnect, KeyError, ValueError):
        with contextlib.suppress(RuntimeError):
            await websocket.close(code=4401)
        return
    _open += 1
    try:
        await _stream(websocket, expires)
    finally:
        _open -= 1


async def _stream(websocket: WebSocket, expires: float) -> None:
    pubsub = websocket.app.state.redis.pubsub()
    await pubsub.subscribe(get_settings().alerts_channel)
    # Subscribed before saying ready, so no alert published after "ready" is missed.
    await websocket.send_json({"type": "ready"})

    async def forward() -> None:
        async for message in pubsub.listen():
            if message.get("type") == "message":
                data = message["data"]
                await websocket.send_text(data.decode() if isinstance(data, bytes) else data)

    async def drain() -> None:
        while True:  # detect client disconnects
            await websocket.receive_text()

    async def keepalive() -> None:
        # Pings keep idle proxies from cutting the socket; the session ends with the token.
        while (left := expires - time.time()) > 0:
            await asyncio.sleep(min(PING_SECONDS, left))
            await websocket.send_json({"type": "ping"})
        with contextlib.suppress(RuntimeError):
            await websocket.close(code=4401, reason="token expired")

    tasks = [asyncio.create_task(t()) for t in (forward, drain, keepalive)]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await pubsub.unsubscribe()
        await pubsub.aclose()
