"""Live alert stream for the dashboard (Redis pub/sub -> WebSocket)."""

import asyncio
import contextlib

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from sentinel.api.deps import user_from_token
from sentinel.config import get_settings
from sentinel.db import get_sessionmaker

router = APIRouter()


@router.websocket("/ws/alerts")
async def alerts_ws(websocket: WebSocket) -> None:
    # Browsers cannot set headers on WebSocket requests, so the JWT travels as the first
    # message instead of in the URL (where it would end up in access logs).
    await websocket.accept()
    try:
        token = await asyncio.wait_for(websocket.receive_text(), timeout=10)
        async with get_sessionmaker()() as session:
            await user_from_token(session, token)
    except (TimeoutError, HTTPException, WebSocketDisconnect):
        with contextlib.suppress(RuntimeError):
            await websocket.close(code=4401)
        return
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

    tasks = [asyncio.create_task(forward()), asyncio.create_task(drain())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await pubsub.unsubscribe()
        await pubsub.aclose()
