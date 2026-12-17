"""Outbound webhooks for new alerts (generic JSON, Slack and Discord formats)."""

import asyncio
from typing import Any

import httpx
import structlog

log = structlog.get_logger()
_LEVEL_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def format_payload(
    url: str, alert: dict[str, Any], dashboard_url: str | None = None
) -> dict[str, Any]:
    level = _LEVEL_LABEL.get(alert["severity"], alert["severity"].upper())
    link = f"\n{dashboard_url}/alerts/{alert['id']}" if dashboard_url else ""
    text = f"[{level}] {alert['title']} ({alert['entity']}){link}"
    if "discord.com/api/webhooks" in url:
        return {"content": text[:2000], "allowed_mentions": {"parse": []}}
    if "hooks.slack.com" in url:
        return {"text": text}
    return {"type": "alert.created", "alert": alert}


async def send_webhooks(
    urls: list[str],
    alert: dict[str, Any],
    client: httpx.AsyncClient,
    dashboard_url: str | None = None,
    attempts: int = 3,
    backoff: float = 0.5,
) -> dict[str, bool]:
    results: dict[str, bool] = {}
    for url in urls:
        ok = False
        for attempt in range(attempts):
            try:
                resp = await client.post(
                    url, json=format_payload(url, alert, dashboard_url), timeout=5
                )
                if resp.status_code < 500 and resp.status_code != 429:
                    ok = resp.is_success
                    break
            except httpx.HTTPError as exc:
                log.warning("webhook.error", url=url.split("?")[0], error=str(exc))
            await asyncio.sleep(backoff * 2**attempt)
        if not ok:
            log.warning("webhook.failed", url=url.split("?")[0], alert=alert["id"])
        results[url] = ok
    return results
