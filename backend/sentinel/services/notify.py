"""Outbound webhooks for new alerts (generic JSON, Slack and Discord formats)."""

import asyncio
import re
from typing import Any

import httpx
import structlog

from sentinel.metrics import WEBHOOK_FAILURES

log = structlog.get_logger()
_DISCORD_MARKDOWN = re.compile(r"([\\*_~`|>#\[\]()@-])")
_LEVEL_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def format_payload(
    url: str, alert: dict[str, Any], dashboard_url: str | None = None
) -> dict[str, Any]:
    """Chat formats escape the alert text: the entity comes from attacker-controlled log
    fields (a username like `<!channel>` or `[click](https://evil)` must stay literal)."""
    level = _LEVEL_LABEL.get(alert["severity"], alert["severity"].upper())
    link = f"{dashboard_url.rstrip('/')}/alerts/{alert['id']}" if dashboard_url else ""
    if "discord.com/api/webhooks" in url:
        title, entity = _discord(alert["title"]), _discord(alert["entity"][:300])
        text = f"[{level}] {title} ({entity})" + (f"\n<{link}>" if link else "")
        return {"content": text[:2000], "allowed_mentions": {"parse": []}}
    if "hooks.slack.com" in url:
        title, entity = _slack(alert["title"]), _slack(alert["entity"][:300])
        text = f"[{level}] {title} ({entity})" + (
            f"\n<{link}|Open in Log Sentinel>" if link else ""
        )
        return {"text": text}
    return {"type": "alert.created", "alert": alert, "url": link or None}


def _slack(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _discord(text: str) -> str:
    return _DISCORD_MARKDOWN.sub(r"\\\1", text)


async def send_webhooks(
    urls: list[str],
    alert: dict[str, Any],
    client: httpx.AsyncClient,
    dashboard_url: str | None = None,
    attempts: int = 3,
    backoff: float = 0.5,
) -> dict[str, bool]:
    """Send to every URL in parallel; returns which ones succeeded."""
    sent = await asyncio.gather(
        *(_send(url, alert, client, dashboard_url, attempts, backoff) for url in urls)
    )
    return dict(zip(urls, sent, strict=True))


async def _send(
    url: str,
    alert: dict[str, Any],
    client: httpx.AsyncClient,
    dashboard_url: str | None,
    attempts: int,
    backoff: float,
) -> bool:
    ok = False
    for attempt in range(attempts):
        try:
            resp = await client.post(url, json=format_payload(url, alert, dashboard_url), timeout=5)
            if resp.status_code < 500 and resp.status_code != 429:
                ok = resp.is_success
                break
        except httpx.HTTPError as exc:
            log.warning("webhook.error", url=url.split("?")[0], error=str(exc))
        await asyncio.sleep(backoff * 2**attempt)
    if not ok:
        WEBHOOK_FAILURES.inc()
        log.warning("webhook.failed", url=url.split("?")[0], alert=alert["id"])
    return ok
