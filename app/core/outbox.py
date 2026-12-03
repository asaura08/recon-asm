from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Mapping
from typing import Protocol
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.api.models import JsonObject
from app.core.api_settings import APISettings
from app.db.api_repository import open_api_connection

log = logging.getLogger(__name__)


class WebhookResponse(Protocol):
    status_code: int


class WebhookClient(Protocol):
    async def post(
        self,
        url: str,
        *,
        json: JsonObject,
        headers: Mapping[str, str],
    ) -> WebhookResponse: ...


class AlertLease(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: UUID
    change_event_id: UUID
    payload: JsonObject


async def _claim_alert(settings: APISettings) -> AlertLease | None:
    connection = await open_api_connection(settings)
    try:
        cursor = await connection.execute(
            "SELECT * FROM asm_api_claim_alert(%s)",
            (settings.instance_id,),
        )
        row = await cursor.fetchone()
    finally:
        await connection.close()
    return AlertLease.model_validate(row) if row is not None else None


async def _finish_alert(
    settings: APISettings,
    alert_id: UUID,
    delivered: bool,
    error: str | None,
) -> None:
    connection = await open_api_connection(settings)
    try:
        await connection.execute(
            "SELECT asm_api_finish_alert(%s, %s, %s, %s)",
            (
                alert_id,
                settings.instance_id,
                delivered,
                error[:1000] if error else None,
            ),
        )
    finally:
        await connection.close()


def _delivery_body(webhook_url: str, payload: JsonObject) -> JsonObject:
    host = (urlsplit(webhook_url).hostname or "").lower()
    if host in {"discord.com", "discordapp.com"}:
        current = payload.get("current", {})
        current_json = json.dumps(current, indent=2, ensure_ascii=False)[:1500]
        kind = str(payload.get("kind", "change"))
        score = str(payload.get("score", "?"))
        return {
            "content": (f"Recon ASM: **{kind}** score **{score}**\n```json\n{current_json}\n```")
        }
    return payload


async def deliver_alert_once(
    settings: APISettings,
    client: WebhookClient,
) -> bool:
    webhook_url = settings.webhook_url
    if webhook_url is None:
        return False
    alert = await _claim_alert(settings)
    if alert is None:
        return False

    delivered = False
    error: str | None = None
    try:
        response = await client.post(
            webhook_url,
            json=_delivery_body(webhook_url, alert.payload),
            headers={"User-Agent": "recon-asm/0.1"},
        )
        delivered = 200 <= response.status_code < 300
        if not delivered:
            error = f"webhook HTTP {response.status_code}"
    except Exception as exc:
        error = f"webhook delivery {type(exc).__name__}"

    await _finish_alert(settings, alert.id, delivered, error)
    if delivered:
        log.info("delivered alert %s", alert.id)
    else:
        log.warning("alert delivery failed for %s: %s", alert.id, error)
    return True


async def run_alert_dispatcher(settings: APISettings) -> None:
    if settings.webhook_url is None:
        return

    import httpx

    timeout = httpx.Timeout(15.0, connect=5.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        while True:
            try:
                delivered_work = await deliver_alert_once(settings, client)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("alert dispatcher iteration failed")
                delivered_work = False
            if not delivered_work:
                await asyncio.sleep(settings.webhook_poll_seconds)
