"""Shared lifecycle and HTTP admission boundary for ordinary notifications."""

from __future__ import annotations

import json
import sqlite3
from typing import TYPE_CHECKING

from nonebot import get_driver, get_plugin_config, logger, require
from nonebot.drivers import Response
from nonebot.plugin import PluginMetadata

from . import transport
from .config import Config
from .render import ContentLimitError
from .service import Service
from .store import (
    MAX_REQUEST_BYTES,
    Admission,
    IdempotencyConflictError,
    QueueFullError,
)

if TYPE_CHECKING:
    from nonebot.drivers import Request

    from .models import Notification
    from .store import Receipt

require("src.plugins.runtime_config")
__plugin_meta__ = PluginMetadata(
    name="通知队列",
    description="普通通知持久化投递",
    usage="/通知队列 stats",
    config=Config,
)
dispatcher = Service(get_plugin_config(Config))


@get_driver().on_startup
async def start() -> None:
    try:
        await dispatcher.start()
    except (OSError, sqlite3.Error):
        logger.exception("Ordinary notification queue unavailable")


@get_driver().on_shutdown
async def stop() -> None:
    await dispatcher.stop()


def response(status: int, payload: dict[str, str]) -> Response:
    return Response(
        status,
        headers={"Content-Type": "application/json; charset=utf-8"},
        content=json.dumps(payload, ensure_ascii=False),
    )


def oversized(request: Request) -> bool:
    """Apply the raw-body bound before source-specific formatting or duplication."""
    return (
        isinstance(request.content, (bytes, str))
        and len(request.content) > MAX_REQUEST_BYTES
    )


async def forward(
    request: Request,
    notes: tuple[Notification, ...],
    route: str,
    groups: list[str],
    *,
    occurrence: str = "",
) -> Response:
    bot = transport.destination_bot()
    if not bot or not groups:
        return response(503, {"detail": "QQ destination is not configured"})
    key = request.headers.get("idempotency-key", "")
    try:
        result = await dispatcher.submit(
            Admission(notes, route, bot, tuple(groups), key, occurrence)
        )
    except IdempotencyConflictError:
        return response(409, {"detail": "conflicting Idempotency-Key"})
    except (ContentLimitError, UnicodeError):
        return response(
            400, {"detail": "notification exceeds supported content limits"}
        )
    except (QueueFullError, sqlite3.Error, OSError):
        return response(503, {"detail": "notification queue unavailable"})
    count = (
        len(notes) * len(set(groups))
        if notes[0].source in {"cloudflare", "alertmanager"}
        else None
    )
    return _result_response(result, count)


def _result_response(result: Receipt, count: int | None) -> Response:
    if result.status == "sent":
        payload = {"status": "forwarded"}
        if count is not None:
            payload["messages"] = str(count)
        return response(200, payload)
    if result.status == "pending":
        return response(202, {"status": "pending", "receipt": result.id})
    return response(
        502,
        {
            "detail": "notification delivery incomplete",
            "status": result.status,
            "receipt": result.id,
        },
    )


from . import commands as commands
