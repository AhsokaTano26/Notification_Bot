"""Classify one QQ call without retrying ambiguous network or audit results."""

from __future__ import annotations

import asyncio
import time
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING

from nonebot import get_bots, get_plugin_config, logger
from nonebot.adapters.qq import Bot, MessageSegment
from nonebot.adapters.qq.config import Config as QQConfig
from nonebot.adapters.qq.exception import ActionFailed, ApiNotAvailable
from nonebot.adapters.qq.models import PostGroupMessagesReturn

from .config import MAX_TTL
from .store import RateLimit

if TYPE_CHECKING:
    from .store import Job, Outcome

RATE_LIMITED = 429
MARKDOWN_PERMISSION_CODE = 40034090
MAX_DATE_LENGTH = 80
FORMAT_REJECTIONS = frozenset(
    {
        "invalid markdown format",
        "invalid markdown content",
        "markdown not supported",
        "markdown is not supported",
        "markdown格式错误",
    }
)


def destination_bot() -> str | None:
    """Freeze the application identity, including while the QQ socket is offline."""
    live = [bot.self_id for bot in get_bots().values() if isinstance(bot, Bot)]
    if live:
        return live[0]
    configured = get_plugin_config(QQConfig).qq_bots
    return configured[0].id if configured else None


def get_bot(bot_id: str) -> Bot | None:
    bot = get_bots().get(bot_id)
    return bot if isinstance(bot, Bot) else None


def _retry_after(header: str) -> float:
    value = header.strip()
    if value.isascii() and value.isdecimal():
        digits = value.lstrip("0") or "0"
        if len(digits) > len(str(MAX_TTL)):
            return MAX_TTL
        return min(int(digits), MAX_TTL)
    if value and len(value) <= MAX_DATE_LENGTH:
        try:
            date = parsedate_to_datetime(value)
            if date.tzinfo is not None:
                return min(MAX_TTL, max(0, date.timestamp() - time.time()))
        except (ValueError, TypeError, OverflowError, OSError):
            return 0
    return 0


def _rejection(exc: ActionFailed, fmt: str) -> Outcome | RateLimit:
    if exc.status_code == RATE_LIMITED:
        return RateLimit(_retry_after(exc.response.headers.get("retry-after", "")))
    body = exc.body if isinstance(exc.body, dict) else {}
    if (
        fmt == "markdown"
        and exc.status_code in {400, 403, 422}
        and body.get("code") == MARKDOWN_PERMISSION_CODE
    ):
        return "fallback"
    value = body.get("message")
    message = value.strip().casefold() if isinstance(value, str) else ""
    if (
        exc.status_code in {400, 422}
        and fmt == "markdown"
        and message in FORMAT_REJECTIONS
    ):
        return "fallback"
    if exc.status_code in {400, 401, 403, 404, 413, 422}:
        return "failed"
    return "unknown"


async def transmit(bot: Bot, job: Job, timeout: float) -> Outcome | RateLimit:
    message = (
        MessageSegment.markdown(job.content)
        if job.format == "markdown"
        else job.content
    )
    try:
        async with asyncio.timeout(timeout):
            ack = await bot.send_to_group(group_openid=job.grp, message=message)
    except ApiNotAvailable:
        return "failed"
    except ActionFailed as exc:
        return _rejection(exc, job.format)
    except Exception as exc:  # noqa: BLE001 -- QQ may already have accepted this call.
        logger.warning(
            f"Ordinary notification QQ outcome unknown ({type(exc).__name__})"
        )
        return "unknown"
    if (
        isinstance(ack, PostGroupMessagesReturn)
        and isinstance(ack.id, str)
        and ack.id.strip()
    ):
        return "sent"
    return "unknown"
