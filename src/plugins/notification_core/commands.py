"""Read redacted queue metadata and resolve ambiguous outcomes from QQ."""

from __future__ import annotations

import asyncio
import json
import time

from nonebot import on_command
from nonebot.adapters.qq import (
    Bot,
    C2CMessageCreateEvent,
    GroupMessageCreateEvent,
    Message,
)
from nonebot.params import CommandArg
from nonebot.permission import Permission
from nonebot.rule import is_type

from src.plugins.runtime_config.commands import is_database_superuser

MAX_PAGE_DIGITS = 5
USAGE = "/通知队列 stats | show 回执 | parts 回执 页码 | retry 回执 | cancel 回执"


async def inspect_queue(user_id: str, argument: str) -> str | None:
    from src.plugins import runtime_config

    if not await runtime_config.store.is_superuser(user_id):
        return None
    return await _command(argument)


async def _command(argument: str) -> str:
    from . import dispatcher

    try:
        match argument.split():
            case ["stats"]:
                counts = await asyncio.to_thread(dispatcher.store.summary, time.time())
                return json.dumps(counts, ensure_ascii=False)
            case ["show", ident]:
                result = await asyncio.to_thread(dispatcher.store.receipt, ident)
                return f"{result.status}\n" + json.dumps(
                    result.targets, ensure_ascii=False
                )
            case ["parts", ident, page] if (
                page.isascii() and page.isdecimal() and len(page) <= MAX_PAGE_DIGITS
            ):
                rows = await asyncio.to_thread(
                    dispatcher.store.details, ident, max(1, int(page))
                )
                return json.dumps(rows, ensure_ascii=False)
            case ["retry" | "cancel" as action, ident]:
                changed = await asyncio.to_thread(dispatcher.store.admin, ident, action)
                dispatcher.wake()
                return f"更新 {changed} 个分页任务"
            case _:
                return USAGE
    except KeyError:
        return "回执不存在或已清理"


queue_command = on_command(
    "通知队列",
    rule=is_type(GroupMessageCreateEvent, C2CMessageCreateEvent),
    permission=Permission(is_database_superuser),
    priority=5,
    block=True,
)


@queue_command.handle()
async def handle(
    bot: Bot,
    event: GroupMessageCreateEvent | C2CMessageCreateEvent,
    argument: Message = CommandArg(),
) -> None:
    result = await inspect_queue(event.get_user_id(), argument.extract_plain_text())
    if result:
        for start in range(0, len(result), 1800):
            await bot.send(event, result[start : start + 1800])
