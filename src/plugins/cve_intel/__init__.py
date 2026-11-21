"""NoneBot entry point for the CVE intelligence plugin."""

from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import TYPE_CHECKING

from nonebot import get_driver, get_plugin_config, logger, on_command, require
from nonebot.adapters.qq import (
    Bot,
    C2CMessageCreateEvent,
    GroupMessageCreateEvent,
    Message,
)
from nonebot.params import CommandArg
from nonebot.plugin import PluginMetadata
from nonebot.rule import is_type

require("src.plugins.runtime_config")
from src.plugins.runtime_config.commands import is_database_superuser

from .commands import command
from .config import Config

__plugin_meta__ = PluginMetadata(
    name="CVE 漏洞情报",
    description="同步官方漏洞情报，查询修复依据，按群订阅预警与日报。",
    usage="/cve help",
    type="application",
    config=Config,
    supported_adapters={"~qq"},
)

if TYPE_CHECKING:
    from .service import Service

QQ_LIMIT = 1900

settings = get_plugin_config(Config)
active_service: Service | None = None
task: asyncio.Task[None] | None = None
driver = get_driver()
matcher = on_command(
    "cve",
    rule=is_type(GroupMessageCreateEvent, C2CMessageCreateEvent),
    priority=6,
    block=True,
)
QQEvent = GroupMessageCreateEvent | C2CMessageCreateEvent


@driver.on_startup
async def start_intel() -> None:
    global active_service, task  # noqa: PLW0603 -- managed by NoneBot lifecycle
    if not settings.cve_enabled or task is not None:
        return
    from .service import Service

    instance = Service(settings)
    await instance.initialize()
    active_service = instance
    task = asyncio.create_task(instance.run(), name="cve-intelligence")


@driver.on_shutdown
async def stop_intel() -> None:
    global task, active_service  # noqa: PLW0603 -- managed by NoneBot lifecycle
    if task is not None:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
    active_service = task = None


@matcher.handle()
async def handle_cve(
    bot: Bot, event: QQEvent, arguments: Message = CommandArg()
) -> None:
    if active_service is None:
        await bot.send(
            event, "CVE 情报尚未启用。在 NoneBot 配置中设置 CVE_ENABLED=true 后重启。"
        )
        return
    text = arguments.extract_plain_text().strip()
    manage = text.lower().split(maxsplit=1)[:1] in (["sub"], ["state"], ["suppress"])
    admin = await is_database_superuser(event) if manage else False
    group = event.group_openid if isinstance(event, GroupMessageCreateEvent) else ""
    try:
        reply = await command(active_service, text, bot.self_id, group, admin=admin)
    except Exception as exc:  # noqa: BLE001 -- local I/O error at command boundary
        logger.warning(f"CVE 查询失败 ({type(exc).__name__})")
        reply = "本地情报库暂时无法读取，请稍后重试。"
    for offset in range(0, len(reply), QQ_LIMIT):
        await bot.send(event, reply[offset : offset + QQ_LIMIT])
