"""Drive plugin startup and QQ events with five offline sources."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

import nonebot
from nonebot.adapters.qq import Adapter, Bot, GroupMessageCreateEvent
from nonebot.adapters.qq.config import BotInfo
from nonebot.message import handle_event

from src.plugins import cve_intel as plugin
from src.plugins.cve_intel import service as runtime_module
from src.plugins.cve_intel.config import Config
from src.plugins.cve_intel.models import SOURCES, Fact, Page

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    import httpx
    import pytest

    from src.plugins.runtime_config.database import SettingsStore

IDENT = "CVE-2026-12345"


def group_event(
    content: str, role: str, user: str = "ordinary"
) -> GroupMessageCreateEvent:
    return GroupMessageCreateEvent.model_validate(
        {
            "id": "incoming",
            "content": content,
            "timestamp": datetime.now(UTC).isoformat(),
            "group_id": "internal",
            "group_openid": "our-group",
            "author": {
                "id": "account",
                "member_openid": user,
                "member_role": role,
                "bot": False,
            },
        }
    )


async def exercise_subscription_permissions(
    bot: Bot, messages: list[tuple[str, str]], settings_store: SettingsStore
) -> None:
    for role in ("owner", "admin", "member"):
        await handle_event(bot, group_event("/cve sub on", role))
        assert messages[-1][1] == "仅机器人超级管理员可管理本群订阅。"
    await settings_store.add_superuser("delegated")
    await handle_event(bot, group_event("/help", "member", "delegated"))
    assert "/cve help" in messages[-1][1]
    await handle_event(bot, group_event("/cve sub on", "member", "delegated"))
    assert "已订阅" in messages[-1][1]
    await settings_store.remove_superuser("delegated")
    await handle_event(bot, group_event("/cve sub off", "owner", "delegated"))
    assert messages[-1][1] == "仅机器人超级管理员可管理本群订阅。"


async def test_startup_dispatch_and_shutdown(  # noqa: PLR0915 -- integrated lifecycle
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings_store: SettingsStore
) -> None:
    start_import = asyncio.Event()
    delivered = asyncio.Event()
    messages: list[tuple[str, str]] = []
    completed: set[str] = set()
    settings = Config(cve_enabled=True, cve_data_dir=tmp_path)

    async def feed(
        source: str,
        _cursor: dict,
        _client: httpx.AsyncClient,
        _directory: Path,
        _key: str | None,
    ) -> AsyncIterator[Page]:
        await start_import.wait()
        facts = []
        if source == "cve":
            facts = [
                Fact(
                    IDENT,
                    IDENT,
                    {
                        "cvss": 9.2,
                        "products": ["Widget"],
                        "published": datetime.now(UTC).isoformat(),
                    },
                )
            ]
        elif source == "kev":
            facts = [
                Fact(
                    IDENT,
                    IDENT,
                    {"kev": True, "kev_date": datetime.now(UTC).isoformat()},
                )
            ]
        yield Page(facts, {"done": True}, complete=True)
        completed.add(source)

    adapter = Mock(spec=Adapter)
    adapter.config = nonebot.get_driver().config
    adapter.get_name.return_value = "QQ"

    async def api(_bot: Bot, _api: str, **data: Any) -> Any:
        body = data.get("content", "")
        messages.append((data.get("group_openid", ""), body))
        if "近 7 天重大漏洞摘要" in body:
            delivered.set()
        return None

    adapter._call_api = api
    bot = Bot(adapter, "life-test", BotInfo(id="life-test", secret="local-only"))
    monkeypatch.setattr(plugin, "settings", settings)
    monkeypatch.setattr(runtime_module, "TICK", 0.02)
    monkeypatch.setattr(runtime_module, "pages", feed)
    accounts: dict[str, Bot] = {}
    waiting_for_bot = asyncio.Event()

    def connected_accounts() -> dict[str, Bot]:
        if not accounts and completed == set(SOURCES):
            waiting_for_bot.set()
        return accounts

    monkeypatch.setattr(runtime_module, "get_bots", connected_accounts)
    await plugin.start_intel()
    try:
        assert isinstance(plugin.active_service, runtime_module.Service)
        await exercise_subscription_permissions(bot, messages, settings_store)
        start_import.set()
        await asyncio.wait_for(waiting_for_bot.wait(), timeout=5)
        assert not delivered.is_set()
        accounts[bot.self_id] = bot
        await asyncio.wait_for(delivered.wait(), timeout=5)
        assert completed == set(SOURCES)
        assert messages[-1][0] == "our-group" and IDENT in messages[-1][1]
        await handle_event(bot, group_event(f"/cve {IDENT}", "member"))
        assert IDENT in messages[-1][1] and "www.cve.org" in messages[-1][1]
        for task in asyncio.all_tasks():
            if task.get_name().startswith("cve-"):
                assert not task.done()
    finally:
        await plugin.stop_intel()
    assert plugin.task is None
