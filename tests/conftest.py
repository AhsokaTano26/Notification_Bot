"""Initialize NoneBot once; give every test a fresh temporary SQLite database."""

from __future__ import annotations

from typing import TYPE_CHECKING

import nonebot
import pytest

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    from src.plugins.notification_core.service import Service
    from src.plugins.runtime_config.database import SettingsStore

nonebot.init(
    driver="~fastapi",
    target_group_openid="test-openid",
    target_group_lanunion_openid="test-lanunion-openid",
    general_webhook_group_openid="test-generic-openid",
    kuma_push_url="",
    qq_bots=[{"id": "test-app", "secret": "offline-test-only"}],
)

nonebot.load_plugin("src.plugins.runtime_config")
nonebot.load_plugin("src.plugins.notification_core")


@pytest.fixture(autouse=True)
async def settings_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> SettingsStore:
    """Never read production configuration or write the deployment database."""
    from src.plugins import runtime_config
    from src.plugins.runtime_config.database import SettingsStore

    store = SettingsStore(tmp_path / "settings.sqlite3")
    await store.initialize({"test-admin"})
    await store.set_setting("TARGET_GROUP_OPENID", "test-openid")
    await store.set_setting("TARGET_GROUP_LANUNION_OPENID", "test-lanunion-openid")
    await store.set_setting("GENERAL_WEBHOOK_GROUP_OPENID", "test-generic-openid")
    monkeypatch.setattr(runtime_config, "store", store)
    return store


@pytest.fixture
async def notification_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[Service]:
    """Exercise the real dispatcher and isolate persistent queues between tests."""
    from src.plugins import notification_core
    from src.plugins.notification_core.config import Config
    from src.plugins.notification_core.service import Service

    service = Service(
        Config(notification_db=tmp_path / "notifications.db", notification_wait=0.5)
    )
    monkeypatch.setattr(notification_core, "dispatcher", service)
    await service.start()
    try:
        yield service
    finally:
        await service.stop()
