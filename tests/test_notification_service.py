"""The simulated QQ boundary distinguishes definite rejections from uncertainty."""

# ruff: noqa: PLR2004, ASYNC110 -- observe durable state across worker lifecycles
from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest
from nonebot.adapters.qq.exception import ActionFailed
from nonebot.adapters.qq.models import PostGroupMessagesReturn
from nonebot.drivers import Response

from src.plugins.notification_core import transport
from src.plugins.notification_core.config import Config
from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.service import Service
from src.plugins.notification_core.store import Admission

if TYPE_CHECKING:
    from pathlib import Path

ROUTE = "GENERAL_WEBHOOK_GROUP_OPENID"


class Bot:
    def __init__(self, errors: list[Exception]) -> None:
        self.errors = errors
        self.calls: list[Any] = []

    async def send_to_group(
        self, group_openid: str, message: Any
    ) -> PostGroupMessagesReturn:
        assert group_openid == "test-generic-openid"
        self.calls.append(message)
        if self.errors:
            raise self.errors.pop(0)
        return PostGroupMessagesReturn.model_validate({"id": "qq-confirmed"})


def admission() -> Admission:
    return Admission(
        (Notification("generic", "Build", "ok", "🔵", body="yes"),),
        ROUTE,
        "bot",
        ("test-generic-openid",),
    )


@pytest.mark.parametrize(
    ("error", "state", "calls"),
    [
        (TimeoutError(), "unknown", 1),
        (
            ActionFailed(
                Response(403, content='{"code":40034090,"message":"no permission"}')
            ),
            "sent",
            2,
        ),
        (
            ActionFailed(
                Response(503, content='{"code":40034090,"message":"no permission"}')
            ),
            "unknown",
            1,
        ),
        (
            ActionFailed(Response(400, content='{"message":{"malformed":true}}')),
            "failed",
            1,
        ),
        (RuntimeError("adapter failed"), "unknown", 1),
        (ActionFailed(Response(403)), "failed", 1),
        (
            ActionFailed(
                Response(400, content='{"message":"invalid markdown format"}')
            ),
            "sent",
            2,
        ),
        (ActionFailed(Response(429)), "sent", 2),
    ],
)
async def test_transport_outcomes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    state: str,
    calls: int,
) -> None:
    bot = Bot([error])
    monkeypatch.setattr(transport, "get_bot", lambda _: bot)
    service = Service(Config(notification_db=tmp_path / "q", notification_wait=3))
    await service.start()
    try:
        result = await service.submit(admission())
        assert result.status == state
        assert len(bot.calls) == calls
        if (
            isinstance(error, ActionFailed)
            and error.status_code in {400, 403}
            and calls == 2
        ):
            assert isinstance(bot.calls[-1], str)
    finally:
        await service.stop()


async def test_election_disconnect_reconnect_and_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.plugins import runtime_config

    bot = Bot([])
    connected = False
    monkeypatch.setattr(transport, "get_bot", lambda _: bot if connected else None)
    cfg = Config(notification_db=tmp_path / "q", notification_wait=0)
    first, second = Service(cfg), Service(cfg)
    await first.start()
    await second.start()
    try:
        missing = await second.submit(admission())
        assert missing.status == "pending"
        connected = True
        await runtime_config.store.set_setting(ROUTE, "new")
        first.wake()
        async with asyncio.timeout(3):
            while first.store.receipt(missing.id).status == "pending":
                await asyncio.sleep(0.02)
        assert first.store.receipt(missing.id).status == "cancelled"
        await runtime_config.store.set_setting(ROUTE, "test-generic-openid")
        await first.stop()
        item = await second.submit(admission())
        async with asyncio.timeout(4):
            while second.store.receipt(item.id).status != "sent":
                await asyncio.sleep(0.02)
        assert len(bot.calls) == 1
    finally:
        await first.stop()
        await second.stop()


async def test_stop_waits_for_active_send(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    class Paused:
        async def send_to_group(
            self, group_openid: str, message: Any
        ) -> PostGroupMessagesReturn:
            assert group_openid and message
            entered.set()
            await release.wait()
            return PostGroupMessagesReturn.model_validate({"id": "qq-confirmed"})

    monkeypatch.setattr(transport, "get_bot", lambda _: Paused())
    service = Service(Config(notification_db=tmp_path / "q", notification_wait=0))
    await service.start()
    result = await service.submit(admission())
    await asyncio.wait_for(entered.wait(), 2)
    shutdown = asyncio.create_task(service.stop())
    await asyncio.sleep(0)
    assert not shutdown.done()
    release.set()
    await asyncio.wait_for(shutdown, 2)
    assert service.store.receipt(result.id).status == "sent"


async def test_disconnected_leader_yields_to_connected_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextvars import ContextVar

    worker = ContextVar("worker", default="offline")
    bot = Bot([])
    monkeypatch.setattr(
        transport, "get_bot", lambda _: bot if worker.get() == "online" else None
    )
    config = Config(notification_db=tmp_path / "q", notification_wait=0)
    first, second = Service(config), Service(config)
    await first.start()
    try:
        receipt = await first.submit(admission())
        async with asyncio.timeout(2):
            while not first._offline:
                await asyncio.sleep(0.02)
        worker.set("online")
        await second.start()
        async with asyncio.timeout(3):
            while second.store.receipt(receipt.id).status != "sent":
                await asyncio.sleep(0.02)
        assert len(bot.calls) == 1
    finally:
        await first.stop()
        await second.stop()


@pytest.mark.parametrize("header_kind", ["seconds", "date", "oversized"])
async def test_rate_limit_header_persists_due_after_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_kind: str,
) -> None:
    import time
    from datetime import datetime, timezone
    from email.utils import format_datetime

    start = time.time()
    values = {
        "seconds": "120",
        "date": format_datetime(
            datetime.fromtimestamp(start + 120, timezone.utc), usegmt=True
        ),
        "oversized": "9" * 1000,
    }
    error = ActionFailed(Response(429, headers={"Retry-After": values[header_kind]}))
    bot = Bot([error])
    monkeypatch.setattr(transport, "get_bot", lambda _: bot)
    config = Config(notification_db=tmp_path / "q", notification_wait=0.15)
    service = Service(config)
    await service.start()
    try:
        receipt = await service.submit(admission())
        assert receipt.status == "pending"
    finally:
        await service.stop()
    restarted = Service(config).store
    assert restarted.claim(1, start + 110, 10) == []
    if header_kind == "oversized":
        restarted.maintain(start + config.notification_ttl + 1)
        assert restarted.receipt(receipt.id).status == "expired"
    else:
        assert len(restarted.claim(1, start + 125, 10)) == 1


async def test_eight_cold_workers_can_submit_after_wal_contention(
    tmp_path: Path,
) -> None:
    import sqlite3
    from contextlib import closing

    config = Config(notification_db=tmp_path / "q", notification_wait=0)
    services = [Service(config) for _ in range(8)]
    # An existing reader prevents simultaneous first WAL transitions.
    try:
        with closing(sqlite3.connect(config.notification_db)) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT * FROM sqlite_schema").fetchall()
            start = asyncio.gather(
                *(s.start() for s in services), return_exceptions=True
            )
            await asyncio.sleep(0.12)
            reader.rollback()
        assert await start == [None] * 8
        receipts = await asyncio.gather(*(s.submit(admission()) for s in services))
        assert len({r.id for r in receipts}) == 8
    finally:
        await asyncio.gather(*(s.stop() for s in services))


async def test_sqlite_writer_delay_cannot_start_expired_qq_send(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sqlite3
    from contextlib import closing

    config = Config(
        notification_db=tmp_path / "q", notification_ttl=1, notification_wait=0
    )
    service = Service(config)
    bot = Bot([])
    blocked = asyncio.Event()
    await service.start()
    try:
        with closing(sqlite3.connect(config.notification_db)) as writer:

            def connected(_: str) -> Bot:
                if not blocked.is_set():
                    writer.execute("BEGIN IMMEDIATE")
                    blocked.set()
                return bot

            monkeypatch.setattr(transport, "get_bot", connected)
            receipt = await service.submit(admission())
            await asyncio.wait_for(blocked.wait(), 2)
            await asyncio.sleep(1.15)
            writer.commit()
        async with asyncio.timeout(4):
            while service.store.receipt(receipt.id).status == "pending":
                await asyncio.sleep(0.02)
        assert bot.calls == []
        assert service.store.receipt(receipt.id).status == "expired"
    finally:
        await service.stop()
