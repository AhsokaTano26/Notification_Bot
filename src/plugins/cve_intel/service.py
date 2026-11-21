"""Manage independent collectors and the single group notification dispatcher."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from http import HTTPStatus
from time import time
from typing import TYPE_CHECKING

import httpx
from filelock import FileLock, Timeout
from nonebot import get_bots, logger
from nonebot.adapters.qq import Bot
from nonebot.adapters.qq.exception import ActionFailed

from .delivery import Job, Notifications
from .enrichment import Enricher
from .feeds import pages
from .models import SOURCES
from .reports import Reporter, notification
from .store import Store

if TYPE_CHECKING:
    from .config import Config

MINUTE = 60
TICK = 10
QQ_LIMIT = 1900


class Service:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = Store(
            config.cve_data_dir / "intel.sqlite3",
            epss_history_days=config.cve_epss_history_days,
        )
        self.queue = Notifications(self.store, config.cve_timezone)
        self.enricher = Enricher(self.store)
        self.reporter = Reporter(
            self.store,
            api_key=config.cve_openai_api_key.get_secret_value(),
            model=config.cve_ai_model,
            advanced_model=config.cve_ai_advanced_model,
            daily_limit=config.cve_ai_daily_limit,
            monthly_limit=config.cve_ai_monthly_limit,
        )

    async def initialize(self) -> None:
        await self.store.init()
        await self.queue.initialize()
        await self.reporter.initialize()
        await self.enricher.initialize()
        await self._assets()
        await self.store.run(
            lambda db: (
                db.execute(
                    """CREATE TABLE IF NOT EXISTS feed_status(source TEXT PRIMARY KEY,
            due REAL NOT NULL, failures INTEGER NOT NULL, error TEXT NOT NULL)"""
                ).rowcount
            ),
            write=True,
        )

    async def _assets(self) -> None:
        from .assets import load_assets

        if not self.config.cve_asset_file:
            await self.store.set_assets([])
            return
        if self.config.cve_asset_file:
            try:
                assets = await asyncio.to_thread(
                    load_assets, self.config.cve_asset_file
                )
                await self.store.set_assets(assets)
            except (OSError, ValueError, TypeError) as exc:
                # Invalid/deleted inventory must invalidate stale asset assertions.
                await self.store.set_assets([])
                logger.warning(
                    f"CVE 资产上下文无法读取，已恢复未知状态 ({type(exc).__name__})"
                )

    async def _feed(self, source: str, client: httpx.AsyncClient) -> None:
        interval = max(
            self.config.cve_poll_minutes * MINUTE,
            {"nvd": 7200, "epss": 21600}.get(source, 0),
        )
        while True:
            state = await self.store.run(
                lambda db: db.execute(
                    "SELECT due,failures FROM feed_status WHERE source=?", (source,)
                ).fetchone()
            )
            if state:
                await asyncio.sleep(max(0, state["due"] - time()))
            failures, error, delay = 0, "", interval
            cursor: dict = {}
            try:
                cursor = await self.store.cursor(source)
                async for page in pages(
                    source,
                    cursor,
                    client,
                    self.config.cve_data_dir / "cache",
                    self.config.cve_nvd_api_key.get_secret_value() or None,
                ):
                    await self.store.ingest(source, page)
                    cursor = page.cursor
                logger.info(f"CVE {source} 同步完成")
            except Exception as exc:  # noqa: BLE001 -- keep other sources online
                failures = (state["failures"] if state else 0) + 1
                error = type(exc).__name__
                delay = min(3600, 30 * 2 ** min(7, failures - 1))
                logger.opt(exception=True).warning(
                    f"CVE {source} 同步中断 ({error}: {exc})，"
                    f"{delay} 秒后从游标恢复；cursor={cursor!r}"
                )
            await self._save_status(source, delay, failures, error)

    async def _save_status(
        self, source: str, delay: float, failures: int, error: str
    ) -> None:
        values = (source, time() + delay, failures, error)
        await self.store.run(
            lambda db: (
                db.execute(
                    "INSERT OR REPLACE INTO feed_status VALUES(?,?,?,?)", values
                ).rowcount
            ),
            write=True,
        )

    async def feed_errors(self) -> dict[str, str]:
        return await self.store.run(
            lambda db: dict(
                db.execute("SELECT source,error FROM feed_status WHERE failures>0")
            )
        )

    async def _deliver(self, bot: Bot, job: Job) -> None:
        body = job.body
        if job.ident:
            bulletin = await self.store.lookup(job.ident)
            body = notification(bulletin) if bulletin else ""
        if not body or not await self.queue.eligible(bot.self_id, job):
            await self.queue.finish(job, "cancelled", datetime.now(UTC))
            return
        await self.queue.sending(job)
        try:
            async with asyncio.timeout(30):
                await bot.send_to_group(group_openid=job.group, message=body)
        except ActionFailed as exc:
            # A rate-limit rejection is safe to retry. A 5xx may follow acceptance.
            state = "failed"
            delay = 0
            if exc.status_code == HTTPStatus.TOO_MANY_REQUESTS:
                state = "retry"
                wait = exc.response.headers.get("Retry-After", "")
                delay = max(30 * 2**job.tries, int(wait) if wait.isdecimal() else 0)
            elif exc.status_code >= HTTPStatus.INTERNAL_SERVER_ERROR:
                state = "unknown"
            logger.warning(f"CVE 群投递 HTTP {exc.status_code}，队列状态 {state}")
            await self.queue.finish(job, state, datetime.now(UTC), delay=delay)
        except Exception as exc:  # noqa: BLE001 -- ambiguous transport result
            logger.warning(f"CVE 群投递结果待核对 ({type(exc).__name__})")
            await self.queue.finish(job, "unknown", datetime.now(UTC))
        else:
            await self.queue.finish(job, "sent", datetime.now(UTC))
        logger.info(
            "cve.delivery "
            + json.dumps(
                {"id": job.ident, "job": job.row_id, "tries": job.tries},
                ensure_ascii=False,
            )
        )

    async def _dispatch(self) -> None:
        while True:
            await self._assets()
            await self.queue.schedule(datetime.now(UTC))
            busy = False
            for bot in tuple(get_bots().values()):
                if not isinstance(bot, Bot):
                    continue
                if job := await self.queue.next_job(bot.self_id, datetime.now(UTC)):
                    busy = True
                    await self._deliver(bot, job)
            await asyncio.sleep(1 if busy else TICK)

    async def _optimize(self) -> None:
        try:
            await self.store.optimize()
        except Exception:  # noqa: BLE001 -- optional indexes must not stop collection
            logger.opt(exception=True).warning(
                "CVE 后台索引构建中断，将在调度器下次启动时从检查点恢复"
            )

    async def run(self) -> None:
        """An OS lock elects a single collector and sender across local workers."""
        lock = FileLock(self.config.cve_data_dir / "scheduler.lock")
        while True:
            try:
                lock.acquire(timeout=0)
            except Timeout:
                await asyncio.sleep(TICK)
                continue
            try:
                await self.queue.recover()
                async with (
                    httpx.AsyncClient(
                        timeout=httpx.Timeout(60, connect=15),
                        headers={"User-Agent": "NoneBot-CVE-Intel/0.1"},
                    ) as client,
                    asyncio.TaskGroup() as workers,
                ):
                    workers.create_task(self._optimize(), name="cve-index")
                    workers.create_task(self.enricher.run(client), name="cve-vendor")
                    for source in SOURCES:
                        workers.create_task(
                            self._feed(source, client), name=f"cve-{source}"
                        )
                    workers.create_task(self._dispatch(), name="cve-qq")
            except Exception as exc:  # noqa: BLE001 -- restart after local I/O faults
                logger.error(f"CVE 调度器中断 ({type(exc).__name__})，稍后恢复")
            finally:
                lock.release()
            await asyncio.sleep(TICK)
