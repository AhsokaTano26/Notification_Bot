"""One elected dispatcher per SQLite file; SQLite holds the durable backlog."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from contextlib import suppress
from typing import TYPE_CHECKING

from filelock import FileLock, Timeout
from nonebot import logger

from . import transport
from .store import QueueFullError, Receipt, Store, busy

if TYPE_CHECKING:
    from .config import Config
    from .store import Admission, Job

POLL = 0.5
DISCONNECTED_DELAY = 1.0
MAINTENANCE_PERIOD = 2.0


async def eligible(route: str, group: str) -> bool:
    from src.plugins import runtime_config

    if route.startswith("cf/"):
        groups = await runtime_config.store.cloudflare_route_groups(route[3:])
    else:
        groups = (await runtime_config.store.get_setting(route)).split(",")
    return group in groups


class Service:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = Store(config)
        self._lock = FileLock(str(self.store.path) + ".sender.lock", thread_local=False)
        self._runner: asyncio.Task[None] | None = None
        self._wake = asyncio.Event()
        self._closing = False
        self._ready = False
        self._writes = asyncio.Semaphore(8)
        self._waiters = asyncio.Semaphore(32)
        self._offline: set[str] = set()
        self._maintenance = 0.0

    def wake(self) -> None:
        self._wake.set()

    async def start(self) -> None:
        if self._runner is None:
            self._closing = False
            try:
                await asyncio.to_thread(self.store.initialize)
            except sqlite3.OperationalError as exc:
                if not busy(exc):
                    raise
                logger.warning(
                    "Notification queue initialization delayed by database contention"
                )
                self._runner = asyncio.create_task(self._retry_start())
            else:
                self._ready = True
                self._runner = asyncio.create_task(self._run())

    async def _retry_start(self) -> None:
        while not self._closing:
            await self._pause()
            if self._closing:
                return
            try:
                await asyncio.to_thread(self.store.initialize)
            except sqlite3.OperationalError as exc:
                if not busy(exc):
                    raise
            else:
                self._ready = True
                await self._run()
                return

    async def stop(self) -> None:
        if self._runner is not None:
            self._closing = True
            self.wake()
            await self._runner
            self._runner = None
            self._ready = False

    async def submit(self, req: Admission) -> Receipt:
        if (
            not self._ready
            or self._runner is None
            or self._runner.done()
            or self._closing
            or self._writes.locked()
        ):
            raise QueueFullError
        async with self._writes:
            ident = await asyncio.to_thread(self.store.admit, req)
        self.wake()
        result = await self._receipt(ident)
        if not self.config.notification_wait or self._waiters.locked():
            return result
        deadline = time.monotonic() + self.config.notification_wait
        async with self._waiters:
            while (
                result.status == "pending"
                and (remaining := deadline - time.monotonic()) > 0
            ):
                await asyncio.sleep(min(0.05, remaining))
                result = await self._receipt(ident)
        return result

    async def _receipt(self, ident: str) -> Receipt:
        try:
            return await asyncio.to_thread(self.store.receipt, ident)
        except (OSError, sqlite3.Error):
            logger.exception("Failed to read a committed ordinary notification receipt")
            return Receipt(ident, {}, "pending")

    async def _send(self, job: Job) -> None:
        if not await eligible(job.route, job.grp):
            await asyncio.to_thread(self.store.defer, job, revoked=True)
            return
        bot = transport.get_bot(job.bot)
        if bot is None:
            self._offline.add(job.bot)
            await asyncio.to_thread(self.store.defer, job, delay=DISCONNECTED_DELAY)
            return
        if await asyncio.to_thread(self.store.begin, job):
            outcome = await transport.transmit(
                bot, job, self.config.notification_timeout
            )
            await asyncio.to_thread(self.store.finish, job, outcome)

    async def _pause(self) -> None:
        with suppress(TimeoutError):
            await asyncio.wait_for(self._wake.wait(), timeout=POLL)

    async def _dispatch(self) -> None:
        active: set[asyncio.Task[None]] = set()
        try:
            while not self._closing:
                self._wake.clear()
                for task in tuple(active):
                    if task.done():
                        active.remove(task)
                        self._report_task(task)
                if time.monotonic() >= self._maintenance:
                    await asyncio.to_thread(self.store.maintain)
                    self._maintenance = time.monotonic() + MAINTENANCE_PERIOD
                # The application's websocket can live in a different local worker.
                # Drain current sends before relinquishing the process election.
                if self._offline:
                    return
                slots = self.config.notification_concurrency - len(active)
                if slots:
                    jobs = await asyncio.to_thread(
                        self.store.claim,
                        slots,
                        None,
                        self.config.notification_timeout + 10,
                    )
                    for job in jobs:
                        task = asyncio.create_task(self._send(job))
                        task.add_done_callback(lambda _: self.wake())
                        active.add(task)
                await self._pause()
        finally:
            if active:
                await asyncio.gather(*active, return_exceptions=True)
                for task in active:
                    self._report_task(task)

    @staticmethod
    def _report_task(task: asyncio.Task[None]) -> None:
        if not task.cancelled() and (error := task.exception()) is not None:
            logger.opt(exception=error).error(
                "Notification worker failed; lease recovery scheduled"
            )

    async def _run(self) -> None:
        while not self._closing:
            try:
                self._lock.acquire(timeout=0)
            except Timeout:
                self._wake.clear()
                await self._pause()
                continue
            try:
                await self._dispatch()
            except (sqlite3.Error, OSError):
                logger.exception("Ordinary notification dispatcher storage failure")
                await self._pause()
            finally:
                self._lock.release()
            if self._offline and not self._closing:
                await asyncio.sleep(DISCONNECTED_DELAY)
                self._offline.clear()
