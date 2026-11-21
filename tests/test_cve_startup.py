"""A legacy exact-count migration must not stall other workers' startup."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from functools import partial
from typing import TYPE_CHECKING

import pytest

from src.plugins.cve_intel.config import Config
from src.plugins.cve_intel.models import Fact, Page
from src.plugins.cve_intel.service import Service
from src.plugins.cve_intel.store import Store
from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.store import Admission

if TYPE_CHECKING:
    from pathlib import Path

    from src.plugins.notification_core.service import Service as NotificationService


async def test_legacy_count_allows_worker_start_and_ordinary_admission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    notification_service: NotificationService,
) -> None:
    path = tmp_path / "intel.sqlite3"
    legacy = Store(path)
    await legacy.init()
    await legacy.ingest(
        "cve", Page([Fact(x, x, {"title": x}) for x in ("old-a", "old-b")], {})
    )
    await legacy.run(
        lambda db: db.execute("DELETE FROM meta WHERE key='bulletin_total'").close(),
        write=True,
    )

    service = Service(Config(cve_data_dir=tmp_path))
    entered, release = threading.Event(), threading.Event()
    calls: list[str] = []
    initializing = True
    connect = service.store._connect

    def observe_count() -> sqlite3.Connection:
        db = connect()

        def authorize(
            action: int, _: str | None, name: str | None, *_args: object
        ) -> int:
            if action == sqlite3.SQLITE_FUNCTION and name == "count":
                if initializing:
                    return sqlite3.SQLITE_DENY
                calls.append(name)
                entered.set()
                if not release.wait(8):
                    return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(authorize)
        return db

    monkeypatch.setattr(service.store, "_connect", observe_count)
    await service.initialize()
    initializing = False
    # Seed from a snapshot whose initial delta is already nonzero.
    await legacy.ingest("cve", Page([Fact("prior", "prior", {"title": "prior"})], {}))
    building = asyncio.create_task(service.store.stats())
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        async with asyncio.timeout(3):
            second = Service(Config(cve_data_dir=tmp_path))
            await second.initialize()
            await second.store.ingest(
                "cve", Page([Fact("old-a", "old-a", {"removed": True})], {})
            )
            await second.store.ingest(
                "cve",
                Page([Fact(x, x, {"title": x}) for x in ("new-a", "new-b")], {}),
            )
            receipt = await notification_service.submit(
                Admission(
                    (Notification("generic", "Status", "ok", "🔵", body="ok"),),
                    "GENERAL_WEBHOOK_GROUP_OPENID",
                    "offline",
                    ("test-generic-openid",),
                )
            )
            assert receipt.status == "pending"
            monkeypatch.setattr(second.store, "_connect", observe_count)
            competing = asyncio.create_task(second.store.stats())
            await asyncio.sleep(0)
            assert not building.done()
    finally:
        release.set()
    first, other = await asyncio.gather(building, competing)
    assert first["total"] == other["total"] == len(("prior", "old-b", "new-a", "new-b"))
    assert first["sources"]["cve"]["count"] == first["total"]
    assert (await Store(path).stats())["total"] == first["total"]
    assert calls == ["count"]


async def test_failed_count_publication_can_retry_and_racing_publications_apply_once(
    tmp_path: Path,
) -> None:
    from src.plugins.cve_intel.store import _count_baseline, _publish_count

    path = tmp_path / "retry.sqlite3"
    first, second = Store(path), Store(path)
    await first.init()
    await first.ingest("cve", Page([Fact("original", "original", {"title": "A"})], {}))
    await first.run(
        lambda db: db.execute("DELETE FROM meta WHERE key='bulletin_total'").close(),
        write=True,
    )
    await second.init()
    await second.run(
        lambda db: db.execute(
            "CREATE TRIGGER stop_seed BEFORE DELETE ON meta "
            "WHEN OLD.key='bulletin_count_pending' "
            "BEGIN SELECT RAISE(ABORT,'seed interrupted'); END"
        ).close(),
        write=True,
    )
    with pytest.raises(sqlite3.IntegrityError, match="seed interrupted"):
        await first.stats()
    baseline_a = await first.run(_count_baseline)
    assert baseline_a == 1

    def rollback_delete(db: sqlite3.Connection) -> None:
        db.execute("DELETE FROM bulletins WHERE id='original'")
        message = "rollback pending delta"
        raise RuntimeError(message)

    with pytest.raises(RuntimeError, match="rollback pending delta"):
        await second.run(rollback_delete, write=True)
    await first.ingest("cve", Page([Fact("added", "added", {"title": "B"})], {}))
    baseline_b = await second.run(_count_baseline)
    assert baseline_b == 1
    await first.run(lambda db: db.execute("DROP TRIGGER stop_seed").close(), write=True)
    # Even stale results from two independent snapshots can only publish once.
    await asyncio.gather(
        first.run(partial(_publish_count, baseline=baseline_a), write=True),
        second.run(partial(_publish_count, baseline=baseline_b), write=True),
    )
    assert (await first.stats())["total"] == len(("original", "added"))
