"""Old evidence projections are rebuilt without replaying historical emergencies."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from src.plugins.cve_intel.delivery import Notifications
from src.plugins.cve_intel.models import SOURCES, Fact, Page
from src.plugins.cve_intel.store import _SCHEMA, Store

if TYPE_CHECKING:
    from pathlib import Path

CVE = "CVE-2018-12345"


async def test_legacy_rebuild_preserves_cursors_until_explicit_policy_migration(
    tmp_path: Path,
) -> None:
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as db:
        db.executescript(_SCHEMA)
        db.executemany(
            "INSERT INTO sources(source,cursor,ready) VALUES(?,'{\"offset\":42}',1)",
            [(s,) for s in SOURCES],
        )
        db.execute("INSERT INTO meta VALUES('initialized_at','2026-11-01')")
        db.execute(
            "INSERT INTO bulletins VALUES(?,85,'2018-01-01','old','[]','[]',0,"
            "'2018-01-01','2018-01-01','old')",
            (CVE,),
        )
        db.execute(
            "INSERT INTO facts VALUES(?,'nvd',?,?,'')",
            (CVE, CVE, json.dumps({"cvss": 9.8, "published": "2018-01-01"})),
        )
    store = Store(path)
    await store.init()
    assert not await store.ready()
    assert (await store.cursor("epss")) == {"offset": 42}
    assert await store.cursor("cve") == {}
    queue = Notifications(store, "Asia/Shanghai")
    await queue.initialize()
    await queue.configure("bot", "group", "on", "")
    now = datetime.now(UTC)
    await queue.schedule(now)
    assert await queue.next_job("bot", now) is None
    await store.ingest(
        "nvd",
        Page(
            [Fact(CVE, CVE, {"cvss": 9.8, "published": "2018-01-01"})],
            {},
            complete=True,
        ),
    )
    for source in ("cve", "osv"):
        await store.ingest(source, Page([], {}, complete=True))
    assert await store.ready()
    assert (
        await store.run(
            lambda db: db.execute("SELECT count(*) FROM events").fetchone()[0]
        )
        == 0
    )
    item = await store.lookup(CVE)
    assert item and not item.urgent
    await queue.schedule(now)
    welcome = await queue.next_job("bot", now)
    assert welcome and not welcome.ident and CVE not in welcome.body


async def test_existing_subscribers_receive_new_kev_during_rebuild(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "intel.db")
    await store.init()
    for source in SOURCES:
        await store.ingest(source, Page([], {}, complete=True))
    queue = Notifications(store, "Asia/Shanghai")
    await queue.initialize()
    await queue.configure("bot", "group", "on", "")
    now = datetime.now(UTC)
    await queue.schedule(now)
    welcome = await queue.next_job("bot", now)
    assert welcome
    await queue.finish(welcome, "sent", now)
    await store.run(
        lambda db: db.execute(
            'INSERT INTO meta VALUES(\'policy_rebuild\',\'["cve","osv","nvd"]\')'
        ).close(),
        write=True,
    )
    await store.ingest(
        "kev", Page([Fact(CVE, CVE, {"kev": True, "kev_date": now.isoformat()})], {})
    )
    await queue.schedule(now)
    alert = await queue.next_job("bot", now)
    assert alert and alert.ident == CVE
