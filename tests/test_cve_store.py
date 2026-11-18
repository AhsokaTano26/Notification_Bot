from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta, tzinfo
from typing import TYPE_CHECKING, Any

import pytest

from src.plugins.cve_intel.models import SOURCES, Fact, Page

if TYPE_CHECKING:
    from pathlib import Path

    from src.plugins.cve_intel.store import Store


FIRST = "CVE-2025-1234"
SECOND = "CVE-2025-5678"


@pytest.fixture
async def inventory(tmp_path: Path) -> Store:
    from src.plugins.cve_intel.store import Store

    store = Store(tmp_path / "inventory" / "cve.sqlite3")
    await store.init()
    return store


def page(ident: str, data: dict[str, Any], **cursor: Any) -> Page:
    return Page([Fact(ident, ident, data)], cursor, complete=True)


async def test_initialization_cutoff_survives_restarts(
    inventory: Store, tmp_path: Path
) -> None:
    from src.plugins.cve_intel.store import Store

    for name in SOURCES[:-1]:
        await inventory.ingest(name, Page([], {}, complete=True))
    assert not await inventory.ready()
    await inventory.ingest(
        "osv", page(FIRST, {"products": ["Sample"], "published": "2025-01-01"})
    )
    reopened = Store(tmp_path / "inventory" / "cve.sqlite3")
    await reopened.init()
    assert await reopened.ready()
    initialized = (await reopened.stats())["initialized_at"]
    assert initialized
    await reopened.ingest("nvd", Page([], {"offset": 42}))
    assert (await reopened.stats())["initialized_at"] == initialized
    assert await reopened.cursor("nvd") == {"offset": 42}
    assert (
        await reopened.run(
            lambda db: db.execute("SELECT count(*) FROM events").fetchone()[0]
        )
        == 0
    )


async def test_atomic_rollback_preserves_source_cursor_and_prior_bulletin(
    inventory: Store,
) -> None:
    await inventory.ingest("cve", page(FIRST, {"products": ["Old"]}, offset=1))
    # Force an actual database failure while persisting the projection.
    await inventory.run(
        lambda db: db.execute(
            "CREATE TRIGGER fail BEFORE UPDATE ON bulletins "
            "BEGIN SELECT RAISE(ABORT, 'disk failure'); END"
        ).close(),
        write=True,
    )
    with pytest.raises(sqlite3.IntegrityError, match="disk failure"):
        await inventory.ingest("cve", page(FIRST, {"products": ["New"]}, offset=2))
    item = await inventory.lookup(FIRST)
    assert item and item.products == ["Old"]
    assert await inventory.cursor("cve") == {"offset": 1}
    assert (await inventory.stats())["sources"]["cve"]["count"] == 1


async def test_replay_and_daily_epss_only_notify_on_meaningful_change(
    inventory: Store,
) -> None:
    for name in SOURCES:
        await inventory.ingest(name, Page([], {}, complete=True))
    advisory = page(FIRST, {"products": ["Sample"], "cvss": 8.4})
    await inventory.ingest("nvd", advisory)
    await inventory.ingest("nvd", advisory)
    for prediction in (0.01, 0.02, 0.95, 0.94):
        await inventory.ingest("epss", page(FIRST, {"epss": prediction}))
    events = await inventory.run(
        lambda db: [
            tuple(row)
            for row in db.execute("SELECT id, previous, score FROM events ORDER BY seq")
        ]
    )
    assert events == [(FIRST, 0, 59), (FIRST, 59, 87)]
    assert [row["source"] for row in await inventory.history(FIRST)].count("nvd") == 1
    assert len(await inventory.history(FIRST)) <= 3  # noqa: PLR2004
    enriched = await inventory.lookup(FIRST.lower())
    assert enriched and enriched.epss == 0.94  # noqa: PLR2004
    await inventory.ingest("cve", page(SECOND, {"products": ["Other"]}))
    assert (await inventory.stats())["total"] == 2  # noqa: PLR2004


async def test_alias_reassignment_drops_stale_evidence_and_preserves_other_keys(
    inventory: Store,
) -> None:
    key = "GHSA-2222"
    await inventory.ingest(
        "osv",
        Page(
            [
                Fact(FIRST, key, {"products": ["A"], "_aliases": [FIRST]}),
                Fact(FIRST, "GHSA-3333", {"products": ["B"], "_aliases": [FIRST]}),
            ],
            {},
        ),
    )
    await inventory.ingest(
        "osv", Page([Fact(SECOND, key, {"products": ["A"], "_aliases": [SECOND]})], {})
    )
    first, second = await asyncio.gather(
        inventory.lookup(FIRST), inventory.lookup(SECOND)
    )
    assert first and first.products == ["B"]
    assert second and second.products == ["A"]
    assert (await inventory.stats())["sources"]["osv"]["count"] == 2  # noqa: PLR2004
    await inventory.ingest("osv", Page([Fact(SECOND, key, {"removed": True})], {}))
    assert await inventory.lookup(SECOND) is None


async def test_snapshot_sweeps_only_at_completion_and_kev_deletion_is_local(
    inventory: Store,
) -> None:
    for ident in (FIRST, SECOND):
        await inventory.ingest(
            "epss", Page([Fact(ident, ident, {"epss": 0.4})], {"snapshot_id": "one"})
        )
    await inventory.ingest("epss", Page([], {"snapshot_id": "one"}, complete=True))
    await inventory.ingest(
        "cve", page(SECOND, {"vendors": ["Example%"], "published": "2025-01-01"})
    )
    await inventory.ingest("kev", page(SECOND, {"kev": True, "kev_date": "2025-02-05"}))
    await inventory.ingest(
        "epss", Page([Fact(FIRST, FIRST, {"epss": 0.4})], {"snapshot_id": "two"})
    )
    partial = await inventory.lookup(SECOND)
    assert partial and partial.epss is not None
    await inventory.ingest("epss", Page([], {"snapshot_id": "two"}, complete=True))
    swept = await inventory.lookup(SECOND)
    assert swept and swept.epss is None and swept.kev
    await inventory.ingest("kev", page(SECOND, {"removed": True}))
    removed = await inventory.lookup(SECOND)
    assert removed and not removed.kev
    assert [b.ident for b in await inventory.today("2025-01-01T00:00:00Z")] == [SECOND]
    assert not await inventory.today("2025-01-02")
    assert not await inventory.search("%")  # LIKE wildcards are literal query text.


async def test_independent_store_instances_serialize_writers(
    inventory: Store, tmp_path: Path
) -> None:
    from src.plugins.cve_intel.store import Store

    second = Store(tmp_path / "inventory" / "cve.sqlite3")
    await asyncio.gather(
        inventory.ingest("cve", page(FIRST, {"products": ["Sample"]})),
        second.ingest("nvd", page(FIRST, {"vendors": ["Example"]})),
    )
    assert [b.ident for b in await inventory.search("example")] == [FIRST]
    item = await inventory.lookup(FIRST)
    assert item and item.products == ["Sample"] and item.vendors == ["Example"]


async def test_workers_starting_on_an_empty_database_share_wal(tmp_path: Path) -> None:
    from src.plugins.cve_intel.store import Store

    stores = [Store(tmp_path / "fresh.sqlite3") for _ in SOURCES]
    await asyncio.gather(*(store.init() for store in stores))
    assert (
        await stores[0].run(lambda db: db.execute("PRAGMA journal_mode").fetchone()[0])
        == "wal"
    )


async def test_history_preserves_advisory_revisions_without_date_only_noise(
    inventory: Store,
) -> None:
    await inventory.ingest(
        "nvd", page(FIRST, {"cvss": 6, "products": ["A"], "modified": "2025-01-01"})
    )
    await inventory.ingest(
        "nvd", page(FIRST, {"cvss": 8, "products": ["A"], "modified": "2025-02-01"})
    )
    await inventory.ingest(
        "nvd", page(FIRST, {"cvss": 8, "products": ["A"], "modified": "2025-03-01"})
    )
    records = await inventory.history(FIRST)
    assert [entry["action"] for entry in records] == ["updated", "added"]
    assert records[0]["changes"] == {"cvss": [6, 8]}
    assert "CVSS" in records[0]["detail"] and "6 → 8" in records[0]["detail"]


async def test_final_source_tombstone_reaches_notification_consumers(
    inventory: Store,
) -> None:
    for source in SOURCES:
        await inventory.ingest(source, Page([], {}, complete=True))
    await inventory.ingest("cve", page(FIRST, {"cvss": 8.0}))
    await inventory.ingest("cve", page(FIRST, {"removed": True}))
    assert await inventory.lookup(FIRST) is None
    event = await inventory.run(
        lambda db: tuple(
            db.execute(
                "SELECT id,previous,score FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        )
    )
    assert event == (FIRST, 56, 0)
    history = await inventory.history(FIRST)
    assert history[0]["changes"] == {"cvss": [8.0, None]}


async def test_repeated_osv_key_in_one_page_honors_latest_aliases(
    inventory: Store,
) -> None:
    await inventory.ingest(
        "osv",
        Page(
            [
                Fact(FIRST, "GHSA-test", {"products": ["Old"], "_aliases": [FIRST]}),
                Fact(SECOND, "GHSA-test", {"products": ["New"], "_aliases": [SECOND]}),
            ],
            {},
        ),
    )
    assert await inventory.lookup(FIRST) is None
    current = await inventory.lookup(SECOND)
    assert current and current.products == ["New"]


async def test_epss_history_keeps_daily_endpoints_until_retention_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import store as module

    observed = datetime(2025, 1, 1, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return observed.astimezone(tz)

    monkeypatch.setattr(module, "datetime", Clock)
    store = module.Store(tmp_path / "short.sqlite3", epss_history_days=2)
    await store.init()
    await store.ingest("nvd", page(FIRST, {"cvss": 4}))
    await store.ingest("epss", page(FIRST, {"epss": 0.1}))
    observed += timedelta(days=1)
    await store.ingest("epss", page(FIRST, {"epss": 0.2}))
    observed += timedelta(hours=1)
    await store.ingest("epss", page(FIRST, {"epss": 0.3}))
    observed += timedelta(days=1)
    await store.ingest("epss", page(FIRST, {"epss": 0.4}))
    records = [
        entry for entry in await store.history(FIRST) if entry["source"] == "epss"
    ]
    assert [entry["at"][:10] for entry in records] == ["2025-01-03", "2025-01-02"]
    assert records[1]["changes"] == {"epss": [0.1, 0.3], "score": [31, 37]}
