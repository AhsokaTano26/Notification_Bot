"""Identity graph and durable suppression regressions."""

# ruff: noqa: PLR2004 -- independent event count assertions

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from src.plugins.cve_intel.delivery import Notifications
from src.plugins.cve_intel.feed_records import osv_facts
from src.plugins.cve_intel.models import SOURCES, Fact, Page
from src.plugins.cve_intel.store import Store

if TYPE_CHECKING:
    from pathlib import Path

CVE = "CVE-2099-12345"
OTHER = "CVE-2099-12346"
NOW = datetime.now(UTC)


async def setup_store(path: Path) -> tuple[Store, Notifications]:
    store = Store(path)
    await store.init()
    queue = Notifications(store, "Asia/Shanghai")
    await queue.initialize()
    for source in SOURCES:
        await store.ingest(source, Page([], {}, complete=True))
    await queue.configure("bot", "group", "on", "")
    await queue.schedule(NOW)
    job = await queue.next_job("bot", NOW)
    assert job
    await queue.finish(job, "sent", NOW)
    return store, queue


async def test_related_product_advisories_share_one_event(tmp_path: Path) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    for name in ("DISTRO-A", "DISTRO-B"):
        await store.ingest(
            "osv",
            Page(
                osv_facts(
                    {
                        "id": name,
                        "related": [CVE],
                        "published": NOW.isoformat(),
                        "severity": [
                            {
                                "type": "CVSS_V3",
                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        ],
                    }
                ),
                {},
            ),
        )
    assert (await store.stats())["total"] == 1
    alias = await store.lookup("DISTRO-A")
    assert alias and alias.ident == CVE
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None
    daily_time = (NOW + timedelta(days=1)).replace(
        hour=10, minute=0, second=0, microsecond=0
    )  # 18:00 Asia/Shanghai, independent of when the suite runs.
    await queue.schedule(daily_time)
    job = await queue.next_job("bot", daily_time)
    assert job and sum(line.startswith(CVE) for line in job.body.splitlines()) == 1


async def test_late_transitive_alias_moves_evidence_and_resolves_lookup(
    tmp_path: Path,
) -> None:
    store, _ = await setup_store(tmp_path / "intel.db")
    await store.ingest(
        "osv",
        Page(
            osv_facts(
                {
                    "id": "PYSEC-chain",
                    "aliases": ["GHSA-chain"],
                    "affected": [{"package": {"name": "demo"}}],
                }
            ),
            {},
        ),
    )
    await store.ingest(
        "osv", Page(osv_facts({"id": "GHSA-chain", "aliases": [CVE]}), {})
    )
    item = await store.lookup(CVE)
    assert item and item.products == ["demo"]
    alias = await store.lookup("PYSEC-chain")
    assert alias and alias.ident == CVE
    assert (await store.stats())["total"] == 1


async def test_related_does_not_merge_two_independent_cves(tmp_path: Path) -> None:
    store, _ = await setup_store(tmp_path / "intel.db")
    await store.ingest(
        "cve", Page([Fact(i, i, {"products": [i]}) for i in (CVE, OTHER)], {})
    )
    await store.ingest(
        "osv", Page(osv_facts({"id": "MULTI-ADVISORY", "related": [CVE, OTHER]}), {})
    )
    assert (await store.stats())["total"] == 2
    first, second = await store.lookup(CVE), await store.lookup(OTHER)
    assert first and second and first.ident != second.ident
    assert await store.lookup("MULTI-ADVISORY") is None  # Ambiguous, never guess.


async def test_restart_and_new_product_cannot_repeat_emergency(tmp_path: Path) -> None:
    path = tmp_path / "intel.db"
    store, queue = await setup_store(path)
    await store.ingest(
        "kev", Page([Fact(CVE, CVE, {"kev": True, "kev_date": NOW.isoformat()})], {})
    )
    await queue.schedule(NOW)
    job = await queue.next_job("bot", NOW)
    assert job and job.ident == CVE
    await queue.finish(job, "sent", NOW)
    reopened = Store(path)
    await reopened.init()
    queue = Notifications(reopened, "Asia/Shanghai")
    await queue.initialize()
    for key in ("DISTRO-A", "DISTRO-B", "DISTRO-A"):
        await reopened.ingest(
            "osv",
            Page(
                osv_facts({"id": key, "upstream": [CVE], "published": NOW.isoformat()}),
                {},
            ),
        )
        await queue.schedule(NOW)
        assert await queue.next_job("bot", NOW) is None
    assert (await reopened.stats())["total"] == 1


async def test_cve_key_can_supply_a_late_reverse_alias(tmp_path: Path) -> None:
    store, _ = await setup_store(tmp_path / "intel.db")
    await store.ingest(
        "osv",
        Page(
            osv_facts({"id": "GHSA-old", "affected": [{"package": {"name": "old"}}]}),
            {},
        ),
    )
    await store.ingest("osv", Page(osv_facts({"id": CVE, "aliases": ["GHSA-old"]}), {}))
    item = await store.lookup(CVE)
    assert item and item.products == ["old"]
    assert (await store.stats())["total"] == 1


async def test_snapshot_does_not_resurrect_companion_records_or_edges(
    tmp_path: Path,
) -> None:
    store, _ = await setup_store(tmp_path / "intel.db")
    await store.ingest(
        "osv",
        Page(
            osv_facts({"id": "GHSA-old", "aliases": [CVE]})
            + osv_facts({"id": "PYSEC-old", "aliases": ["GHSA-old"]}),
            {"snapshot_id": "one"},
            complete=True,
        ),
    )
    await store.ingest(
        "osv",
        Page(
            osv_facts({"id": "PYSEC-old", "aliases": ["GHSA-old"]}),
            {"snapshot_id": "two"},
        ),
    )
    await store.ingest("osv", Page([], {"snapshot_id": "two"}, complete=True))
    keys = await store.run(
        lambda db: [
            r[0]
            for r in db.execute(
                "SELECT DISTINCT record_key FROM facts WHERE source='osv'"
            )
        ]
    )
    assert keys == ["PYSEC-old"]
    assert not await store.run(
        lambda db: db.execute(
            "SELECT 1 FROM identity_edges WHERE record_key='GHSA-old'"
        ).fetchone()
    )
    assert await store.lookup(CVE) is None
