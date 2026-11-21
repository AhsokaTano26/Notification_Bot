"""Multi-CVE product matrices are shared evidence, never copied per incident."""

# ruff: noqa: PLR2004 -- independent storage bounds for regression cases
from __future__ import annotations

from typing import TYPE_CHECKING

from src.plugins.cve_intel.feed_records import osv_facts
from src.plugins.cve_intel.models import Fact, Page
from src.plugins.cve_intel.reports import _evidence, _render
from src.plugins.cve_intel.store import Store

if TYPE_CHECKING:
    from pathlib import Path


async def test_large_multi_cve_advisory_is_stored_once_and_remains_inspectable(
    tmp_path: Path,
) -> None:
    ids = [f"CVE-2099-{10000 + i}" for i in range(100)]
    row = {
        "id": "DISTRO-BUNDLE",
        "related": ids,
        "details": "official matrix " * 1000,
        "affected": [
            {
                "package": {"name": f"kernel-flavour-{i}", "ecosystem": "SUSE"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "6.1.99-123.45"}],
                    }
                ],
            }
            for i in range(40)
        ],
    }
    store = Store(tmp_path / "intel.db")
    await store.init()
    page = Page(osv_facts(row), {})
    await store.ingest("osv", page)
    size = await store.run(
        lambda db: db.execute(
            "SELECT sum(length(payload)) FROM facts WHERE source='osv'"
        ).fetchone()[0]
    )
    assert size < 200_000
    matrix = await store.advisory_evidence(ids[0])
    assert len(matrix) == 1 and len(matrix[0]["data"]["remediations"]) == 40
    first, last = await store.lookup(ids[0]), await store.lookup(ids[-1])
    assert first and last and first.ident != last.ident
    assert first.advisory_scopes[0]["cve_count"] == 100
    assert not first.fixes and first.cvss is None
    await store.ingest("osv", page)
    assert (await store.stats())["total"] == 100


async def test_bundle_ratings_are_visibly_scoped_and_not_compared_to_cve_ratings(
    tmp_path: Path,
) -> None:
    ident = "CVE-2099-10000"
    store = Store(tmp_path / "ratings.db")
    await store.init()
    row = {
        "id": "DISTRO-RATING",
        "related": [ident, "CVE-2099-10001"],
        "database_specific": {"severity": "CRITICAL"},
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        ],
    }
    await store.ingest("osv", Page(osv_facts(row), {}))
    item = await store.lookup(ident)
    assert item and item.cvss is None
    line = next(
        line
        for line in _render(item, _evidence(item)).splitlines()
        if line.startswith("来源评级")
    )
    assert line.count("公告级") == 2
    assert "9.8" in line and "CRITICAL" in line
    await store.ingest(
        "cve",
        Page(
            [
                Fact(
                    ident,
                    ident,
                    {"cvss": 7.5, "ratings": [{"score": 7.5, "version": "3"}]},
                )
            ],
            {},
        ),
    )
    item = await store.lookup(ident)
    assert item and item.cvss == 7.5
    assert not any("CVSS" in conflict for conflict in item.conflicts)
