"""Replay real CNA/vendor records and synthetic product notices without network/AI."""

# ruff: noqa: ASYNC240 -- tiny local fixtures in an offline regression CLI

from __future__ import annotations

import asyncio
import importlib
import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from benchmark_cve import ROOT, load_modules

if TYPE_CHECKING:
    from types import ModuleType

FIXTURES = ROOT / "tests/fixtures/cve_intel"
NOW = datetime(2026, 11, 21, 9, tzinfo=UTC)


async def replay(
    package: ModuleType, case: Path, directory: Path, *, current: bool
) -> dict:
    row = json.loads(case.read_text())
    ident = row["cveMetadata"]["cveId"]
    store = package.store.Store(directory / "intel.sqlite3")
    await store.init()
    queue = package.delivery.Notifications(store, "Asia/Shanghai")
    await queue.initialize()
    for source in package.models.SOURCES:
        await store.ingest(source, package.models.Page([], {}, complete=True))
    await queue.configure("offline", "regression", "on", "")
    await queue.schedule(NOW)
    welcome = await queue.next_job("offline", NOW)
    if welcome:
        await queue.finish(welcome, "sent", NOW)
    await store.ingest(
        "cve", package.models.Page([package.feed_records.cve_fact(row)], {})
    )
    nvd = FIXTURES / f"nvd-{ident}.json"
    if nvd.exists():
        data = json.loads(nvd.read_text())["vulnerabilities"][0]["cve"]
        await store.ingest(
            "nvd", package.models.Page([package.feed_records.nvd_fact(data)], {})
        )
    vendor = FIXTURES / f"redhat-{ident}.json"
    if current and vendor.exists():
        await store.ingest(
            "redhat",
            package.models.Page(
                [package.feed_records.redhat_fact(json.loads(vendor.read_text()))], {}
            ),
        )
    # These are explicitly synthetic downstream notices, not real vendor IDs.
    for index in range(3):
        record = {
            "id": f"TEST-PRODUCT-{index}",
            "related": [ident],
            "published": "2026-11-21T08:00:00Z",
            "severity": [
                {
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            ],
            "affected": [{"package": {"name": f"example-product-{index}"}}],
        }
        await store.ingest(
            "osv", package.models.Page(package.feed_records.osv_facts(record), {})
        )
    await queue.schedule(NOW)
    immediate = []
    while job := await queue.next_job("offline", NOW):
        immediate.append(job.ident)
        await queue.finish(job, "sent", NOW)
    item = await store.lookup(ident)
    result = {
        "id": ident,
        "events": (await store.stats())["total"],
        "immediate": immediate,
        "score_lower": item.score,
        "published": item.published,
        "fixes": item.fixes,
    }
    if current:
        reporter = importlib.import_module(f"{package.__name__}.reports")
        result.update(
            level=item.level,
            score_range=item.score_range,
            local=item.local_level,
            notification=reporter.notification(item),
        )
        (directory / "full-report.txt").write_text(
            reporter._render(item, reporter._evidence(item))
        )
    next_day = NOW + timedelta(days=1, hours=1)
    await queue.schedule(next_day)
    daily = await queue.next_job("offline", next_day)
    result["daily"] = daily.body if daily else ""
    return result


async def run() -> None:
    previous = load_modules("cve_regression_old", "fbf46fc")
    current = load_modules("cve_regression_new", None)
    results = []
    with tempfile.TemporaryDirectory(prefix="cve-regression-") as scratch:
        for case in sorted(FIXTURES.glob("CVE-*.json")):
            item = {}
            for name, package in (("before", previous), ("after", current)):
                directory = Path(scratch) / case.stem / name
                directory.mkdir(parents=True)
                item[name] = await replay(
                    package, case, directory, current=name == "after"
                )
            assert item["after"]["events"] == 1
            assert not item["after"]["immediate"]
            assert item["after"]["local"] == "待研判"
            assert item["after"]["daily"]
            results.append(item)
    print(json.dumps(results, indent=2, ensure_ascii=False))  # noqa: T201


if __name__ == "__main__":
    asyncio.run(run())
