"""Behavioral guards for independent CVE performance improvements."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sqlite3
import tarfile
import zipfile
from dataclasses import asdict
from typing import TYPE_CHECKING

import httpx
import pytest

from src.plugins.cve_intel import feeds
from src.plugins.cve_intel.models import Fact, Page, aggregate
from src.plugins.cve_intel.store import Store

if TYPE_CHECKING:
    from pathlib import Path

    from src.plugins.cve_intel.models import Evidence

FIRST = "CVE-2025-1234"
SECOND = "CVE-2025-5678"


def archive_bytes(source: str) -> bytes:
    if source == "epss":
        return gzip.compress(f"cve,epss\n{FIRST},0.1\n{SECOND},0.2\n".encode())
    output = io.BytesIO()
    if source == "osv":
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for ident in (FIRST, SECOND):
                archive.writestr(f"{ident}.json", json.dumps({"id": ident}))
    else:
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for ident in (FIRST, SECOND):
                body = json.dumps({"cveMetadata": {"cveId": ident}}).encode()
                info = tarfile.TarInfo(f"repo/cves/2025/1xxx/{ident}.json")
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
    return output.getvalue()


@pytest.mark.parametrize("source", ["osv", "cve", "epss"])
async def test_resume_does_not_normalize_committed_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    content = archive_bytes(source)
    key = hashlib.sha256(content).hexdigest()
    directory = tmp_path / source
    directory.mkdir()
    (directory / key).write_bytes(content)
    names = {"osv": "osv_facts", "cve": "cve_fact", "epss": "cve_id"}
    parser_name = names[source]
    parser = getattr(feeds, parser_name)
    normalized = []

    def observe(row: dict | str) -> object:
        normalized.append(row)
        return parser(row)

    monkeypatch.setattr(feeds, parser_name, observe)

    def no_network(_: httpx.Request) -> httpx.Response:
        pytest.fail("resuming a cached archive must not download it again")

    cursor = {
        "archive": key,
        "snapshot_id": key,
        "target": "b" * 40,
        "watermark": "2025-01-01T00:00:00.000000+00:00",
        "offset": 1,
    }
    async with httpx.AsyncClient(transport=httpx.MockTransport(no_network)) as client:
        fetched = [
            page async for page in feeds.pages(source, cursor, client, tmp_path, None)
        ]
    assert len(normalized) == 1
    assert FIRST not in str(normalized)
    assert [fact.ident for page in fetched for fact in page.facts] == [SECOND]
    assert fetched[0].cursor["offset"] == len((FIRST, SECOND))
    assert fetched[-1].complete


def test_aggregate_fingerprint_and_output_remain_stable() -> None:
    item = aggregate(
        FIRST,
        [
            (
                "cve",
                FIRST,
                {
                    "products": ["Demo"],
                    "versions": ["Demo <2.0"],
                    "published": "2025-01-01T00:00:00Z",
                    "cvss": 8.0,
                },
            ),
            ("epss", FIRST, {"epss": 0.4}),
        ],
    )
    assert item.fingerprint == (
        "aa969d8634425f86f3b0de4a11756e2fc0544fabce57764aced9ce5c07f583e8"
    )
    assert item.products == ["Demo"]
    assert item.score == 68  # noqa: PLR2004
    assert item.citations["products/Demo"] == ["CVE"]


async def seeded_store(path: Path) -> Store:
    store = Store(path)
    await store.init()
    await store.ingest(
        "cve",
        Page(
            [Fact(FIRST, FIRST, {"products": ["Demo"], "published": "2025-01-01"})],
            {},
        ),
    )
    return store


async def test_stats_does_not_read_the_bulletins_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await seeded_store(tmp_path / "intel.sqlite3")
    connect = store._connect

    def forbid_bulletin_scan() -> sqlite3.Connection:
        db = connect()

        def authorize(action: int, table: str | None, *_: object) -> int:
            return (
                sqlite3.SQLITE_DENY
                if action == sqlite3.SQLITE_READ and table == "bulletins"
                else sqlite3.SQLITE_OK
            )

        db.set_authorizer(authorize)
        return db

    monkeypatch.setattr(store, "_connect", forbid_bulletin_scan)
    assert (await store.stats())["total"] == 1
    await store.init()
    assert (await store.stats())["total"] == 1


async def test_listing_reads_use_the_stored_projection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import store as store_module
    from src.plugins.cve_intel.commands import _listing

    store = await seeded_store(tmp_path / "intel.sqlite3")

    def reject_evidence_reload(*_: object) -> None:
        pytest.fail("listing must not reload and aggregate source evidence")

    monkeypatch.setattr(store_module, "_load", reject_evidence_reload)
    results = await store.search("demo")
    assert [item.ident for item in results] == [FIRST]
    assert _listing(results, "查询结果") == (
        "查询结果（最多 10 条）\nCVE-2025-1234 · 0 分 · Demo 漏洞记录"
    )
    assert [item.ident for item in await store.today("2025-01-01")] == [FIRST]


async def test_exact_count_tracks_distinct_bulletins_and_rolls_back(
    tmp_path: Path,
) -> None:
    store = await seeded_store(tmp_path / "intel.sqlite3")
    await store.ingest("nvd", Page([Fact(FIRST, FIRST, {"cvss": 8.0})], {}))
    assert (await store.stats())["total"] == 1
    await store.ingest("cve", Page([Fact(SECOND, SECOND, {"products": ["Other"]})], {}))
    assert (await store.stats())["total"] == len((FIRST, SECOND))
    await store.ingest("cve", Page([Fact(FIRST, FIRST, {"removed": True})], {}))
    assert (await store.stats())["total"] == len((FIRST, SECOND))
    await store.ingest("nvd", Page([Fact(FIRST, FIRST, {"removed": True})], {}))
    assert (await store.stats())["total"] == 1

    def failed_delete(db: sqlite3.Connection) -> None:
        db.execute("DELETE FROM bulletins WHERE id=?", (SECOND,))
        message = "transaction must roll back"
        raise RuntimeError(message)

    with pytest.raises(RuntimeError, match="roll back"):
        await store.run(failed_delete, write=True)
    assert (await store.stats())["total"] == 1
    assert await store.lookup(SECOND) is not None


async def test_existing_database_initializes_exact_count_once(tmp_path: Path) -> None:
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.executescript(
            """CREATE TABLE bulletins (
                id TEXT PRIMARY KEY, score INTEGER NOT NULL, published TEXT NOT NULL,
                title TEXT NOT NULL, vendors TEXT NOT NULL, products TEXT NOT NULL,
                withdrawn INTEGER NOT NULL, latest_event TEXT NOT NULL,
                bootstrap_date TEXT NOT NULL, fingerprint TEXT NOT NULL
            );
            INSERT INTO bulletins VALUES
              ('CVE-2025-1234',0,'','Demo','[]','[]',0,'','','old'),
              ('CVE-2025-5678',0,'','Other','[]','[]',0,'','','old');
            """
        )
    store = Store(path)
    await store.init()
    assert (await store.stats())["total"] == len((FIRST, SECOND))
    await store.run(
        lambda db: db.execute("DELETE FROM bulletins WHERE id=?", (SECOND,)).rowcount,
        write=True,
    )
    reopened = Store(path)
    await reopened.init()
    assert (await reopened.stats())["total"] == 1


async def test_short_archive_cannot_complete_a_later_saved_cursor() -> None:
    stream = feeds._archive_pages(iter([[], []]), {"offset": 3}, {"done": True})
    with pytest.raises(ValueError, match="cursor"):
        await anext(stream)
    await stream.aclose()


@pytest.mark.parametrize("remove", [False, True])
async def test_late_ingest_failure_rolls_back_count_evidence_and_cursor(
    tmp_path: Path, *, remove: bool
) -> None:
    store = await seeded_store(tmp_path / "intel.sqlite3")
    await store.run(
        lambda db: (
            db.execute(
                """CREATE TRIGGER reject_late_ingest BEFORE UPDATE ON sources
            WHEN NEW.source='cve' BEGIN
              SELECT RAISE(ABORT,'late ingest failure');
            END"""
            ).rowcount
        ),
        write=True,
    )
    ident = FIRST if remove else SECOND
    data = {"removed": True} if remove else {"products": ["New"]}
    with pytest.raises(sqlite3.IntegrityError, match="late ingest failure"):
        await store.ingest("cve", Page([Fact(ident, ident, data)], {"offset": 42}))
    assert (await store.stats())["total"] == 1
    assert await store.cursor("cve") == {}
    assert await store.lookup(FIRST) is not None
    assert await store.lookup(SECOND) is None


@pytest.mark.parametrize(
    ("ident", "evidence"),
    [
        (
            FIRST,
            [
                ("nvd", FIRST, {"products": ["Demo"], "cvss": 9.8}),
                ("kev", FIRST, {"kev": True, "kev_date": "2025-01-01"}),
                ("epss", FIRST, {"epss": 0.95}),
            ],
        ),
        (
            "GHSA-demo-1234",
            [
                (
                    "osv",
                    "GHSA-demo-1234",
                    {
                        "products": ["Demo"],
                        "fixes": ["Demo 2.0"],
                        "weaknesses": ["CWE-79"],
                    },
                )
            ],
        ),
        (FIRST, [("cve", FIRST, {"withdrawn": True, "products": ["Withdrawn"]})]),
    ],
)
def test_aggregate_matches_legacy_deep_snapshot_fingerprint(
    ident: str, evidence: list[Evidence]
) -> None:
    result = aggregate(ident, evidence)
    previous_snapshot = asdict(result)
    previous_snapshot["fingerprint"] = ""
    encoded = json.dumps(
        previous_snapshot, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()
    assert result.fingerprint == hashlib.sha256(encoded).hexdigest()
