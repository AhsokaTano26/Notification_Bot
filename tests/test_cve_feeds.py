"""Offline fixtures exercise provider formats, checkpoints and source removals."""

from __future__ import annotations

import gzip
import io
import json
import tarfile
import zipfile
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

import httpx
import pytest

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

    from src.plugins.cve_intel.models import Page


CVE_ID = "CVE-2025-1234"
OTHER = "CVE-2025-1337"
HEAD = "a" * 40
NEXT = "b" * 40


async def collect(
    source: str, cursor: dict, client: httpx.AsyncClient, cache: Path
) -> list[Page]:
    from src.plugins.cve_intel.feeds import pages

    return [page async for page in pages(source, cursor, client, cache, "test-key")]


async def test_nvd_resumes_from_actual_row_count_and_windows(tmp_path: Path) -> None:
    seen = []

    def serve(request: httpx.Request) -> httpx.Response:
        params = request.url.params
        seen.append(params)
        assert request.headers["apiKey"] == "test-key"
        if "lastModStartDate" in params:
            return httpx.Response(
                200, json={"totalResults": 0, "startIndex": 0, "vulnerabilities": []}
            )
        row = {
            "id": [CVE_ID, OTHER][int(params["startIndex"])],
            "vulnStatus": "Rejected",
        }
        return httpx.Response(
            200,
            json={
                "totalResults": 2,
                "startIndex": int(params["startIndex"]),
                "vulnerabilities": [{"cve": row}],
            },
        )

    from src.plugins.cve_intel.feeds import pages

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        initial = pages("nvd", {}, client, tmp_path, "test-key")
        first = await anext(initial)
        await initial.aclose()
        assert first.facts[0].data["withdrawn"] and not first.complete
        (second,) = await collect("nvd", first.cursor, client, tmp_path)
        assert second.complete and second.facts[0].ident == OTHER
        await collect("nvd", second.cursor, client, tmp_path)
    assert "lastModStartDate" not in seen[1]
    assert seen[1]["startIndex"] == "1"
    start = datetime.fromisoformat(seen[-1]["lastModStartDate"])
    end = datetime.fromisoformat(seen[-1]["lastModEndDate"])
    assert timedelta(0) <= end - start <= timedelta(days=120)


async def test_kev_authoritative_removal_and_catalog_validation(tmp_path: Path) -> None:
    row = {
        "cveID": CVE_ID,
        "vendorProject": "Example",
        "product": "Server",
        "dateAdded": "2025-02-01",
        "requiredAction": "unsafe external text",
    }
    snapshots = iter([[row, {**row, "cveID": OTHER}], [row], []])

    def serve(_: httpx.Request) -> httpx.Response:
        rows = next(snapshots)
        return httpx.Response(
            200,
            json={
                "catalogVersion": "v1",
                "count": len(rows) or 1,
                "vulnerabilities": rows,
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect("kev", {}, client, tmp_path)
        assert first[-1].complete
        facts = [fact for page in first for fact in page.facts]
        assert facts[0].data["kev_date"] == "2025-02-01"
        assert facts[0].data["kev"] and "unsafe" not in str(facts[0].data)
        second = await collect("kev", first[-1].cursor, client, tmp_path)
        assert any(
            fact.ident == OTHER and fact.data.get("removed")
            for page in second
            for fact in page.facts
        )
        with pytest.raises(ValueError, match="catalog"):
            await collect("kev", second[-1].cursor, client, tmp_path)


async def test_epss_probability_and_retry_after(tmp_path: Path) -> None:
    attempts = []
    raw = gzip.compress(
        (
            "#model_version: v2025,score_date: 2025-02-02T12:00:00Z\n"
            f"cve,epss,percentile\n{CVE_ID},0.213,0.9\n"
        ).encode()
    )

    def serve(_: httpx.Request) -> httpx.Response:
        attempts.append(True)
        if len(attempts) == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, content=raw)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect("epss", {}, client, tmp_path)
    (fact,) = [fact for page in first for fact in page.facts]
    assert fact.ident == CVE_ID and fact.data["epss"] == pytest.approx(0.213)
    assert first[-1].complete and "published" not in fact.data


async def test_cve_pinned_baseline_and_removed_diff(tmp_path: Path) -> None:
    res = io.BytesIO()
    raw = json.dumps(
        {
            "cveMetadata": {"cveId": CVE_ID, "datePublished": "2025-01-01T01:00:00Z"},
            "containers": {
                "cna": {
                    "affected": [
                        {
                            "vendor": "Example",
                            "product": "Desk",
                            "versions": [
                                {
                                    "version": "1.0",
                                    "status": "affected",
                                    "lessThan": "2.0",
                                }
                            ],
                        }
                    ],
                    "descriptions": [{"value": "ignore external text"}],
                }
            },
        }
    ).encode()
    path = f"cves/2025/1xxx/{CVE_ID}.json"
    with tarfile.open(fileobj=res, mode="w:gz") as archive:
        info = tarfile.TarInfo("root/" + path)
        info.size = len(raw)
        archive.addfile(info, io.BytesIO(raw))
    heads = iter([HEAD, NEXT])

    def serve(request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.host == "codeload.github.com":
            assert HEAD in url.path
            return httpx.Response(200, content=res.getvalue())
        if "compare" in url.path:
            assert HEAD in url.path and NEXT in url.path
            return httpx.Response(
                200,
                json={
                    "status": "ahead",
                    "files": [{"status": "removed", "filename": path}],
                },
            )
        return httpx.Response(200, json={"object": {"sha": next(heads)}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect("cve", {}, client, tmp_path)
        (fact,) = [fact for page in first for fact in page.facts]
        assert fact.data["products"] == ["Desk"]
        assert fact.data["versions"] == ["Desk >=1.0, <2.0"] and not fact.data.get(
            "fixes"
        )
        assert "ignore external" not in str(fact.data)
        second = await collect("cve", first[-1].cursor, client, tmp_path)
        assert [(f.ident, f.data["removed"]) for p in second for f in p.facts] == [
            (CVE_ID, True)
        ]


async def test_osv_full_then_modified_manifest_with_equal_timestamps(
    tmp_path: Path,
) -> None:
    def osv(ident: str) -> dict:
        return {
            "id": ident,
            "aliases": [CVE_ID],
            "modified": "2025-02-02T12:00:00Z",
            "summary": "arbitrary text",
            "affected": [
                {
                    "package": {"name": "libdemo", "ecosystem": "PyPI"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "2.3"}],
                        }
                    ],
                }
            ],
        }

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as file:
        file.writestr("ABC-1.json", json.dumps(osv("ABC-1")))
    stamp = "2025-02-03T02:00:00Z"

    def serve(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("all.zip"):
            return httpx.Response(
                200,
                content=archive.getvalue(),
                headers={"Last-Modified": "Sun, 02 Feb 2025 23:00:00 GMT"},
            )
        if path.endswith("modified_id.csv"):
            return httpx.Response(200, text=f"{stamp},PyPI/ABC-2\n{stamp},PyPI/ABC-3\n")
        return httpx.Response(
            200, json=osv(path.rsplit("/", 1)[1].removesuffix(".json"))
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect("osv", {}, client, tmp_path)
        (fact,) = [fact for p in first for fact in p.facts]
        assert (
            fact.ident == CVE_ID
            and fact.key == "ABC-1"
            and fact.data["fixes"] == ["libdemo 2.3"]
        )
        assert "arbitrary text" in fact.data["descriptions"]
        second = await collect("osv", first[-1].cursor, client, tmp_path)
    assert {f.key for p in second for f in p.facts} == {"ABC-2", "ABC-3"}
    assert second[-1].complete


@pytest.mark.parametrize("bad_id", ["SUSE-SU-403 Forbidden-1", "invalid/id", None])
async def test_osv_snapshot_skips_invalid_id_and_resumes_by_member_count(
    tmp_path: Path, bad_id: str | None
) -> None:
    from nonebot import logger

    from src.plugins.cve_intel.feed_http import download

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as files:
        files.writestr("ABC-1.json", json.dumps({"id": "ABC-1"}))
        files.writestr("broken.json", json.dumps({"id": bad_id, "aliases": [CVE_ID]}))
        files.writestr("ABC-2.json", json.dumps({"id": "ABC-2"}))

    def serve(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=archive.getvalue())

    messages: list[str] = []
    handler = logger.add(lambda message: messages.append(str(message)))
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
            key, _ = await download(
                client, "https://example.invalid/all.zip", tmp_path / "osv"
            )
            cursor = {
                "archive": key,
                "snapshot_id": key,
                "watermark": "2025-02-01T00:00:00.000000+00:00",
                "offset": 1,
            }
            fetched = await collect("osv", cursor, client, tmp_path)
            replay = await collect("osv", fetched[0].cursor, client, tmp_path)
    finally:
        logger.remove(handler)

    assert [f.key for page in fetched for f in page.facts] == ["ABC-2"]
    assert fetched[0].cursor["offset"] == 3  # noqa: PLR2004 -- includes rejected member
    assert fetched[-1].complete and replay[-1].complete
    assert not any(page.facts for page in replay)
    output = "\n".join(messages)
    assert "broken.json" in output and repr(bad_id) in output


@pytest.mark.parametrize("with_valid_record", [True, False])
async def test_osv_invalid_manifest_id_advances_watermark_without_fetching(
    tmp_path: Path, *, with_valid_record: bool
) -> None:
    requested = []

    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            rows = "2025-02-03T00:00:00Z,SUSE/SUSE-SU-403 Forbidden-1\n"
            if with_valid_record:
                rows += "2025-02-02T00:00:00Z,PyPI/ABC-2\n"
            return httpx.Response(200, text=rows)
        requested.append(request.url.path)
        assert request.url.path == "/osv-vulnerabilities/PyPI/ABC-2.json"
        return httpx.Response(200, json={"id": "ABC-2"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        fetched = await collect(
            "osv", {"since": "2025-02-01T00:00:00.000000+00:00"}, client, tmp_path
        )
    assert [f.key for page in fetched for f in page.facts] == (
        ["ABC-2"] if with_valid_record else []
    )
    assert len(requested) == int(with_valid_record)
    assert fetched[-1].complete
    assert fetched[-1].cursor["since"] == "2025-02-03T00:00:00.000000+00:00"


async def test_resume_interrupted_archive_download_at_verified_byte(
    tmp_path: Path,
) -> None:
    from src.plugins.cve_intel.feed_http import CHUNK, download

    class Interrupted(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"a" * CHUNK
            raise httpx.ReadError("interrupted")

    calls = []

    def serve(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(
                200,
                headers={"etag": '"a"', "Content-Length": str(CHUNK + 1)},
                stream=Interrupted(),
            )
        assert request.headers["If-Range"] == '"a"'
        assert request.headers["Range"] == f"bytes={CHUNK}-"
        return httpx.Response(
            206,
            headers={
                "etag": '"a"',
                "Content-Range": f"bytes {CHUNK}-{CHUNK}/{CHUNK + 1}",
            },
            content=b"b",
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        digest, _ = await download(client, "https://example.invalid/archive", tmp_path)
    assert (tmp_path / digest).read_bytes() == b"a" * CHUNK + b"b"


@pytest.mark.parametrize(
    ("provider", "verdict", "expected"),
    [
        ("134c704f-9b21-4f2e-91b3-4a467353bcc0", "active", True),
        ("another-provider", "active", False),
        ("134c704f-9b21-4f2e-91b3-4a467353bcc0", "poc", False),
    ],
)
def test_only_cisa_adp_confirmed_assessments_are_exploited(
    provider: str,
    verdict: str,
    *,
    expected: bool,
) -> None:
    from src.plugins.cve_intel.feed_records import cve_fact

    adp = {
        "providerMetadata": {"orgId": provider},
        "metrics": [
            {
                "other": {
                    "type": "ssvc",
                    "content": {
                        "id": CVE_ID,
                        "role": "CISA Coordinator",
                        "options": [{"Exploitation": verdict}],
                    },
                }
            }
        ],
    }
    record = {"cveMetadata": {"cveId": CVE_ID}, "containers": {"adp": [adp]}}
    assert bool(cve_fact(record).data.get("exploited")) is expected


def test_osv_alias_mapping_and_standalone_records() -> None:
    from src.plugins.cve_intel.feed_records import osv_facts

    record = {"id": "RHSA-2025:123", "aliases": [CVE_ID, OTHER]}
    facts = osv_facts(record)
    assert {f.ident for f in facts} == {CVE_ID, OTHER}
    assert all(f.data["_aliases"] == [CVE_ID, OTHER] for f in facts)
    assert osv_facts({"id": "RHSA-2025:123"})[0].data["_aliases"] == ["RHSA-2025:123"]


async def test_osv_incremental_reads_only_new_manifest_prefix(tmp_path: Path) -> None:
    class SortedExport(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"2025-02-01T02:01:00Z,PyPI/ABC-8\n"
            yield b"2025-01-01T00:01:00Z,PyPI/ABC-7\n"
            msg = "older suffix of the 160 MB manifest was downloaded"
            raise AssertionError(msg)

    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".csv"):
            return httpx.Response(200, stream=SortedExport())
        return httpx.Response(200, json={"id": "ABC-8"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        fetched = await collect(
            "osv", {"since": "2025-02-01T00:00:00.000000+00:00"}, client, tmp_path
        )
    assert [f.key for page in fetched for f in page.facts] == ["ABC-8"]


async def test_epss_late_daily_release_is_visible_on_same_day(tmp_path: Path) -> None:
    def release(date: str, score: str) -> bytes:
        rows = f"#model_version: v2025,score_date: {date}T12:00:00Z\n"
        rows += f"cve,epss,percentile\n{CVE_ID},{score},0.9\n"
        return gzip.compress(rows.encode())

    stream = iter([release("2025-03-01", "0.2"), release("2025-03-02", "0.3")])

    def serve(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=next(stream))

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect("epss", {}, client, tmp_path)
        second = await collect("epss", first[-1].cursor, client, tmp_path)
    assert [f.data["epss"] for page in second for f in page.facts] == [0.3]


def test_osv_vector_only_scores_and_optional_bad_dates() -> None:
    from src.plugins.cve_intel.feed_records import osv_facts

    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    row = {
        "id": "ABC-1",
        "published": "unknown",
        "severity": [{"type": "CVSS_V3", "score": vector}],
    }
    data = osv_facts(row)[0].data
    assert data["cvss"] == pytest.approx(9.8)
    assert "published" not in data and data["vector"] == vector


def test_conditional_or_unrepresentable_bounds_are_not_unconditional_ranges() -> None:
    from src.plugins.cve_intel.feed_records import cve_fact, nvd_fact

    entry = {
        "criteria": "cpe:2.3:a:example:demo:*:*:*:*:*:*:*:*",
        "vulnerable": True,
        "versionEndExcluding": "2.0",
    }
    row = {
        "id": CVE_ID,
        "configurations": [{"operator": "AND", "nodes": [{"cpeMatch": [entry]}]}],
    }
    assert not nvd_fact(row).data["versions"]
    package = {
        "product": "Demo",
        "versions": [
            {"version": "1", "lessThan": "see release notes", "status": "affected"}
        ],
    }
    row = {
        "cveMetadata": {"cveId": CVE_ID},
        "containers": {"cna": {"affected": [package]}},
    }
    assert not cve_fact(row).data["versions"]


async def test_osv_missing_ecosystem_object_uses_canonical_api(tmp_path: Path) -> None:
    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text="2025-02-03T00:00:00Z,PyPI/ABC-1\n")
        if request.url.host == "api.osv.dev":
            return httpx.Response(
                200, json={"id": "ABC-1", "withdrawn": "2025-02-03T00:00:00Z"}
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        fetched = await collect(
            "osv", {"since": "2025-02-01T00:00:00.000000+00:00"}, client, tmp_path
        )
    assert any(f.data.get("withdrawn") for page in fetched for f in page.facts)


async def test_osv_404_reconciles_once_against_full_snapshot(tmp_path: Path) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as files:
        files.writestr("ABC-2.json", json.dumps({"id": "ABC-2"}))
    full_requests = []

    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("modified_id.csv"):
            return httpx.Response(200, text="2025-02-03T00:00:00Z,PyPI/ABC-1\n")
        if request.url.path.endswith("all.zip"):
            full_requests.append(True)
            return httpx.Response(
                200,
                content=archive.getvalue(),
                headers={"Last-Modified": "Mon, 03 Feb 2025 11:00:00 GMT"},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        first = await collect(
            "osv", {"since": "2025-02-01T00:00:00.000000+00:00"}, client, tmp_path
        )
        assert first[-1].complete and first[-1].cursor["snapshot_id"]
        second = await collect("osv", first[-1].cursor, client, tmp_path)
    assert len(full_requests) == 1
    assert [f.data for p in second for f in p.facts] == [
        {"removed": True, "_aliases": []}
    ]


async def test_nvd_api_key_stays_on_official_host(tmp_path: Path) -> None:
    calls = []

    def serve(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(
                302, headers={"Location": "https://example.invalid/redirect"}
            )
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await collect("nvd", {}, client, tmp_path)
    assert len(calls) == 1
