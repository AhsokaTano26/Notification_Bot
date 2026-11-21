"""Resumable ingestion from the five official vulnerability-intelligence feeds."""

from __future__ import annotations

import asyncio
import csv
import gzip
import hashlib
import itertools
import json
import re
import tarfile
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from typing import TYPE_CHECKING
from urllib.parse import quote, unquote

import httpx
from nonebot import logger
from stream_unzip import stream_unzip

from .feed_http import CHUNK, JSON_LIMIT, cached, download, fetch, get_json, prune
from .feed_records import (
    OSV_ID,
    cve_fact,
    cve_id,
    iso,
    kev_fact,
    nvd_fact,
    osv_facts,
)
from .models import Fact, Page

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, AsyncIterator, Generator, Iterator
    from pathlib import Path

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_REPO = "https://api.github.com/repos/CVEProject/cvelistV5"
CVE_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5"
CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
OSV = "https://storage.googleapis.com/osv-vulnerabilities"
BATCH = 200
COMPARE_LIMIT = 300
CVE_PATH = re.compile(r"cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,})\.json")
SHA = re.compile(r"[a-f0-9]{40}")
EPOCH = "1970-01-01T00:00:00.000000+00:00"


def _now() -> datetime:
    return datetime.now(UTC)


async def _nvd(
    client: httpx.AsyncClient, cursor: dict, key: str | None
) -> AsyncIterator[Page]:
    # Capture the baseline boundary before page zero. Changes while indexing
    # the baseline will be replayed by its first lastModified window.
    boundary = cursor.get("target") or _now().isoformat(timespec="milliseconds")
    since = cursor.get("since")
    start = int(cursor.get("offset", 0))
    headers = {"apiKey": key} if key else {}
    while True:
        params: dict[str, int | str] = {"startIndex": start, "resultsPerPage": BATCH}
        end = boundary
        if since:
            end = min(
                datetime.fromisoformat(since) + timedelta(days=119),
                datetime.fromisoformat(boundary),
            ).isoformat(timespec="milliseconds")
            params.update(lastModStartDate=since, lastModEndDate=end)
        payload = await get_json(client, NVD, params=params, headers=headers)
        rows = payload["vulnerabilities"]
        total = int(payload["totalResults"])
        if payload["startIndex"] != start or (not rows and start < total):
            raise ValueError("NVD returned an incomplete page")  # noqa: TRY003
        start += len(rows)
        facts = [nvd_fact(r["cve"]) for r in rows]
        state = {"target": boundary, "offset": start}
        if since:
            state["since"] = since
        if start >= total:
            if end == boundary:
                yield Page(facts, {"since": boundary}, complete=True)
                return
            since, start = end, 0
            state = {"since": since, "target": boundary, "offset": start}
        yield Page(facts, state)
        await asyncio.sleep(0.65 if key else 6.1)


async def _kev(client: httpx.AsyncClient, cursor: dict) -> AsyncIterator[Page]:
    try:
        catalog = await get_json(client, CISA)
    except httpx.HTTPStatusError as error:
        if error.response.status_code != HTTPStatus.FORBIDDEN:
            raise
        catalog = await get_json(client, CISA_MIRROR)
    records = catalog["vulnerabilities"]
    facts = [kev_fact(record) for record in records]
    ids = {fact.ident for fact in facts}
    if int(catalog["count"]) != len(ids) or len(records) != len(ids):
        raise ValueError("Incomplete KEV catalog")  # noqa: TRY003
    facts.extend(
        Fact(i, i, {"removed": True}) for i in sorted(set(cursor.get("ids", [])) - ids)
    )
    yield Page(
        facts,
        {"catalog_version": catalog["catalogVersion"], "ids": sorted(ids)},
        complete=True,
    )


def _epss_records(path: Path, committed: int = 0) -> Iterator[list[Fact]]:
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as fp:
        reader = csv.DictReader(line for line in fp if not line.startswith("#"))
        if not {"cve", "epss"}.issubset(reader.fieldnames or []):
            raise ValueError("Invalid EPSS score header")  # noqa: TRY003
        for index, row in enumerate(reader):
            if index < committed:
                yield []
                continue
            ident = cve_id(row["cve"])
            score = float(row["epss"])
            if not 0 <= score <= 1:
                raise ValueError("Invalid EPSS probability")  # noqa: TRY003
            yield [
                Fact(
                    ident,
                    ident,
                    {
                        "epss": score,
                        "url": f"https://api.first.org/data/v1/epss?cve={ident}",
                    },
                )
            ]


def _cve_archive(path: Path, committed: int = 0) -> Iterator[list[Fact]]:
    index = 0
    with tarfile.open(path, "r|*") as archive:
        for info in archive:
            # tarfile otherwise retains all headers in Python 3.12.
            archive.members.clear()  # pyright: ignore[reportAttributeAccessIssue]
            if info.isfile() and CVE_PATH.fullmatch(info.name.partition("/")[2]):
                index += 1
                if index <= committed:
                    yield []
                    continue
                file = archive.extractfile(info)
                if file is None or info.size > JSON_LIMIT:
                    raise ValueError("Invalid CVE archive member")  # noqa: TRY003
                with file:
                    yield [cve_fact(json.load(file))]


def _osv_archive(path: Path, committed: int = 0) -> Iterator[list[Fact]]:
    index = 0
    with path.open("rb") as fp:
        for name, _, chunks in stream_unzip(iter(lambda: fp.read(CHUNK), b"")):
            if not name.endswith(b".json"):
                for _ in chunks:
                    pass
                continue
            index += 1
            if index <= committed:
                for _ in chunks:
                    pass
                yield []
                continue
            buf = bytearray()
            for block in chunks:
                buf.extend(block)
                if len(buf) > JSON_LIMIT:
                    raise ValueError("Invalid OSV member size")  # noqa: TRY003
            record = json.loads(buf)
            key = record.get("id")
            if not isinstance(key, str) or not OSV_ID.fullmatch(key):
                logger.warning(
                    f"CVE osv 跳过非法公告 ID {key!r}；"
                    f"archive={path.name}，member={name!r}"
                )
                # The cursor counts members, including rejected records.
                yield []
            else:
                yield osv_facts(record)


def _skip(records: Iterator[list[Fact]], count: int) -> int:
    _skipped = 0
    for _skipped, _ in enumerate(itertools.islice(records, count), 1):
        pass
    return _skipped


async def _archive_pages(
    records: Iterator[list[Fact]],
    cursor: dict,
    finish: dict,
) -> AsyncGenerator[Page, None]:
    offset = int(cursor.get("offset", 0))
    try:
        if offset:
            skipped = await asyncio.to_thread(_skip, records, offset)
            if skipped != offset:
                raise ValueError("Saved archive cursor exceeds available records")  # noqa: TRY003
        while chunk := await asyncio.to_thread(list, itertools.islice(records, BATCH)):
            offset += len(chunk)
            facts = list(itertools.chain.from_iterable(chunk))
            yield Page(facts, {**cursor, "offset": offset})
        if not offset:
            raise ValueError("Provider snapshot contained no records")  # noqa: TRY003
        yield Page([], finish, complete=True)
    finally:
        close = getattr(records, "close", None)
        if close:
            close()


def _epss_date(path: Path) -> str:
    with gzip.open(path, "rt", encoding="utf-8-sig") as fp:
        line = fp.readline()
    found = re.search(r"score_date:\s*(\d{4}-\d{2}-\d{2})", line)
    return found[1] if found else ""


async def _epss(
    client: httpx.AsyncClient, cursor: dict, directory: Path
) -> AsyncIterator[Page]:
    today = _now().date().isoformat()
    if cursor.get("release") == today and "offset" not in cursor:
        yield Page([], cursor, complete=True)
        return
    key = cursor.get("snapshot_id", "")
    if "offset" not in cursor or not cached(directory, key):
        new, _ = await download(client, EPSS, directory)
        if new == key and "offset" not in cursor:
            yield Page(
                [],
                {"snapshot_id": key, "release": _epss_date(directory / key)},
                complete=True,
            )
            return
        key = new
        cursor = {"snapshot_id": key, "offset": 0}
    finish = {"snapshot_id": key, "release": _epss_date(directory / key)}
    prune(directory, {key})
    async for page in _archive_pages(
        _epss_records(directory / key, int(cursor.get("offset", 0))), cursor, finish
    ):
        yield page


def _cve_path(path: str) -> str:
    match = CVE_PATH.fullmatch(path)
    return match[1] if match else ""


async def _compare(
    client: httpx.AsyncClient, base: str, target: str
) -> list[dict] | None:
    try:
        value = await get_json(
            client, f"{CVE_REPO}/compare/{base}...{target}", params={"per_page": 1}
        )
    except httpx.HTTPStatusError as error:
        if error.response.status_code in {
            HTTPStatus.NOT_FOUND,
            HTTPStatus.UNPROCESSABLE_ENTITY,
        }:
            return None
        raise
    files = value.get("files")
    if (
        value.get("status") != "ahead"
        or not isinstance(files, list)
        or len(files) >= COMPARE_LIMIT
    ):
        return None
    return files


async def _cve_delta(
    client: httpx.AsyncClient, state: dict, changes: list[dict]
) -> AsyncIterator[Page]:
    target = state["target"]
    for pos in range(int(state.get("offset", 0)), len(changes), 32):
        facts = []
        chunk = changes[pos : pos + 32]
        for item in chunk:
            path = item["filename"]
            ident = _cve_path(path)
            previous = _cve_path(item.get("previous_filename", ""))
            if previous and previous != ident:
                facts.append(Fact(previous, previous, {"removed": True}))
            if not ident:
                continue
            if item["status"] == "removed":
                facts.append(Fact(ident, ident, {"removed": True}))
            else:
                record = cve_fact(await get_json(client, f"{CVE_RAW}/{target}/{path}"))
                if record.ident != ident:
                    raise ValueError("CVE diff identifier mismatch")  # noqa: TRY003
                facts.append(record)
        yield Page(facts, {**state, "offset": pos + len(chunk)})
    yield Page([], {"head": target}, complete=True)


async def _cve(
    client: httpx.AsyncClient, cursor: dict, directory: Path
) -> AsyncIterator[Page]:
    target = cursor.get("target")
    if not target:
        ref = await get_json(client, f"{CVE_REPO}/git/ref/heads/main")
        target = ref["object"]["sha"]
    if not SHA.fullmatch(target):
        raise ValueError("Invalid CVE repository head")  # noqa: TRY003
    head = cursor.get("head")
    if target == head:
        yield Page([], {"head": head}, complete=True)
        return
    key = cursor.get("archive", "")
    if head and "archive" not in cursor:
        changes = await _compare(client, head, target)
        if changes is not None:
            async for page in _cve_delta(
                client,
                {"head": head, "offset": cursor.get("offset", 0), "target": target},
                changes,
            ):
                yield page
            return
    if not cached(directory, key):
        key, _ = await download(
            client,
            f"https://codeload.github.com/CVEProject/cvelistV5/tar.gz/{target}",
            directory,
        )
    state = {
        "target": target,
        "offset": cursor.get("offset", 0) if cursor.get("archive") == key else 0,
        "archive": key,
        "snapshot_id": target,
    }
    prune(directory, {key})
    async for page in _archive_pages(
        _cve_archive(directory / key, int(state["offset"])),
        state,
        {"head": target, "snapshot_id": target},
    ):
        yield page


async def _manifest_prefix(
    client: httpx.AsyncClient, directory: Path, since: str
) -> str:
    # The global index exceeds 150 MB and is reverse chronological. Pin only
    # the rows needed for this cycle so restarts cannot skip equal timestamps.
    await asyncio.to_thread(directory.mkdir, parents=True, exist_ok=True)
    temp = directory / "modified_id.csv.part"

    async def save(response: httpx.Response) -> str:
        digest = hashlib.sha256()
        with temp.open("wb") as output:
            async for line in response.aiter_lines():
                if not line.strip():
                    continue
                timestamp, _ = next(csv.reader([line]))
                if iso(timestamp) < since:
                    break
                data = (line + "\n").encode()
                digest.update(data)
                output.write(data)
        key = digest.hexdigest()
        temp.replace(directory / key)
        return key

    try:
        return await fetch(client, OSV + "/modified_id.csv", save)
    finally:
        temp.unlink(missing_ok=True)


def _manifest_rows(
    path: Path, offset: int, since: str
) -> Generator[tuple[int, str, str | None], None, None]:
    with path.open("rb") as fp:
        fp.seek(offset)
        for line in fp:
            if not line.strip():
                continue
            timestamp, name = next(csv.reader([line.decode("utf-8").strip()]))
            timestamp = iso(timestamp)
            if timestamp < since:
                break
            ecosystem, slash, key = name.partition("/")
            if not slash or not ecosystem or ecosystem in {".", ".."}:
                raise ValueError("Invalid OSV manifest path")  # noqa: TRY003
            target = None
            if OSV_ID.fullmatch(key):
                target = quote(ecosystem, safe="") + "/" + quote(key, safe="")
            else:
                logger.warning(f"CVE osv 跳过非法公告 ID {key!r}；manifest={name!r}")
            # Rejected IDs still advance the byte checkpoint and high watermark.
            yield fp.tell(), timestamp, target


class _MissingAdvisoryError(Exception):
    """A manifest record is absent from both the bucket and OSV's canonical API."""


async def _osv_record(client: httpx.AsyncClient, name: str) -> dict | None:
    key = name.partition("/")[2]
    for url in (f"{OSV}/{name}.json", f"https://api.osv.dev/v1/vulns/{key}"):
        try:
            return await get_json(client, url)
        except httpx.HTTPStatusError as error:
            if error.response.status_code != HTTPStatus.NOT_FOUND:
                raise
    return None


async def _osv_delta(
    client: httpx.AsyncClient, cursor: dict, directory: Path
) -> AsyncIterator[Page]:
    key = cursor.get("manifest", "")
    since = cursor["since"]
    pos = cursor.get("pos", 0)
    high = cursor.get("high", since)
    reconciled = cursor.get("reconciled", "")
    if not cached(directory, key):
        key = await _manifest_prefix(client, directory, since)
        pos, high = 0, since
    rows = _manifest_rows(directory / key, pos, since)
    try:
        while batch := await asyncio.to_thread(list, itertools.islice(rows, 12)):
            records = iter(
                await asyncio.gather(
                    *(_osv_record(client, name) for _, _, name in batch if name)
                )
            )
            facts = []
            for _, stamp, name in batch:
                high = max(stamp, high)
                if name is None:
                    continue
                record = next(records)
                key_id = name.partition("/")[2]
                if record is None:
                    if stamp > reconciled:
                        raise _MissingAdvisoryError(stamp)
                    ident = unquote(key_id)
                    facts.append(Fact(ident, ident, {"removed": True, "_aliases": []}))
                    continue
                if quote(record["id"], safe="") != key_id:
                    raise ValueError("OSV manifest identifier mismatch")  # noqa: TRY003
                facts.extend(osv_facts(record))
            yield Page(
                facts,
                {
                    "manifest": key,
                    "pos": batch[-1][0],
                    "since": since,
                    "high": high,
                    "reconciled": reconciled,
                },
            )
        prune(directory, {key})
        yield Page([], {"since": high, "reconciled": reconciled}, complete=True)
    finally:
        rows.close()


async def _osv(
    client: httpx.AsyncClient, cursor: dict, directory: Path
) -> AsyncIterator[Page]:
    if "since" in cursor:
        try:
            async for page in _osv_delta(client, cursor, directory):
                yield page
        except _MissingAdvisoryError as missing:
            cursor = {"reconciled": missing.args[0]}
        else:
            return
    key = cursor.get("archive", "")
    if not cached(directory, key):
        key, modified = await download(client, OSV + "/all.zip", directory)
        # GCS builds the dump over time. Replay a two-day overlap from object
        # publication; a missing Last-Modified falls back to the entire manifest.
        since = (
            iso((parsedate_to_datetime(modified) - timedelta(days=2)).isoformat())
            if modified
            else EPOCH
        )
        cursor = {
            "archive": key,
            "snapshot_id": key,
            "watermark": since,
            "offset": 0,
            "reconciled": cursor.get("reconciled", ""),
        }
    finish = {
        "since": cursor["watermark"],
        "snapshot_id": key,
        "reconciled": cursor.get("reconciled", ""),
    }
    prune(directory, {key})
    async for page in _archive_pages(
        _osv_archive(directory / key, int(cursor.get("offset", 0))), cursor, finish
    ):
        yield page


async def pages(
    source: str,
    cursor: dict,
    client: httpx.AsyncClient,
    cache_dir: Path,
    nvd_key: str | None,
) -> AsyncGenerator[Page, None]:
    """Yield batches with the exact state to commit alongside their facts."""
    directory = cache_dir / source
    match source:
        case "nvd":
            stream = _nvd(client, cursor, nvd_key)
        case "cve":
            stream = _cve(client, cursor, directory)
        case "kev":
            stream = _kev(client, cursor)
        case "epss":
            stream = _epss(client, cursor, directory)
        case "osv":
            stream = _osv(client, cursor, directory)
        case _:
            raise ValueError("Unknown vulnerability source")  # noqa: TRY003
    async for page in stream:
        yield page
