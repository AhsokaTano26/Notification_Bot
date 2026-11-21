"""Fetch a frozen seven-day public CVE cohort with resumable source evidence."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import quote

import httpx

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5"
OSV = "https://api.osv.dev/v1/vulns"
REDHAT = "https://access.redhat.com/hydra/rest/securitydata/cve"
PAGE_SIZE = 2000
CONCURRENCY = 12
MAX_LINKS = 50000
OSV_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,159}")
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")


def read(path: Path) -> Any:
    return json.loads(path.read_text())


def fail(message: str) -> NoReturn:
    raise RuntimeError(message)


def emit(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False), flush=True)  # noqa: T201


def response_object(response: httpx.Response) -> dict:
    body = response.json()
    if not isinstance(body, dict):
        message = "Expected an official JSON object"
        raise TypeError(message)
    return body


def write(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".part")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    temp.replace(path)


def cve_path(ident: str) -> str:
    _, year, number = ident.split("-")
    return f"cves/{year}/{number[:-3]}xxx/{ident}.json"


def ghsa_references(raw: Path) -> set[str]:
    links = set()
    for path in [*(raw / "cve").glob("*.json"), *raw.glob("nvd-*.json")]:
        if not path.name.endswith(".status.json"):
            links.update(GHSA.findall(path.read_text()))
    return links


class Fetcher:
    def __init__(self, directory: Path, client: httpx.AsyncClient) -> None:
        self.directory, self.client = directory, client
        self.counts: Counter = Counter()

    async def get(self, url: str, relative: str) -> dict | None:
        path = self.directory / relative
        status = path.with_suffix(path.suffix + ".status.json")
        if path.exists():
            return read(path)  # type: ignore[return-value]
        if status.exists() and read(status).get("status") == HTTPStatus.NOT_FOUND:
            return None
        error, code = "", 0
        for attempt in range(4):
            try:
                response = await self.client.get(url)
                code = response.status_code
                if code == HTTPStatus.NOT_FOUND:
                    break
                response.raise_for_status()
                body = response_object(response)
            except (httpx.HTTPError, ValueError, TypeError) as exc:
                error = type(exc).__name__
                await asyncio.sleep(2**attempt)
            else:
                write(path, body)
                write(
                    status,
                    {
                        "url": url,
                        "status": code,
                        "at": datetime.now(UTC).isoformat(),
                        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                    },
                )
                self.counts["ok"] += 1
                return body
        self.counts[str(code) if code else error] += 1
        write(
            status,
            {
                "url": url,
                "status": code,
                "error": error,
                "at": datetime.now(UTC).isoformat(),
            },
        )
        return None

    async def pool(
        self, items: list[tuple[str, str]], label: str, *, workers: int = CONCURRENCY
    ) -> None:
        queue = asyncio.Queue()
        for item in items:
            queue.put_nowait(item)
        done = 0

        async def worker() -> None:
            nonlocal done
            while not queue.empty():
                url, relative = queue.get_nowait()
                await self.get(url, relative)
                done += 1
                if done % 500 == 0 or done == len(items):
                    emit(
                        {
                            "stage": label,
                            "done": done,
                            "total": len(items),
                            "responses": self.counts,
                        }
                    )
                queue.task_done()
                await asyncio.sleep(0.04)

        await asyncio.gather(*(worker() for _ in range(workers)))


async def nvd(fetcher: Fetcher, window: dict) -> set[str]:
    ids = set()
    for mode, prefix in (("published", "pub"), ("modified", "lastMod")):
        start = 0
        seen = set()
        totals = []
        while True:
            params = {
                f"{prefix}StartDate": window["start"].replace("+00:00", ""),
                f"{prefix}EndDate": window["end"].replace("+00:00", ""),
                "resultsPerPage": PAGE_SIZE,
                "startIndex": start,
            }
            url = str(httpx.URL(NVD, params=params))
            body = await fetcher.get(url, f"nvd-{mode}-{start}.json")
            if body is None or body.get("startIndex") != start:
                fail("NVD pagination failed; cohort is incomplete")
            records = body["vulnerabilities"]
            totals.append(body["totalResults"])
            for row in records:
                ident = row["cve"]["id"]
                if ident in seen:
                    fail("NVD pagination repeated an identifier")
                seen.add(ident)
            start += len(records)
            if start >= body["totalResults"]:
                break
            if not records:
                fail("NVD returned a truncated page")
            await asyncio.sleep(6.2)
        write(
            fetcher.directory.parent / f"nvd-{mode}-coverage.json",
            {
                "expected": totals[-1],
                "received": len(seen),
                "totals_seen": totals,
                "ids": sorted(seen),
            },
        )
        if len(seen) != totals[-1] or len(set(totals)) != 1:
            fail("NVD total changed during pagination; repeat the frozen window")
        ids.update(seen)
    return ids


def delta_ids(directory: Path, window: dict) -> set[str]:
    start, end = (datetime.fromisoformat(window[k]) for k in ("start", "end"))
    found = {"new": set(), "updated": set()}
    logs = read(directory / "cve-delta-log.json")
    if datetime.fromisoformat(logs[-1]["fetchTime"]) > start:
        fail("CVE delta log does not cover the requested week")
    for batch in logs:
        if start <= datetime.fromisoformat(batch["fetchTime"]) <= end:
            for kind, values in found.items():
                values.update(row["cveId"] for row in batch[kind])
    write(
        directory.parent / "cve-log-coverage.json",
        {k: sorted(v) for k, v in found.items()},
    )
    return set.union(*found.values())


async def fetch_osv(
    fetcher: Fetcher, ids: list[str], raw: Path, directory: Path
) -> None:
    await fetcher.pool([(f"{OSV}/{i}", f"osv/{i}.json") for i in ids], "osv-primary")
    links = set()
    for ident in ids:
        path = raw / "osv" / f"{ident}.json"
        if not path.exists():
            continue
        row = read(path)
        links.update(
            i
            for kind in ("aliases", "upstream", "related")
            for i in row.get(kind, [])
            if isinstance(i, str) and not i.startswith("CVE-") and OSV_ID.fullmatch(i)
        )
    # CVE aliases need not themselves have an OSV primary record.
    links.update(await asyncio.to_thread(ghsa_references, raw))
    if len(links) > MAX_LINKS:
        fail("OSV graph exceeded explicit validation budget")
    write(
        directory / "osv-link-scope.json",
        {"ids": sorted(links), "depth": 1, "limit": MAX_LINKS},
    )
    await fetcher.pool(
        [(f"{OSV}/{quote(i, safe='')}", f"osv/{i}.json") for i in sorted(links)],
        "osv-linked",
    )


async def fetch_vendor(
    fetcher: Fetcher, ids: list[str], raw: Path, directory: Path
) -> None:
    targets = []
    for ident in ids:
        path = raw / "cve" / f"{ident}.json"
        if not path.exists():
            continue
        row = read(path)
        cna = row.get("containers", {}).get("cna", {})
        material = json.dumps(cna).lower()
        if (
            row.get("cveMetadata", {}).get("assignerShortName") == "Linux"
            or "redhat.com" in material
            or '"vendor": "red hat' in material
        ):
            targets.append(ident)
    write(
        directory / "vendor-scope.json",
        {
            "ids": targets,
            "rule": "Linux CNA or explicit Red Hat reference/vendor",
        },
    )
    await fetcher.pool(
        [(f"{REDHAT}/{i}.json", f"redhat/{i}.json") for i in targets],
        "redhat",
        workers=4,
    )


async def run(directory: Path, phase: str) -> None:
    window = read(directory / "window.json")
    raw = directory / "raw"
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(30, connect=10),
        follow_redirects=False,
        limits=httpx.Limits(max_connections=CONCURRENCY),
        headers={"User-Agent": "Notification-Bot-Validation/1.0"},
    ) as client:
        fetcher = Fetcher(raw, client)
        if phase == "nvd":
            ids = await nvd(fetcher, window)
            ids.update(delta_ids(raw, window))
            catalog = read(raw / "kev.json")
            ids.update(
                row["cveID"]
                for row in catalog["vulnerabilities"]
                if window["start"][:10] <= row["dateAdded"] <= window["end"][:10]
            )
            write(directory / "scope.json", {"ids": sorted(ids), "window": window})
            return
        ids = read(directory / "scope.json")["ids"]
        if phase == "cve":
            await fetcher.pool(
                [
                    (f"{RAW}/{window['cve_head']}/{cve_path(i)}", f"cve/{i}.json")
                    for i in ids
                ],
                "cve",
            )
        elif phase == "osv":
            await fetch_osv(fetcher, ids, raw, directory)
        elif phase == "vendor":
            await fetch_vendor(fetcher, ids, raw, directory)
        write(
            directory / f"fetch-{phase}-result.json",
            {"responses": fetcher.counts, "finished": datetime.now(UTC).isoformat()},
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("nvd", "cve", "osv", "vendor"))
    parser.add_argument(
        "--directory", type=Path, default=Path("artifacts/cve-live-week-20261121")
    )
    args = parser.parse_args()
    asyncio.run(run(args.directory, args.phase))
