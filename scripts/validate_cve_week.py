"""Replay acquired real weekly records through both policies without QQ or AI."""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import hashlib
import importlib
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn

from benchmark_cve import ROOT, load_modules

BATCH = 200
QQ_LIMIT = 1900
REQUIRED = (
    "原始编号",
    "关联公告",
    "漏洞原理",
    "触发条件",
    "攻击入口",
    "权限要求",
    "实际影响",
    "必需服务或组件",
    "受影响范围",
    "上游修复版本",
    "上游修复提交",
    "发行版修复软件包",
    "容器镜像修复状态",
    "来源评级",
    "证据可信度",
    "官方修复说明",
)


def read(path: Path) -> Any:
    return json.loads(path.read_text())


def fail(message: str) -> NoReturn:
    raise AssertionError(message)


def emit(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False), flush=True)  # noqa: T201


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2))


def records(directory: Path) -> list[dict]:
    return [
        read(p)
        for p in sorted(directory.glob("*.json"))
        if not p.name.endswith(".status.json")
    ]


def corpus(directory: Path) -> dict[str, list[dict]]:
    raw = directory / "raw"
    nvd = {}
    for path in sorted(raw.glob("nvd-*.json")):
        if path.name.endswith(".status.json"):
            continue
        for row in read(path)["vulnerabilities"]:
            cve = row["cve"]
            if cve["id"] not in nvd or cve.get("lastModified", "") > nvd[cve["id"]].get(
                "lastModified", ""
            ):
                nvd[cve["id"]] = cve
    osv = {}
    for row in records(raw / "osv"):
        if row["id"] not in osv or row.get("modified", "") >= osv[row["id"]].get(
            "modified", ""
        ):
            osv[row["id"]] = row
    source = {
        "cve": records(raw / "cve"),
        "nvd": list(nvd.values()),
        "osv": list(osv.values()),
        "redhat": records(raw / "redhat"),
    }
    ids = set(read(directory / "scope.json")["ids"])
    source["kev"] = [
        r for r in read(raw / "kev.json")["vulnerabilities"] if r["cveID"] in ids
    ]
    source["epss"] = []
    with gzip.open(raw / "epss-current.csv.gz", "rt") as fp:
        for row in csv.DictReader(line for line in fp if not line.startswith("#")):
            if row["cve"] in ids:
                source["epss"].append({"id": row["cve"], "epss": float(row["epss"])})
    return source


def parse(package: Any, source: dict[str, list[dict]]) -> tuple[dict, list]:
    result, errors = {}, []
    for name, rows in source.items():
        if name == "redhat" and not hasattr(package.feed_records, "redhat_fact"):
            continue
        facts = []
        for row in rows:
            try:
                if name == "epss":
                    facts.append(
                        package.models.Fact(row["id"], row["id"], {"epss": row["epss"]})
                    )
                elif name == "osv":
                    facts.extend(package.feed_records.osv_facts(row))
                else:
                    facts.append(getattr(package.feed_records, f"{name}_fact")(row))
            except Exception as exc:  # noqa: BLE001, PERF203 -- isolate source records
                errors.append(
                    {
                        "source": name,
                        "id": row.get(
                            "id",
                            row.get("cveMetadata", {}).get(
                                "cveId", row.get("name", "")
                            ),
                        ),
                        "error": type(exc).__name__,
                        "detail": str(exc)[:300],
                    }
                )
        result[name] = facts
    return result, errors


async def drain(
    package: Any, store: Any, queue: Any, now: datetime, *, current: bool
) -> list[dict]:
    result = []
    while True:
        await queue.schedule(now)
        while job := await queue.next_job("validation", now):
            if job.ident:
                item = await store.lookup(job.ident)
                valid = bool(item) and await queue.eligible("validation", job)
                record = {
                    "id": job.ident,
                    "eligible": valid,
                    "score": item.score if item else None,
                }
                if current and item:
                    reporter = importlib.import_module(f"{package.__name__}.reports")
                    body = reporter.notification(item)
                    record.update(
                        level=item.level,
                        reason=item.urgent_reason,
                        exploited=item.exploited,
                        disputed=item.disputed,
                        body=body,
                        length=len(body),
                    )
                    if valid and (
                        not item.exploited or item.disputed or item.withdrawn
                    ):
                        fail("An unsupported emergency was authorized without assets")
                    if len(body) > QQ_LIMIT:
                        fail("An automatic message exceeds the QQ limit")
                if valid:
                    result.append(record)
                await queue.finish(job, "sent" if valid else "cancelled", now)
            else:
                await queue.finish(job, "sent", now)
        caught_up = await store.run(
            lambda db: db.execute(
                "SELECT cursor >= COALESCE((SELECT max(seq) FROM events),0) "
                "FROM subscriptions WHERE bot='validation' AND grp='offline'"
            ).fetchone()[0]
        )
        if caught_up:
            return result


async def replay(
    package: Any, facts: dict, path: Path, now: datetime, *, current: bool
) -> dict:
    store = package.store.Store(path)
    await store.init()
    queue = package.delivery.Notifications(store, "Asia/Shanghai")
    await queue.initialize()
    for name in package.models.SOURCES:
        await store.ingest(name, package.models.Page([], {}, complete=True))
    await queue.configure("validation", "offline", "on", "")
    await drain(package, store, queue, now, current=current)
    alerts = []
    for name in ("cve", "nvd", "osv", "kev", "epss", "redhat"):
        rows = facts.get(name, [])
        for offset in range(0, len(rows), BATCH):
            await store.ingest(
                name, package.models.Page(rows[offset : offset + BATCH], {})
            )
            alerts.extend(await drain(package, store, queue, now, current=current))
        emit(
            {
                "stage": "replay",
                "policy": "new" if current else "old",
                "source": name,
                "facts": len(rows),
                "alerts": len(alerts),
            }
        )
    duplicate_jobs = [
        i for i, count in Counter(row["id"] for row in alerts).items() if count > 1
    ]
    if current and duplicate_jobs:
        fail("The new pipeline repeated a canonical emergency")
    # Persist all ordinary events until the next scheduled daily digest.
    pending_digest = await store.run(
        lambda db: db.execute("SELECT count(*) FROM digest_items").fetchone()[0]
    )
    next_day = (now + timedelta(days=1)).replace(
        hour=10, minute=0, second=0, microsecond=0
    )
    await queue.schedule(next_day)
    digest = []
    while job := await queue.next_job("validation", next_day):
        digest.append({"id": job.ident, "body": job.body})
        await queue.finish(job, "sent", next_day)
    # Reopen the same SQLite DB, then replay every real record in reverse order.
    reopened = package.store.Store(path)
    await reopened.init()
    queue = package.delivery.Notifications(reopened, "Asia/Shanghai")
    await queue.initialize()
    await queue.recover()
    for name, rows in facts.items():
        for offset in range(0, len(rows), BATCH):
            await reopened.ingest(
                name,
                package.models.Page(list(reversed(rows[offset : offset + BATCH])), {}),
            )
    repeated = await drain(package, reopened, queue, next_day, current=current)
    if current and repeated:
        fail("Restart/replay generated another emergency")
    output = {
        "events": (await reopened.stats())["total"],
        "immediate": alerts,
        "duplicate_ids": duplicate_jobs,
        "digest_events": pending_digest,
        "daily": digest,
        "restart_alerts": repeated,
    }
    if current:
        output.update(await inspect_reports(package, reopened))
    return output


async def inspect_reports(package: Any, reopened: Any) -> dict:
    output = {}
    output["levels"] = await reopened.run(
        lambda db: dict(
            db.execute("SELECT level,count(*) FROM assessments GROUP BY level")
        )
    )
    output["unscoped_advisories"] = await reopened.run(
        lambda db: [
            dict(r)
            for r in db.execute(
                "SELECT id,title,score FROM bulletins WHERE id NOT GLOB 'CVE-*' "
                "ORDER BY score DESC LIMIT 30"
            )
        ]
    )
    reporter = importlib.import_module(f"{package.__name__}.reports")
    ids = await reopened.run(
        lambda db: [
            r[0] for r in db.execute("SELECT id FROM bulletins ORDER BY score DESC,id")
        ]
    )
    coverage, report_errors = Counter(), []
    snapshots = []
    for ident in ids:
        item = await reopened.lookup(ident)
        report = reporter._render(item, reporter._evidence(item))
        missing = [label for label in REQUIRED if label not in report]
        if missing:
            report_errors.append({"id": ident, "missing": missing})
        coverage.update(
            {
                field: bool(item.technical.get(field))
                for field in (
                    "mechanism",
                    "trigger",
                    "entry",
                    "privileges",
                    "impact",
                    "components",
                    "mitigation",
                    "solution",
                )
            }
        )
        if item.conflicts or item.affected_components:
            snapshots.append(
                {
                    "id": ident,
                    "title": item.title,
                    "level": item.level,
                    "conflicts": item.conflicts,
                    "remediations": item.remediations,
                    "technical": item.technical,
                }
            )
    output["report_coverage"] = {
        "total": len(ids),
        "supported_fields": coverage,
        "missing_sections": report_errors,
    }
    output["technical_examples"] = snapshots[:30]
    if report_errors:
        fail("Reports omitted mandatory evidence sections")
    return output


def raw_urgent(source: dict[str, list[dict]]) -> set[str]:
    expected = {row["cveID"] for row in source["kev"]}
    excluded = {
        row["id"] for row in source["nvd"] if row.get("vulnStatus") == "Rejected"
    }
    for row in source["cve"]:
        meta = row["cveMetadata"]
        ident = meta["cveId"]
        cna = row.get("containers", {}).get("cna", {})
        if meta.get("state") == "REJECTED" or "disputed" in cna.get("tags", []):
            excluded.add(ident)
        for adp in row.get("containers", {}).get("adp", []):
            if (
                adp.get("providerMetadata", {}).get("orgId")
                != "134c704f-9b21-4f2e-91b3-4a467353bcc0"
            ):
                continue
            for metric in adp.get("metrics", []):
                other = metric.get("other", {})
                content = other.get("content", {})
                if (
                    other.get("type") == "ssvc"
                    and content.get("id") == ident
                    and content.get("role") == "CISA Coordinator"
                    and {"Exploitation": "active"} in content.get("options", [])
                ):
                    expected.add(ident)
    return expected - excluded


async def run(directory: Path) -> None:
    source = corpus(directory)
    window = read(directory / "window.json")
    now = datetime.fromisoformat(window["end"])
    label = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    output = directory / f"replay-{label}"
    output.mkdir()
    old = load_modules(f"week_old_{label}", "fbf46fc")
    new = load_modules(f"week_new_{label}", None)
    old_facts, old_errors = parse(old, source)
    new_facts, new_errors = parse(new, source)
    write(directory / "parse-errors.json", {"old": old_errors, "new": new_errors})
    if new_errors:
        fail(f"New parser failed on {len(new_errors)} real records")
    results = {
        "window": window,
        "records": {k: len(v) for k, v in source.items()},
        "parse_errors": {"old": len(old_errors), "new": len(new_errors)},
        "database_directory": str(output),
    }
    for name, package, facts in (("before", old, old_facts), ("after", new, new_facts)):
        results[name] = await replay(
            package, facts, output / f"{name}.sqlite3", now, current=name == "after"
        )
        write(directory / "results.json", results)
    published = [
        row for row in source["cve"] if row["cveMetadata"].get("datePublished")
    ]
    start = datetime.fromisoformat(window["start"])
    end = datetime.fromisoformat(window["end"])
    dates = {
        row["cveMetadata"]["cveId"]: datetime.fromisoformat(
            row["cveMetadata"]["datePublished"]
        )
        for row in published
    }
    results["disclosure_cohorts"] = {
        "first_disclosed_in_window": sum(
            start <= date <= end for date in dates.values()
        ),
        "historical_disclosure_before_window": sum(
            date < start for date in dates.values()
        ),
        "no_disclosure_date": len(source["cve"]) - len(published),
    }
    old_alerts = {row["id"] for row in results["before"]["immediate"]}
    new_alerts = {row["id"] for row in results["after"]["immediate"]}
    results["historical_alerts"] = {
        "before": sorted(i for i in old_alerts if i in dates and dates[i] < start),
        "after": sorted(i for i in new_alerts if i in dates and dates[i] < start),
    }
    expected = raw_urgent(source)
    results["urgent_oracle"] = {
        "expected": sorted(expected),
        "missing": sorted(expected - new_alerts),
        "unexpected": sorted(new_alerts - expected),
    }
    manifest = [
        {
            "file": str(path.relative_to(directory)),
            "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted((directory / "raw").rglob("*"))
        if path.is_file()
    ]
    write(directory / "evidence-manifest.json", manifest)
    write(directory / "results.json", results)
    if expected != new_alerts:
        fail("Live source confirmations and emergency routing disagree")
    emit(
        {
            "finished": True,
            "records": results["records"],
            "before_alerts": len(results["before"]["immediate"]),
            "after_alerts": len(results["after"]["immediate"]),
            "after_restart_alerts": len(results["after"]["restart_alerts"]),
        }
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--directory", type=Path, default=ROOT / "artifacts/cve-live-week-20261121"
    )
    asyncio.run(run(parser.parse_args().directory))
