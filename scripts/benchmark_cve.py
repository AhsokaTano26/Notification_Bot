"""Compare independent CVE hot paths against a local Git revision, without QQ."""

from __future__ import annotations

import argparse
import importlib.util
import json
import statistics
import subprocess
import sys
import tempfile
import time
import types
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MODULES = ROOT / "src/plugins/cve_intel"


def load_modules(name: str, revision: str | None) -> types.ModuleType:
    package = types.ModuleType(name)
    package.__path__ = [str(MODULES)]
    sys.modules[name] = package
    for module_name in ("models", "feed_records", "feeds", "store", "delivery"):
        path = MODULES / f"{module_name}.py"
        if revision is None:
            source = path.read_text()
        else:
            source = subprocess.check_output(
                ["git", "show", f"{revision}:src/plugins/cve_intel/{module_name}.py"],
                cwd=ROOT,
                text=True,
            )
        spec = importlib.util.spec_from_loader(f"{name}.{module_name}", loader=None)
        if spec is None:
            raise RuntimeError
        module = importlib.util.module_from_spec(spec)
        module.__file__ = str(path)
        sys.modules[module.__name__] = module
        setattr(package, module_name, module)
        exec(compile(source, str(path), "exec"), module.__dict__)
    return package


def emit(**values: Any) -> None:
    print(json.dumps(values, ensure_ascii=False))  # noqa: T201


def make_archive(path: Path, records: int) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for index in range(records):
            ident = f"ABC-{index}"
            row = {
                "id": ident,
                "modified": "2026-11-21T00:00:00Z",
                "affected": [
                    {
                        "package": {"name": "demo", "ecosystem": "PyPI"},
                        "versions": [f"1.{v}" for v in range(20)],
                    }
                ],
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                ],
            }
            archive.writestr(f"{ident}.json", json.dumps(row))


def recovery(
    package: types.ModuleType, path: Path, records: int, *, optimized: bool
) -> dict[str, Any]:
    samples = []
    ident = ""
    for _ in range(3):
        started = time.process_time()
        stream = (
            package.feeds._osv_archive(path, committed=records - 1)
            if optimized
            else package.feeds._osv_archive(path)
        )
        try:
            package.feeds._skip(stream, records - 1)
            ident = next(stream)[0].ident
        finally:
            stream.close()
        samples.append((time.process_time() - started) * 1000)
    return {"median_cpu_ms": statistics.median(samples), "last_ident": ident}


def aggregation(package: types.ModuleType) -> dict[str, Any]:
    evidence = [
        (
            "cve",
            "CVE-2025-1234",
            {
                "products": ["Demo"],
                "versions": [f"Demo 1.{v}" for v in range(32)],
                "cvss": 8.0,
            },
        ),
        ("epss", "CVE-2025-1234", {"epss": 0.4}),
    ]
    samples = []
    item = None
    for _ in range(3):
        started = time.process_time()
        for _ in range(1000):
            item = package.models.aggregate("CVE-2025-1234", evidence)
        samples.append((time.process_time() - started) * 1000)
    assert item is not None
    return {
        "median_cpu_ms": statistics.median(samples),
        "fingerprint": item.fingerprint,
        "projection": [item.ident, item.score, item.products, item.versions],
    }


async def database(
    current: types.ModuleType, previous: types.ModuleType, path: Path, rows: int
) -> None:
    store = current.store.Store(path)
    await store.init()

    def seed(db: Any) -> None:
        db.executemany(
            "INSERT INTO bulletins VALUES(?,?,?,?,?,?,?,?,?,?)",
            (
                (
                    f"CVE-2025-{10000 + index}",
                    index % 101,
                    "2025-01-01T00:00:00.000000+00:00",
                    "nginx vulnerability"
                    if index % 1000 == 0
                    else "Demo vulnerability",
                    '["Example"]',
                    '["nginx"]' if index % 1000 == 0 else '["Demo"]',
                    0,
                    "",
                    "2025-01-01T00:00:00.000000+00:00",
                    "fixture",
                )
                for index in range(rows)
            ),
        )

    await store.run(seed, write=True)
    legacy = previous.store.Store(path)
    for label, instance in (("previous", legacy), ("current", store)):
        samples = []
        result: dict[str, Any] = {}
        for _ in range(10):
            started = time.perf_counter()
            result = await instance.stats()
            samples.append((time.perf_counter() - started) * 1000)
        assert result["total"] == rows
        emit(
            benchmark="stats",
            variant=label,
            rows=rows,
            median_ms=statistics.median(samples),
        )
    if not hasattr(store, "optimize"):
        return
    started = time.perf_counter()
    await store.optimize()
    emit(
        benchmark="build_search_index", rows=rows, seconds=time.perf_counter() - started
    )
    term = "nginx"
    predicate = (
        "withdrawn=0 AND (instr(lower(id),lower(?)) OR instr(lower(title),lower(?)) "
        "OR instr(lower(vendors),lower(?)) OR instr(lower(products),lower(?)))"
    )

    def full_scan(db: Any) -> list[str]:
        return [
            row[0]
            for row in db.execute(
                f"SELECT id FROM bulletins WHERE {predicate} "
                "ORDER BY score DESC,published DESC,id LIMIT 10",
                (term,) * 4,
            )
        ]

    reference = []
    baseline: list[str] = []
    for _ in range(10):
        started = time.perf_counter()
        baseline = await store.run(full_scan)
        reference.append((time.perf_counter() - started) * 1000)
    samples = []
    search_results: list[Any] = []
    for _ in range(10):
        started = time.perf_counter()
        search_results = await store.search(term)
        samples.append((time.perf_counter() - started) * 1000)
    assert [item.ident for item in search_results] == baseline
    emit(
        benchmark="indexed_search",
        rows=rows,
        term=term,
        median_ms=statistics.median(samples),
        full_scan_ms=statistics.median(reference),
        ordered_results_equal=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="9a7c649")
    parser.add_argument("--records", type=int, default=10000)
    parser.add_argument("--rows", type=int, default=50000)
    args = parser.parse_args()
    if args.records < 1 or args.rows < 1:
        parser.error("record and row counts must be positive")
    current = load_modules("cve_bench_current", None)
    previous = load_modules("cve_bench_previous", args.baseline)
    with tempfile.TemporaryDirectory(prefix="notification-cve-bench-") as directory:
        path = Path(directory)
        make_archive(path / "osv.zip", args.records)
        results = []
        projections = []
        for label, package in (("previous", previous), ("current", current)):
            result = recovery(
                package, path / "osv.zip", args.records, optimized=label == "current"
            )
            results.append(result)
            emit(
                benchmark="archive_resume",
                variant=label,
                records=args.records,
                **result,
            )
            aggregated = aggregation(package)
            projections.append(aggregated["projection"])
            emit(
                benchmark="aggregation",
                variant=label,
                calls=1000,
                **aggregated,
            )
        assert results[0]["last_ident"] == results[1]["last_ident"]
        # Evidence/policy schema upgrades intentionally change the full fingerprint.
        assert projections[0] == projections[1]
        import asyncio

        asyncio.run(database(current, previous, path / "intel.sqlite3", args.rows))


if __name__ == "__main__":
    main()
