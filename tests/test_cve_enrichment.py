"""Vendor cross-checks use fixed official endpoints and preserve failure states."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from src.plugins.cve_intel.enrichment import Enricher
from src.plugins.cve_intel.feed_records import cve_fact
from src.plugins.cve_intel.models import Page
from src.plugins.cve_intel.store import Store

FIXTURES = Path(__file__).parent / "fixtures" / "cve_intel"


async def test_vendor_conflict_and_unfixed_images_are_retained(tmp_path: Path) -> None:
    ident = "CVE-2026-99304"
    store = Store(tmp_path / "intel.db")
    await store.init()
    await store.ingest(
        "cve",
        Page([cve_fact(json.loads((FIXTURES / f"{ident}.json").read_text()))], {}),
    )

    def serve(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "access.redhat.com"
        return httpx.Response(
            200, json=json.loads((FIXTURES / f"redhat-{ident}.json").read_text())
        )

    worker = Enricher(store)
    await worker.initialize()
    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        await worker.check(ident, client)
    item = await store.lookup(ident)
    assert item and item.conflicts
    assert {r["score"] for r in item.ratings if "score" in r} == {7.5, 9.8}
    assert any(
        r["kind"] == "container_image" and r["status"] == "Affected"
        for r in item.remediations
    )
    assert "Important" in str(item.ratings)
    assert item.source_checks["redhat"]["status"] == "ok"


async def test_source_failure_is_unknown_and_keeps_last_good_evidence(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "intel.db")
    await store.init()
    worker = Enricher(store)
    await worker.initialize()
    states = iter([200, 503, 503, 503, 503, 404])
    ident = "CVE-2026-99310"

    def serve(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            next(states),
            headers={"Retry-After": "0"},
            json=json.loads((FIXTURES / f"redhat-{ident}.json").read_text()),
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        await worker.check(ident, client)
        await worker.check(ident, client)
        item = await store.lookup(ident)
        assert item and item.source_checks["redhat"]["status"] == "unavailable"
        assert item.ratings
        await worker.check(ident, client)
        item = await store.lookup(ident)
        assert item and item.source_checks["redhat"]["status"] == "not_found"
        assert item.ratings
