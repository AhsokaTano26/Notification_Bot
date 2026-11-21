"""Risk policy, asset unknowns, controls, expiry and late alias delivery receipts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from test_cve_identity import CVE, NOW, setup_store

from src.plugins.cve_intel.feed_records import osv_facts
from src.plugins.cve_intel.models import Fact, Page, aggregate
from src.plugins.cve_intel.risk import assess

if TYPE_CHECKING:
    from datetime import tzinfo
    from pathlib import Path

    import pytest


def asset(ident: str = "server") -> dict:
    return {
        "id": ident,
        "critical": True,
        "vulnerabilities": {
            CVE: {
                "affected": True,
                "reachable": True,
                "required_components": True,
                "evidence": "reviewed vendor package and deployment",
                "checked_at": datetime.now(UTC).isoformat(),
            }
        },
    }


def test_multiple_assets_keep_highest_risk_and_incomplete_assets_stay_unknown() -> None:
    item = aggregate(CVE, [("kev", CVE, {"kev": True})])
    assess(item, [asset(), {**asset("later"), "critical": False}])
    assert item.local_level == "P0" and item.level == "P0"
    missing = asset()
    missing["vulnerabilities"][CVE]["required_components"] = None
    assess(item, [missing])
    assert item.local_score is None and item.local_level == "待研判"
    # General KEV urgency still has an explicit reason, separate from local risk.
    assert item.level == "P1" and item.urgent


async def test_asset_change_can_escalate_without_score_change(tmp_path: Path) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    await queue.schedule(NOW)
    first = await queue.next_job("bot", NOW)
    assert first
    await queue.finish(first, "sent", NOW)
    await store.set_assets([asset()])
    await queue.schedule(NOW)
    escalated = await queue.next_job("bot", NOW)
    assert escalated and escalated.ident == CVE
    await queue.finish(escalated, "sent", NOW)
    await store.set_assets([asset(), {**asset("second"), "critical": False}])
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None


async def test_suppression_expires_and_resolved_requires_manual_reopen(
    tmp_path: Path,
) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("cve", Page([Fact(CVE, CVE, {"cvss": 8})], {}))
    await store.transition(CVE, "monitoring", "maintenance window", suppress_hours=1)
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None
    later = NOW + timedelta(hours=2)
    await queue.schedule(later)
    released = await queue.next_job("bot", later)
    assert released and released.ident == CVE
    await queue.finish(released, "sent", later)
    await store.transition(CVE, "resolved", "package verified patched")
    item = await store.lookup(CVE)
    assert item and item.lifecycle == "resolved" and not item.urgent
    assert any(row["action"] == "lifecycle" for row in await store.history(CVE))


async def test_alias_merge_inherits_already_sent_receipt(tmp_path: Path) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest(
        "osv",
        Page(
            osv_facts({"id": "GHSA-late", "affected": [{"package": {"name": "demo"}}]}),
            {},
        ),
    )
    # A generic alert was sent before the CVE alias arrived.
    await store.run(
        lambda db: db.execute(
            "INSERT INTO alert_receipts VALUES('bot','group',"
            "'GHSA-late','P1','already notified')"
        ).close(),
        write=True,
    )
    await store.ingest(
        "osv", Page(osv_facts({"id": "GHSA-late", "aliases": [CVE]}), {})
    )
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None


async def test_alias_merge_preserves_manual_resolution(tmp_path: Path) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("cve", Page([Fact(CVE, CVE, {"products": ["demo"]})], {}))
    await store.ingest("osv", Page(osv_facts({"id": "GHSA-resolved"}), {}))
    await store.transition("GHSA-resolved", "resolved", "patched and verified")
    await store.ingest(
        "osv", Page(osv_facts({"id": "GHSA-resolved", "aliases": [CVE]}), {})
    )
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    item = await store.lookup(CVE)
    assert item and item.lifecycle == "resolved" and not item.urgent
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None


async def test_alias_merge_coalesces_pending_jobs(tmp_path: Path) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("osv", Page(osv_facts({"id": "GHSA-pending"}), {}))
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    await queue.schedule(NOW)
    await store.run(
        lambda db: db.execute(
            "INSERT INTO deliveries(bot,grp,token,ident,body) VALUES('bot','group',"
            "'urgent/GHSA-pending/P1','GHSA-pending','')"
        ).close(),
        write=True,
    )
    await store.ingest(
        "osv", Page(osv_facts({"id": "GHSA-pending", "aliases": [CVE]}), {})
    )
    job = await queue.next_job("bot", NOW)
    assert job and job.ident == CVE
    await queue.finish(job, "sent", NOW)
    assert await queue.next_job("bot", NOW) is None


async def test_cancelled_unsent_alert_is_released_after_suppression(
    tmp_path: Path,
) -> None:
    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("kev", Page([Fact(CVE, CVE, {"kev": True})], {}))
    await queue.schedule(NOW)
    pending = await queue.next_job("bot", NOW)
    assert pending
    await store.transition(CVE, "monitoring", "waiting", suppress_hours=1)
    assert not await queue.eligible("bot", pending)
    await queue.finish(pending, "cancelled", NOW)
    await queue.initialize()  # Restart must not resurrect a cancelled reservation.
    later = NOW + timedelta(hours=2)
    await queue.schedule(later)
    resumed = await queue.next_job("bot", later)
    assert resumed and resumed.row_id == pending.row_id


async def test_unchanged_inventory_expires_without_authorizing_new_emergency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import risk
    from src.plugins.cve_intel import store as store_module

    store, queue = await setup_store(tmp_path / "intel.db")
    await store.ingest("cve", Page([Fact(CVE, CVE, {"cvss": 10})], {}))
    inventory = [asset()]
    await store.set_assets(inventory)

    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return (datetime.now(UTC) + timedelta(days=31)).astimezone(tz)

    monkeypatch.setattr(risk, "datetime", Clock)
    monkeypatch.setattr(store_module, "datetime", Clock)
    await store.set_assets(inventory)
    await queue.schedule(NOW + timedelta(days=31))
    job = await queue.next_job("bot", NOW + timedelta(days=31))
    assert job is None or not job.ident
