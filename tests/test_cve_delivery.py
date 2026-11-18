"""Exercise subscriptions, bootstrap, digest cutoffs and durable delivery."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from src.plugins.cve_intel import delivery
from src.plugins.cve_intel.models import SOURCES, Fact, Page
from src.plugins.cve_intel.store import Store

NOW = datetime(2026, 11, 18, 10, 1, tzinfo=UTC)
ID = "CVE-2026-12345"


async def put(store: Store, ident: str, day: datetime, vendor: str = "Example") -> None:
    await store.ingest(
        "cve",
        Page(
            [
                Fact(
                    ident,
                    ident,
                    {
                        "vendors": [vendor],
                        "products": ["Widget"],
                        "published": day.isoformat(),
                        "cvss": 8.0,
                    },
                )
            ],
            {},
        ),
    )


async def kev(store: Store, ident: str, day: datetime) -> None:
    await store.ingest(
        "kev",
        Page([Fact(ident, ident, {"kev": True, "kev_date": day.isoformat()})], {}),
    )


@pytest.fixture
async def queue(tmp_path: Path) -> delivery.Notifications:
    store = Store(tmp_path / "cve.db")
    await store.init()
    q = delivery.Notifications(store, "Asia/Shanghai")
    await q.initialize()
    await q.configure("bot", "group", "on", "")
    return q


async def finish(store: Store) -> None:
    for source in SOURCES:
        await store.ingest(source, Page([], {"done": True}, complete=True))


async def test_bootstrap_waits_for_every_source_and_filters_per_group(
    queue: delivery.Notifications,
) -> None:
    await queue.configure("bot", "group", "vendor", "example")
    await put(queue.store, ID, NOW)
    await kev(queue.store, ID, NOW)
    await put(queue.store, "CVE-2026-20001", NOW, "Elsewhere")
    await kev(queue.store, "CVE-2026-20001", NOW)
    await put(queue.store, "CVE-2024-19999", NOW - timedelta(days=100))
    await kev(queue.store, "CVE-2024-19999", NOW - timedelta(days=90))
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None
    await finish(queue.store)
    await queue.schedule(NOW)
    job = await queue.next_job("bot", NOW)
    assert job and ID in job.body
    assert "CVE-2026-20001" not in job.body and "CVE-2024" not in job.body
    await queue.finish(job, "sent", NOW)
    await queue.schedule(NOW + timedelta(days=1))
    assert await queue.next_job("bot", NOW + timedelta(days=1)) is None


async def test_escalation_suppresses_digest_and_known_rejection_retries(
    queue: delivery.Notifications,
) -> None:
    await finish(queue.store)
    await queue.schedule(NOW)
    job = await queue.next_job("bot", NOW)
    assert job
    await queue.finish(job, "sent", NOW)
    await put(queue.store, ID, NOW)
    await queue.schedule(NOW)
    await kev(queue.store, ID, NOW)
    await queue.schedule(NOW)
    urgent = await queue.next_job("bot", NOW)
    assert urgent and urgent.ident == ID
    assert await queue.next_job("bot", NOW) is None
    await queue.finish(urgent, "retry", NOW, delay=60)
    later = NOW + timedelta(minutes=2)
    assert await queue.next_job("bot", NOW) is None
    retry = await queue.next_job("bot", later)
    assert retry and retry.row_id == urgent.row_id
    await queue.finish(retry, "sent", later)
    await queue.schedule(later + timedelta(days=1))
    assert await queue.next_job("bot", later + timedelta(days=1)) is None


async def test_daily_backlog_and_subscription_cancellation(
    queue: delivery.Notifications,
) -> None:
    await finish(queue.store)
    await queue.schedule(NOW)
    initial = await queue.next_job("bot", NOW)
    assert initial
    await queue.finish(initial, "sent", NOW)
    await put(queue.store, ID, NOW)
    await queue.schedule(NOW)
    tomorrow = NOW + timedelta(days=1)
    await queue.schedule(tomorrow)
    digest = await queue.next_job("bot", tomorrow)
    assert digest and "日报" in digest.body and ID in digest.body
    await queue.finish(digest, "unknown", tomorrow)
    await queue.schedule(tomorrow + timedelta(days=1))
    assert await queue.next_job("bot", tomorrow + timedelta(days=1)) is None
    with pytest.raises(ValueError):
        await queue.configure("bot", "group", "time", "24:59")
    await queue.configure("bot", "group", "off", "")
    await put(queue.store, "CVE-2026-22222", NOW)
    await kev(queue.store, "CVE-2026-22222", NOW)
    await queue.schedule(tomorrow)
    assert await queue.next_job("bot", tomorrow) is None


async def test_restart_recovers_unsent_but_preserves_ambiguous_result(
    queue: delivery.Notifications,
) -> None:
    await finish(queue.store)
    await queue.schedule(NOW)
    prepared = await queue.next_job("bot", NOW)
    assert prepared
    await queue.recover()
    resumed = await queue.next_job("bot", NOW)
    assert resumed and resumed.row_id == prepared.row_id
    await queue.sending(resumed)
    await queue.recover()
    assert await queue.next_job("bot", NOW) is None
    assert "结果待核对 1" in await queue.configure("bot", "group", "show", "")


async def test_quality_update_to_already_summarized_critical_does_not_alert_again(
    queue: delivery.Notifications,
) -> None:
    await put(queue.store, ID, NOW)
    await kev(queue.store, ID, NOW)
    await finish(queue.store)
    await queue.schedule(NOW)
    initial = await queue.next_job("bot", NOW)
    assert initial and ID in initial.body
    await queue.finish(initial, "sent", NOW)
    await put(queue.store, ID, NOW, vendor="Improved vendor spelling")
    await queue.schedule(NOW)
    assert await queue.next_job("bot", NOW) is None


async def test_pending_digest_rechecks_filters_and_withdrawals(
    queue: delivery.Notifications,
) -> None:
    await finish(queue.store)
    await queue.schedule(NOW)
    initial = await queue.next_job("bot", NOW)
    assert initial
    await queue.finish(initial, "sent", NOW)
    await put(queue.store, ID, NOW)
    await put(queue.store, "CVE-2026-23456", NOW, "Other")
    await put(queue.store, "CVE-2026-34567", NOW)
    tomorrow = NOW + timedelta(days=1)
    await queue.schedule(tomorrow)
    await queue.configure("bot", "group", "vendor", "Example")
    await queue.store.ingest(
        "cve", Page([Fact("CVE-2026-34567", "CVE-2026-34567", {"withdrawn": True})], {})
    )
    digest = await queue.next_job("bot", tomorrow)
    assert digest and ID in digest.body
    assert "CVE-2026-23456" not in digest.body
    assert "CVE-2026-34567" not in digest.body


async def test_epss_change_crossing_personal_threshold_reaches_digest(
    queue: delivery.Notifications,
) -> None:
    await queue.configure("bot", "group", "threshold", "60")
    await put(queue.store, ID, NOW)
    await finish(queue.store)
    await queue.schedule(NOW)
    welcome = await queue.next_job("bot", NOW)
    assert welcome
    await queue.finish(welcome, "sent", NOW)
    await queue.store.ingest("epss", Page([Fact(ID, ID, {"epss": 0.2})], {}))
    next_day = NOW + timedelta(days=1)
    await queue.schedule(next_day)
    digest = await queue.next_job("bot", next_day)
    assert digest and ID in digest.body


async def test_first_scheduler_tick_does_not_deliver_one_cve_twice(
    queue: delivery.Notifications,
) -> None:
    await finish(queue.store)
    await put(queue.store, ID, NOW)
    await kev(queue.store, ID, NOW)
    await queue.schedule(NOW)
    welcome = await queue.next_job("bot", NOW)
    assert welcome and not welcome.ident and ID in welcome.body
    await queue.finish(welcome, "sent", NOW)
    assert await queue.next_job("bot", NOW) is None
