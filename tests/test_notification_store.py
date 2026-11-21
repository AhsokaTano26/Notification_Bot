"""Exercise transactional queue invariants against a real SQLite file."""

# ruff: noqa: PLR2004

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from src.plugins.notification_core.config import Config
from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.store import (
    Admission,
    IdempotencyConflictError,
    QueueFullError,
    Store,
)

if TYPE_CHECKING:
    from pathlib import Path


def request(
    groups: tuple[str, ...] = ("g1",),
    *,
    key: str = "",
    body: str = "one",
    occurrence: str = "",
) -> Admission:
    return Admission(
        (Notification("generic", "Build", "ok", "🔵", body=body),),
        "setting",
        "bot",
        groups,
        key,
        occurrence,
    )


def test_atomic_limits_and_key_conflicts(tmp_path: Path) -> None:
    store = Store(Config(notification_db=tmp_path / "q", notification_max_jobs=2))
    store.initialize()
    ident = store.admit(request(key="event"), 10)
    assert store.admit(request(key="event"), 11) == ident
    with pytest.raises(IdempotencyConflictError):
        store.admit(request(key="event", body="two"), 11)
    with pytest.raises(IdempotencyConflictError):
        store.admit(request(("g2",), key="event"), 11)
    with pytest.raises(QueueFullError):
        store.admit(request(("g2", "g3")), 11)
    assert store.stats()["pending"] == 1
    small = Store(Config(notification_db=tmp_path / "small", notification_max_bytes=2))
    small.initialize()
    with pytest.raises(QueueFullError):
        small.admit(request(), 12)
    assert small.stats() == {}


def test_occurrence_overlap_preserves_confirmations(tmp_path: Path) -> None:
    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    first = store.admit(request(occurrence="cf:1"), 10)
    [job] = store.claim(2, 10, 10)
    assert store.begin(job, 10)
    assert store.finish(job, "sent", 11)
    second = store.admit(request(("g1", "g2"), occurrence="cf:1"), 12)
    assert store.receipt(first).status == "sent"
    assert store.receipt(second).targets["g1"] == {"sent": 1}
    assert [j.grp for j in store.claim(2, 12, 10)] == ["g2"]


def test_recovery_fencing_unknown_order_and_admin_retry(tmp_path: Path) -> None:
    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    ident = store.admit(request(body="x" * 2500), 0)
    [old] = store.claim(4, 0, 5)
    store.maintain(6)
    [current] = store.claim(4, 6, 5)
    assert not store.begin(old, 6)
    assert store.begin(current, 6)
    store.maintain(12)
    assert not store.finish(current, "sent", 12)
    assert store.receipt(ident).status == "unknown"
    assert store.claim(2, 12, 5) == []
    independent = store.admit(request(), 12)
    [other] = store.claim(2, 12, 5)
    assert store.begin(other, 12)
    assert store.finish(other, "sent", 12)
    assert store.receipt(independent).status == "sent"
    assert store.admin(ident, "retry", 13) == 1
    [again] = store.claim(4, 13, 5)
    assert again.id == old.id
    assert store.begin(again, 13)
    assert store.finish(again, "sent", 13)
    [next_page] = store.claim(4, 13, 5)
    assert next_page.id != again.id


def test_expiry_and_retention(tmp_path: Path) -> None:
    store = Store(
        Config(
            notification_db=tmp_path / "q", notification_ttl=5, notification_retention=7
        )
    )
    store.initialize()
    ident = store.admit(request(), 0)
    store.maintain(6)
    assert store.receipt(ident).status == "expired"
    store.maintain(14)
    with pytest.raises(KeyError):
        store.receipt(ident)


def test_admin_page_details_show_format_attempts_and_no_body(tmp_path: Path) -> None:
    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    receipt = store.admit(request(body="sensitive" * 400), 10)
    [job] = store.claim(1, 10, 10)
    assert store.begin(job, 10)
    assert store.finish(job, "unknown", 11)
    details = store.details(receipt, 1)
    assert [(row["page"], row["state"], row["attempts"]) for row in details] == [
        (1, "unknown", 1),
        (2, "waiting", 0),
    ]
    assert all(row["format"] == "markdown" for row in details)
    assert "sensitive" not in str(details)
    assert store.summary(20)["oldest_seconds"] == 10


def test_expired_claim_cannot_cancel_and_unknown_releases_quota(tmp_path: Path) -> None:
    store = Store(
        Config(
            notification_db=tmp_path / "q", notification_max_jobs=1, notification_ttl=10
        )
    )
    store.initialize()
    receipt = store.admit(request(), 0)
    [old] = store.claim(1, 0, 5)
    store.defer(old, 6, revoked=True)
    store.maintain(6)
    assert store.receipt(receipt).status == "pending"
    [fresh] = store.claim(1, 6, 5)
    assert store.begin(fresh, 7)
    assert store.finish(fresh, "unknown", 8)
    store.maintain(12)
    assert store.admit(request(), 13)
    assert store.receipt(receipt).status == "unknown"


def test_round_robin_and_retry_exhaustion(tmp_path: Path) -> None:
    store = Store(Config(notification_db=tmp_path / "q", notification_attempts=2))
    store.initialize()
    store.admit(request(("g1", "g2", "g3")), 1)
    alert = Admission(
        (Notification("kuma", "host", "up", "🟢"),), "setting", "bot", ("g4",)
    )
    receipt = store.admit(alert, 1)
    first = store.claim(2, 1, 5)
    [job] = [job for job in first if job.grp == "g4"]
    assert store.begin(job, 1)
    assert store.finish(job, "retry", 1)
    assert not any(j.grp == "g4" for j in store.claim(2, 1, 5))
    [again] = [j for j in store.claim(4, 2, 5) if j.grp == "g4"]
    assert store.begin(again, 2)
    assert store.finish(again, "retry", 2)
    assert store.receipt(receipt).status == "failed"


@pytest.mark.parametrize("before_rotation", ["pending", "revoked"])
def test_replacement_grant_keeps_frozen_prefix_and_old_receipt(
    tmp_path: Path,
    before_rotation: str,
) -> None:
    from dataclasses import replace

    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    original = replace(request(body="x" * 2500, occurrence="event"), route="cf/grant-a")
    old = store.admit(original, 10)
    [first] = store.claim(1, 10, 10)
    assert store.begin(first, 10) and store.finish(first, "sent", 10)
    if before_rotation == "revoked":
        [second] = store.claim(1, 11, 10)
        store.defer(second, 11, revoked=True)
    new = store.admit(replace(original, route="cf/grant-b", groups=("g1", "g2")), 12)
    delivered = []
    for _ in range(6):
        for job in store.claim(2, 12, 10):
            if job.route == "cf/grant-a":
                store.defer(job, 12, revoked=True)
            else:
                assert store.begin(job, 12) and store.finish(job, "sent", 12)
                delivered.append(job.grp)
    assert sorted(delivered) == ["g1", "g2", "g2"]
    assert store.receipt(old).targets == {"g1": {"sent": 1, "cancelled": 1}}
    assert store.receipt(new).targets == {"g1": {"sent": 2}, "g2": {"sent": 2}}
    assert [r["state"] for r in store.details(old, 1)] == ["sent", "cancelled"]


def test_replacement_grant_does_not_replay_inflight_or_unknown(tmp_path: Path) -> None:
    from dataclasses import replace

    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    req = replace(request(body="x" * 2500, occurrence="one"), route="cf/a")
    old = store.admit(req, 10)
    [job] = store.claim(1, 10, 10)
    assert store.begin(job, 10)
    new = store.admit(replace(req, route="cf/b"), 11)
    assert store.claim(3, 11, 10) == []
    assert store.finish(job, "unknown", 11)
    assert store.receipt(old).status == store.receipt(new).status == "unknown"
    assert store.claim(3, 12, 10) == []


@pytest.mark.parametrize(("receipts", "memberships"), [(2, 10), (10, 2)])
def test_retained_alias_quota_allows_existing_key_at_saturation(
    tmp_path: Path,
    receipts: int,
    memberships: int,
) -> None:
    from dataclasses import replace

    store = Store(
        Config.model_validate(
            {
                "notification_db": tmp_path / "q",
                "notification_max_jobs": 1,
                "notification_max_receipts": receipts,
                "notification_max_memberships": memberships,
                "notification_retention": 5,
            }
        )
    )
    store.initialize()
    req = request(key="first", occurrence="one")
    first = store.admit(req, 0)
    second = store.admit(replace(req, key="second"), 1)
    [job] = store.claim(1, 1, 10)
    assert store.begin(job, 1) and store.finish(job, "sent", 1)
    with pytest.raises(QueueFullError):
        store.admit(replace(req, key="third"), 2)
    assert store.admit(req, 2) == first
    assert store.admit(replace(req, key="second"), 2) == second
    with pytest.raises(IdempotencyConflictError):
        store.admit(replace(req, groups=("other",)), 2)
    store.maintain(7)
    assert store.admit(replace(req, key="third"), 7)


def test_metadata_capacity_rejects_whole_new_fanout(tmp_path: Path) -> None:
    store = Store(
        Config.model_validate(
            {"notification_db": tmp_path / "q", "notification_max_memberships": 1}
        )
    )
    store.initialize()
    with pytest.raises(QueueFullError):
        store.admit(request(("one", "two")), 0)
    assert store.stats() == {}
    assert store.admit(request(), 1)


@pytest.mark.parametrize("legacy", [False, True])
def test_rotation_only_reopens_pages_cancelled_by_revocation(
    tmp_path: Path, *, legacy: bool
) -> None:
    import sqlite3
    from contextlib import closing
    from dataclasses import replace

    config = Config(notification_db=tmp_path / "q")
    store = Store(config)
    store.initialize()
    req = replace(request(body="x" * 4900, occurrence="rotated"), route="cf/a")
    old = store.admit(req, 0)
    [page] = store.claim(1, 0, 10)
    assert store.begin(page, 0)
    assert store.admin(old, "cancel", 1) == 2
    assert store.finish(page, "retry", 1)
    [deferred] = store.claim(1, 3, 10)
    store.defer(deferred, 3, revoked=True)
    if legacy:
        # The prior release persisted grant cutoffs but no per-page cancellation reason.
        with closing(sqlite3.connect(config.notification_db)) as db, db:
            db.execute("ALTER TABLE jobs DROP COLUMN cancel_reason")
    restarted = Store(config)
    restarted.initialize()
    new = restarted.admit(replace(req, route="cf/b"), 4)
    [retry] = restarted.claim(3, 4, 10)
    assert retry.id == page.id and retry.route == "cf/b"
    assert restarted.begin(retry, 4) and restarted.finish(retry, "sent", 4)
    assert restarted.claim(3, 4, 10) == []
    assert restarted.receipt(new).targets == {"g1": {"sent": 1, "cancelled": 2}}
    assert restarted.receipt(old).targets == {"g1": {"cancelled": 3}}


@pytest.mark.parametrize("action", ["cancel", "retry"])
def test_retained_revoked_receipt_admin_noop(tmp_path: Path, action: str) -> None:
    store = Store(Config(notification_db=tmp_path / "q"))
    store.initialize()
    ident = store.admit(request(occurrence="event"), 0)
    [job] = store.claim(1, 0, 10)
    store.defer(job, 1, revoked=True)
    assert store.admin(ident, action, 2) == 0
    with pytest.raises(KeyError):
        store.admin("missing", action, 2)


def test_legacy_unrelated_grant_cutoff_cannot_reopen_admin_cancellation(
    tmp_path: Path,
) -> None:
    import sqlite3
    from contextlib import closing
    from dataclasses import replace

    config = Config(notification_db=tmp_path / "q", notification_retention=1)
    store = Store(config)
    store.initialize()
    req = replace(request(("g1", "g2"), occurrence="event"), route="cf/a")
    old = store.admit(req, 0)
    one_group = replace(req, route="cf/b", groups=("g1",))
    replacement = store.admit(one_group, 0)
    for job in store.claim(2, 0, 10):
        if job.grp == "g2":
            assert store.begin(job, 0) and store.finish(job, "unknown", 0)
        else:
            store.defer(job, 0, revoked=True)
    assert store.admin(replacement, "cancel", 0) == 1
    store.maintain(2)
    with pytest.raises(KeyError):
        store.receipt(replacement)
    assert store.receipt(old).targets["g1"] == {"cancelled": 1}
    with closing(sqlite3.connect(config.notification_db)) as db, db:
        db.execute("ALTER TABLE jobs DROP COLUMN cancel_reason")
    store.initialize()
    new = store.admit(replace(one_group, route="cf/c"), 3)
    assert store.receipt(new).targets == {"g1": {"cancelled": 1}}
    assert store.claim(2, 3, 10) == []
