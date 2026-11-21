"""Persistent incident state, decision audit and explicit suppression controls."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import sqlite3

    from .models import Bulletin

STATES = {"observed", "triaged", "monitoring", "mitigated", "resolved", "withdrawn"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
 id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'observed', suppressed_until TEXT NOT NULL DEFAULT '',
 reason TEXT NOT NULL DEFAULT '', change_kind TEXT NOT NULL DEFAULT 'observed');
CREATE TABLE IF NOT EXISTS assessments(
 id TEXT PRIMARY KEY, fingerprint TEXT, policy TEXT, level TEXT, urgent INTEGER,
 reason TEXT, score_low INTEGER, score_high INTEGER, local_score INTEGER,
 body TEXT NOT NULL);
"""


def project(db: sqlite3.Connection, item: Bulletin, at: str, *, added: bool) -> None:
    import json

    old = db.execute("SELECT * FROM incidents WHERE id=?", (item.ident,)).fetchone()
    historical = False
    if item.published:
        historical = datetime.fromisoformat(item.published) < datetime.fromisoformat(
            at
        ) - timedelta(days=30)
    elif item.ident.startswith("CVE-"):
        historical = int(item.ident.split("-")[1]) < datetime.fromisoformat(at).year
    kind = (
        "historical_product_advisory"
        if historical and added
        else "observed"
        if old is None
        else "evidence_updated"
    )
    state = "withdrawn" if item.withdrawn else old["state"] if old else "observed"
    if historical and not item.urgent:
        item.level = "P3" if item.cvss is not None else "待研判"
    db.execute(
        "INSERT INTO incidents(id,first_seen,last_seen,st"
        "ate,change_kind) VALUES(?,?,?,?,?) ON CONFLICT(i"
        "d) DO UPDATE SET last_seen=excluded.last_seen,st"
        "ate=excluded.state,change_kind=excluded.change_k"
        "ind",
        (item.ident, at, at, state, kind),
    )
    row = db.execute("SELECT * FROM incidents WHERE id=?", (item.ident,)).fetchone()
    item.first_seen, item.last_seen = row["first_seen"], row["last_seen"]
    item.lifecycle, item.change_kind = state, kind
    eligible_urgent, decision_reason = item.urgent, item.urgent_reason
    if state in {"mitigated", "resolved", "withdrawn"} or row["suppressed_until"] > at:
        item.urgent = False
        item.urgent_reason = "生命周期或人工抑制：" + (row["reason"] or state)
    body = json.dumps(
        {
            "technical": item.technical,
            "remediations": item.remediations,
            "conflicts": item.conflicts,
            "hashes": item.evidence_hashes,
            "assets": item.asset_findings,
            "missing": item.risk_missing,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    db.execute(
        "INSERT OR REPLACE INTO assessments VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            item.ident,
            item.fingerprint,
            item.policy,
            item.level,
            eligible_urgent,
            decision_reason,
            *item.score_range,
            item.local_score,
            body,
        ),
    )
