"""Incremental, provenance-bearing identity graph; related is never transitive."""

from __future__ import annotations

import hashlib
import json
import re
from typing import TYPE_CHECKING

from .models import Fact, Page

if TYPE_CHECKING:
    import sqlite3

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SCHEMA = """
CREATE TABLE IF NOT EXISTS identity_edges(
 record_key TEXT, left_id TEXT, right_id TEXT, kind TEXT,
 PRIMARY KEY(record_key,left_id,right_id,kind)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS identity_left ON identity_edges(left_id,kind);
CREATE INDEX IF NOT EXISTS identity_right ON identity_edges(right_id,kind);
CREATE TABLE IF NOT EXISTS identity_map(
 alias TEXT COLLATE NOCASE, event_id TEXT,
 PRIMARY KEY(alias,event_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS alert_receipts(
 bot TEXT, grp TEXT, id TEXT, level TEXT, reason TEXT DEFAULT '',
 PRIMARY KEY(bot,grp,id,level)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS advisory_records(
 source TEXT, record_key TEXT, payload TEXT NOT NULL,
 PRIMARY KEY(source,record_key)) WITHOUT ROWID;
"""


def _component(db: sqlite3.Connection, start: str) -> set[str]:
    """Walk strong edges, stopping at CVE anchors to avoid product fanout."""
    found, pending = {start}, [start]
    while pending:
        node = pending.pop()
        if CVE.fullmatch(node) and node != start:
            continue
        for row in db.execute(
            "SELECT right_id FROM identity_edges WHERE left_i"
            "d=? AND kind IN ('aliases','upstream') "
            "UNION SELECT left_id FROM identity_edges WHERE r"
            "ight_id=? AND kind IN ('aliases','upstream')",
            (node, node),
        ):
            value = row[0]
            if value not in found:
                found.add(value)
                pending.append(value)
    return found


def _targets(db: sqlite3.Connection, key: str) -> list[str]:
    if CVE.fullmatch(key):
        return [key]
    members = _component(db, key)
    anchors = {v for v in members if CVE.fullmatch(v)}
    if not anchors:
        # A product advisory's direct related CVE is an attachment, not an
        # equivalence edge between every vulnerability mentioned in the bulletin.
        for member in members:
            for (value,) in db.execute(
                "SELECT right_id FROM identity_edges WHERE left_i"
                "d=? AND kind='related'",
                (member,),
            ):
                anchors.update(
                    [value]
                    if CVE.fullmatch(value)
                    else (v for v in _component(db, value) if CVE.fullmatch(v))
                )
    return sorted(anchors) or [min(members)]


def _inherit(db: sqlite3.Connection, old: str, new: str) -> None:
    if old == new or CVE.fullmatch(old):
        return
    db.execute(
        "INSERT OR IGNORE INTO alert_receipts SELECT bot,"
        "grp,?,level,reason FROM alert_receipts WHERE id="
        "?",
        (new, old),
    )
    db.execute("UPDATE history SET id=? WHERE id=?", (new, old))
    db.execute("UPDATE events SET id=? WHERE id=?", (new, old))
    tables = {
        r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
    }
    if "deliveries" in tables:
        db.execute("UPDATE deliveries SET ident=? WHERE ident=?", (new, old))
        db.execute(
            """UPDATE deliveries AS job SET state='cancelled'
            WHERE ident=? AND state IN ('pending','preparing') AND EXISTS(
              SELECT 1 FROM deliveries prior WHERE prior.bot=job.bot
              AND prior.grp=job.grp AND prior.ident=job.ident
              AND (prior.token LIKE '%/P0')=(job.token LIKE '%/P0')
              AND prior.row_id<job.row_id
              AND prior.state IN ('sent','sending','unknown','pending','preparing'))""",
            (new,),
        )
        for table, columns in (
            ("digest_items", "bot,grp"),
            ("summary_members", "bot,grp,token"),
        ):
            db.execute(
                f"INSERT OR IGNORE INTO {table} SELECT {columns},? "
                f"FROM {table} WHERE id=?",
                (new, old),
            )
            db.execute(f"DELETE FROM {table} WHERE id=?", (old,))
    if "incidents" in tables:
        prior = db.execute("SELECT * FROM incidents WHERE id=?", (old,)).fetchone()
        current = db.execute("SELECT * FROM incidents WHERE id=?", (new,)).fetchone()
        if prior and current:
            rank = {
                "observed": 0,
                "triaged": 1,
                "monitoring": 2,
                "withdrawn": 3,
                "mitigated": 4,
                "resolved": 5,
            }
            restrictive = (
                prior if rank[prior["state"]] > rank[current["state"]] else current
            )
            reason = restrictive["reason"]
            if prior["suppressed_until"] > current["suppressed_until"]:
                reason = prior["reason"] or reason
            db.execute(
                "UPDATE incidents SET state=?,reason=? WHERE id=?",
                (restrictive["state"], reason, new),
            )
        db.execute(
            "INSERT OR IGNORE INTO incidents SELECT ?,first_s"
            "een,last_seen,state,suppressed_until,reason,chan"
            "ge_kind FROM incidents WHERE id=?",
            (new, old),
        )
        db.execute(
            "UPDATE incidents SET first_seen=min(first_seen,c"
            "oalesce((SELECT first_seen FROM incidents WHERE "
            "id=?),first_seen)), suppressed_until=max(suppres"
            "sed_until,coalesce((SELECT suppressed_until FROM"
            " incidents WHERE id=?),'')) WHERE id=?",
            (old, old, new),
        )


def _edges(db: sqlite3.Connection, records: dict[str, Fact]) -> set[str]:
    affected: set[str] = set(records)
    for key, fact in records.items():
        affected.update(_component(db, key))
        db.execute("DELETE FROM identity_edges WHERE record_key=?", (key,))
        if not fact.data.get("removed"):
            for kind in ("aliases", "upstream", "related"):
                values = fact.data.get(
                    kind, fact.data.get("_aliases", []) if kind == "aliases" else []
                )
                db.executemany(
                    "INSERT OR IGNORE INTO identity_edges VALUES(?,?,?,?)",
                    (
                        (key, key, value, kind)
                        for value in values
                        if isinstance(value, str) and value != key
                    ),
                )
    for key in records:
        affected.update(_component(db, key))
    return affected


def normalize(db: sqlite3.Connection, page: Page) -> Page:
    records = {fact.key: fact for fact in page.facts}
    snapshot = page.cursor.get("snapshot_id", "")
    if snapshot and page.complete:
        for key, ident in db.execute(
            "SELECT record_key,id FROM facts WHERE source='osv' AND snapshot<>?",
            (snapshot,),
        ):
            if key not in records:
                records[key] = Fact(ident, key, {"removed": True})
    affected = _edges(db, records)
    # Only non-CVE nodes can need reassociation; CVE anchors never coalesce just
    # because a distribution advisory happens to cover both of them.
    keys = set(records)
    for member in affected:
        if not CVE.fullmatch(member):
            if db.execute(
                "SELECT 1 FROM facts WHERE source='osv' AND record_key=?", (member,)
            ).fetchone():
                keys.add(member)
            keys.update(
                r[0]
                for r in db.execute(
                    "SELECT DISTINCT record_key FROM identity_edges W"
                    "HERE left_id=? OR right_id=?",
                    (member, member),
                )
            )
    facts = [fact for key in sorted(keys) for fact in _reassociate(db, key, records)]
    for member in affected:
        if not CVE.fullmatch(member) and member not in keys:
            db.execute("DELETE FROM identity_map WHERE alias=?", (member,))
            db.executemany(
                "INSERT OR IGNORE INTO identity_map VALUES(?,?)",
                ((member, target) for target in _targets(db, member)),
            )
    return Page(facts, page.cursor, page.complete)


def _reassociate(
    db: sqlite3.Connection, key: str, records: dict[str, Fact]
) -> list[Fact]:
    previous = db.execute(
        "SELECT id,payload,snapshot FROM facts WHERE source='osv' AND record_key=?",
        (key,),
    ).fetchall()
    if key in records:
        data = records[key].data.copy()
    elif previous:
        data = json.loads(previous[0]["payload"])
        if data.get("_advisory_ref"):
            stored = db.execute(
                "SELECT payload FROM advisory_records WHERE source='osv' "
                "AND record_key=?",
                (key,),
            ).fetchone()
            if stored:
                data = json.loads(stored[0])
        data["_preserve_snapshot"] = previous[0]["snapshot"]
    else:
        return []
    targets = [] if data.get("removed") else _targets(db, key)
    data["_aliases"] = targets
    data.pop("identity_conflict", None)
    if len(targets) > 1:
        data["identity_conflict"] = (
            "一个公告关联多个CVE；保留独立事件，公告级范围需逐产品核查。"
        )
        data = _shared(db, key, data, targets)
    facts = []
    for old in previous:
        if old["id"] not in targets:
            facts.append(Fact(old["id"], key, data))
            if len(targets) == 1:
                _inherit(db, old["id"], targets[0])
    facts.extend(Fact(ident, key, data) for ident in targets)
    if not targets and not previous:
        facts.append(Fact(records[key].ident, key, data))
    db.execute("DELETE FROM identity_map WHERE alias=?", (key,))
    db.executemany(
        "INSERT OR IGNORE INTO identity_map VALUES(?,?)",
        ((key, target) for target in targets),
    )
    return facts


def _shared(db: sqlite3.Connection, key: str, data: dict, targets: list[str]) -> dict:
    """Store a product matrix once; incident projections retain its audit hash."""
    original = {
        k: v
        for k, v in data.items()
        if not k.startswith("_") and k != "identity_conflict"
    }
    payload = json.dumps(
        original, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    db.execute(
        "INSERT INTO advisory_records VALUES('osv',?,?) "
        "ON CONFLICT(source,record_key) DO UPDATE SET payload=excluded.payload "
        "WHERE payload<>excluded.payload",
        (key, payload),
    )
    compact = {
        k: data[k]
        for k in (
            "published",
            "modified",
            "withdrawn",
            "record_hash",
            "url",
            "severity",
        )
        if k in data
    }
    compact.update(
        {
            "_aliases": targets,
            "_advisory_ref": key,
            "identity_conflict": data["identity_conflict"],
            "advisory_hash": hashlib.sha256(
                json.dumps(
                    {
                        k: v
                        for k, v in original.items()
                        if k not in {"modified", "record_hash"}
                    },
                    sort_keys=True,
                    ensure_ascii=False,
                ).encode()
            ).hexdigest(),
            "advisory_scope": {
                "id": key,
                "cve_count": len(targets),
                "remediation_count": len(data.get("remediations", [])),
            },
        }
    )
    compact["ratings"] = [
        {**entry, "scope": "公告级评级，当前CVE适用性待核查"}
        for entry in data.get("ratings", [])[:16]
    ]
    if "_preserve_snapshot" in data:
        compact["_preserve_snapshot"] = data["_preserve_snapshot"]
    return compact
