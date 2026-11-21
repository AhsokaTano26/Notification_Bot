"""Transactional advisory evidence, projections and notification events."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING, Any

from filelock import AsyncFileLock

from . import identity, lifecycle, risk, search_index
from .models import (
    EVIDENCE_SOURCES,
    SOURCES,
    URGENT_SCORE,
    Bulletin,
    Evidence,
    Listing,
    Page,
    aggregate,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

_BATCH = 400  # Below the variable limit even on older SQLite builds.
_BUSY_SECONDS = 60
MAX_SUPPRESSION_HOURS = 8760
_LOG = logging.getLogger(__name__)
_AUDIT_FIELDS = {
    "cvss": "CVSS",
    "epss": "EPSS",
    "score": "风险分",
    "kev": "KEV",
    "kev_date": "KEV 收录时间",
    "withdrawn": "撤回",
    "exploited": "已知利用",
    "fixes": "修复版本",
    "versions": "受影响版本",
    "products": "产品",
    "vendors": "厂商",
    "weaknesses": "弱点类型",
    "published": "发布时间",
    "vector": "CVSS 向量",
    "remediations": "分层修复信息",
    "descriptions": "技术证据",
    "severity": "厂商评级",
    "statement": "厂商适用条件",
    "aliases": "等价编号",
    "related": "关联公告",
    "advisory_hash": "共享公告内容",
    "mitigation": "缓解措施",
    "official_solutions": "官方修复说明",
    "deployment_conditions": "部署条件",
    "component_requirements": "受影响组件限定",
}
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    source TEXT PRIMARY KEY, cursor TEXT NOT NULL DEFAULT '{}',
    ready INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL DEFAULT '',
    count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS facts (
    id TEXT NOT NULL, source TEXT NOT NULL, record_key TEXT NOT NULL,
    payload TEXT NOT NULL, snapshot TEXT NOT NULL,
    PRIMARY KEY(id,source,record_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fact_keys ON facts(source,record_key);
CREATE TABLE IF NOT EXISTS bulletins (
    id TEXT PRIMARY KEY, score INTEGER NOT NULL, published TEXT NOT NULL,
    title TEXT NOT NULL, vendors TEXT NOT NULL, products TEXT NOT NULL,
    withdrawn INTEGER NOT NULL, latest_event TEXT NOT NULL,
    bootstrap_date TEXT NOT NULL, fingerprint TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS by_publication ON bulletins(published DESC,id);
CREATE INDEX IF NOT EXISTS by_bootstrap ON bulletins(bootstrap_date DESC,id);
CREATE INDEX IF NOT EXISTS bulletin_id_case ON bulletins(id COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY, id TEXT NOT NULL, source TEXT NOT NULL,
    record_key TEXT NOT NULL, at TEXT NOT NULL, action TEXT NOT NULL,
    changes TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS history_by_id ON history(id COLLATE NOCASE,at DESC,seq DESC);
CREATE TABLE IF NOT EXISTS epss_history (
    id TEXT COLLATE NOCASE NOT NULL, day INTEGER NOT NULL, at TEXT NOT NULL,
    old_epss REAL, new_epss REAL, old_score INTEGER NOT NULL,
    new_score INTEGER NOT NULL,
    PRIMARY KEY(id,day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS epss_retention ON epss_history(day);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, score INTEGER NOT NULL,
    previous INTEGER NOT NULL, created TEXT NOT NULL
);
"""
_UPSERT = """
INSERT INTO bulletins(id,score,published,title,vendors,products,withdrawn,
                      latest_event,bootstrap_date,fingerprint)
VALUES (?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
    score=excluded.score, published=excluded.published, title=excluded.title,
    vendors=excluded.vendors, products=excluded.products, withdrawn=excluded.withdrawn,
    latest_event=excluded.latest_event, bootstrap_date=excluded.bootstrap_date,
    fingerprint=excluded.fingerprint
"""
_COUNT_PENDING = "SELECT 1 FROM meta WHERE key='bulletin_count_pending'"
_COUNT_TOTAL = "SELECT CAST(value AS INTEGER) FROM meta WHERE key='bulletin_total'"
_COUNT_TRIGGERS = (
    """CREATE TRIGGER IF NOT EXISTS cve_bulletin_count_insert
    AFTER INSERT ON bulletins BEGIN
      UPDATE meta SET value=CAST(value AS INTEGER)+1 WHERE key='bulletin_total';
    END""",
    """CREATE TRIGGER IF NOT EXISTS cve_bulletin_count_delete
    AFTER DELETE ON bulletins BEGIN
      UPDATE meta SET value=CAST(value AS INTEGER)-1 WHERE key='bulletin_total';
    END""",
)


def _count_baseline(db: sqlite3.Connection) -> int | None:
    if db.execute(_COUNT_PENDING).fetchone() is None:
        return None
    # While pending, bulletin_total accumulates the signed change since startup.
    # Both terms come from the same WAL read snapshot, leaving the writer free.
    return db.execute(
        f"SELECT (SELECT count(*) FROM bulletins) - ({_COUNT_TOTAL})"
    ).fetchone()[0]


def _publish_count(db: sqlite3.Connection, baseline: int) -> None:
    db.execute(
        "UPDATE meta SET value=CAST(value AS INTEGER)+? WHERE key='bulletin_total' "
        f"AND EXISTS ({_COUNT_PENDING})",
        (baseline,),
    )
    db.execute("DELETE FROM meta WHERE key='bulletin_count_pending'")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _markers(items: list[str]) -> str:
    return ",".join("?" for _ in items)


def _evidence(db: sqlite3.Connection, ids: list[str]) -> dict[str, list[Evidence]]:
    result: dict[str, list[Evidence]] = defaultdict(list)
    for ident, source, key, payload in db.execute(
        f"SELECT id,source,record_key,payload FROM facts WHERE id IN ({_markers(ids)})",
        ids,
    ):
        result[ident].append((source, key, json.loads(payload)))
    return result


def _load(db: sqlite3.Connection, ids: list[str]) -> list[Bulletin]:
    result: list[Bulletin] = []
    for offset in range(0, len(ids), _BATCH):
        chunk = ids[offset : offset + _BATCH]
        facts = _evidence(db, chunk)
        for ident in chunk:
            if ident not in facts:
                continue
            item = aggregate(ident, facts[ident])
            _asset_risk(db, item)
            row = db.execute("SELECT * FROM incidents WHERE id=?", (ident,)).fetchone()
            if row:
                item.first_seen, item.last_seen = row["first_seen"], row["last_seen"]
                item.lifecycle, item.change_kind = row["state"], row["change_kind"]
                if (
                    item.change_kind == "historical_product_advisory"
                    and not item.urgent
                ):
                    item.level = "P3" if item.cvss is not None else "待研判"
                if (
                    row["state"] in {"mitigated", "resolved", "withdrawn"}
                    or row["suppressed_until"] > datetime.now(UTC).isoformat()
                ):
                    item.urgent = False
                    item.urgent_reason = "生命周期或人工抑制：" + (
                        row["reason"] or row["state"]
                    )
            item.source_checks = {
                r["source"]: {"ready": bool(r["ready"]), "updated": r["updated"]}
                for r in db.execute("SELECT source,ready,updated FROM sources")
            }
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name='enrichment_checks'"
            ).fetchone():
                for check in db.execute(
                    "SELECT source,checked,status,error FROM enrichme"
                    "nt_checks WHERE id=?",
                    (ident,),
                ):
                    item.source_checks[check["source"]] = dict(check)
            for source in SOURCES:
                item.source_checks[source]["record_present"] = any(
                    row[0] == source for row in facts[ident]
                )
            result.append(item)
    return result


def _asset_risk(db: sqlite3.Connection, item: Bulletin) -> None:
    risk.assess(item)
    row = db.execute("SELECT value FROM meta WHERE key='asset_context'").fetchone()
    if row:
        risk.assess(item, json.loads(row[0]))
        item.fingerprint = hashlib.sha256(
            (item.fingerprint + _json(item.asset_findings)).encode()
        ).hexdigest()


def _stage(db: sqlite3.Connection, source: str, page: Page) -> str:
    """An incoming NULL removes exactly one association for this source."""
    if source == "osv":
        page = identity.normalize(db, page)
    db.execute(
        "CREATE TEMP TABLE incoming(id TEXT, k TEXT, p TEXT, s TEXT, "
        "PRIMARY KEY(id,k)) "
        "WITHOUT ROWID"
    )
    entries: dict[tuple[str, str], tuple[str | None, str]] = {}
    snapshot = page.cursor.get("snapshot_id", "")
    aliases = (
        {
            fact.key: set(fact.data["_aliases"])
            for fact in page.facts
            if "_aliases" in fact.data
        }
        if source == "osv"
        else {}
    )
    for fact in page.facts:
        data = fact.data.copy()
        record_snapshot = data.pop("_preserve_snapshot", snapshot)
        if fact.key in aliases:
            if fact.ident not in aliases[fact.key]:
                continue
            data = {key: value for key, value in data.items() if key != "_aliases"}
        entries[fact.ident, fact.key] = (
            None if data.get("removed") else _json(data),
            record_snapshot,
        )
    for key, members in aliases.items():
        existing = db.execute(
            "SELECT id FROM facts WHERE source=? AND record_key=?", (source, key)
        )
        for (ident,) in existing:
            if ident not in members:
                entries[ident, key] = (None, snapshot)
    db.executemany(
        "INSERT INTO incoming VALUES (?,?,?,?)",
        (
            (ident, key, payload, stamp)
            for (ident, key), (payload, stamp) in entries.items()
        ),
    )
    if snapshot and page.complete:
        db.execute(
            "INSERT OR IGNORE INTO incoming SELECT id,record_key,NULL,'' FROM facts "
            "WHERE source=? AND snapshot<>?",
            (source, snapshot),
        )
    return snapshot


def _apply_evidence(db: sqlite3.Connection, source: str) -> int:
    db.execute(
        """
        CREATE TEMP TABLE changes AS
        SELECT i.id, i.k, f.payload AS prior, i.p AS current,
            coalesce(b.score,0) AS previous, coalesce(b.fingerprint,'') AS fingerprint,
            CASE WHEN f.id IS NULL THEN 'added' WHEN i.p IS NULL THEN 'removed'
                 ELSE 'updated' END AS action,
            (i.p IS NULL OR f.id IS NULL OR
             json_remove(i.p,'$.modified','$.record_hash') <>
             json_remove(f.payload,'$.modified','$.record_hash'))
             AS material
        FROM incoming i LEFT JOIN facts f
        ON f.id=i.id AND f.source=? AND f.record_key=i.k
        LEFT JOIN bulletins b ON b.id=i.id WHERE i.p IS NOT f.payload
        """,
        (source,),
    )
    db.execute(
        "DELETE FROM facts WHERE (id,source,record_key) IN "
        "(SELECT id,?,k FROM changes WHERE action='removed')",
        (source,),
    )
    db.execute(
        """
        INSERT INTO facts(id,source,record_key,payload,snapshot)
        SELECT id,?,k,p,s FROM incoming WHERE p IS NOT NULL
        ON CONFLICT(id,source,record_key) DO UPDATE
        SET payload=excluded.payload,snapshot=excluded.snapshot
        WHERE facts.payload<>excluded.payload OR facts.snapshot<>excluded.snapshot
        """,
        (source,),
    )
    return db.execute(
        "SELECT count(*) FILTER (WHERE action='added') - "
        "count(*) FILTER (WHERE action='removed') FROM changes"
    ).fetchone()[0]


def _notification_thresholds(db: sqlite3.Connection, source: str) -> set[int]:
    thresholds = {URGENT_SCORE}
    if (
        source == "epss"
        and db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='subscriptions'"
        ).fetchone()
    ):
        thresholds.update(
            row[0]
            for row in db.execute(
                "SELECT DISTINCT threshold FROM subscriptions WHERE active=1"
            )
        )
    return thresholds


def _project(
    db: sqlite3.Connection, source: str, at: str, *, initialized: bool
) -> None:
    thresholds = _notification_thresholds(db, source)
    changed = db.execute(
        "SELECT id,max(material),previous,fingerprint FROM changes "
        "GROUP BY id,previous,fingerprint"
    )
    while rows := changed.fetchmany(_BATCH):
        ids = [row[0] for row in rows]
        facts = _evidence(db, ids)
        for ident, material, previous, fingerprint in rows:
            if ident not in facts:
                db.execute("DELETE FROM bulletins WHERE id=?", (ident,))
                if initialized:
                    db.execute(
                        "INSERT INTO events(id,score,previous,created) VALUES(?,0,?,?)",
                        (ident, previous, at),
                    )
                continue
            item = aggregate(ident, facts[ident])
            _asset_risk(db, item)
            if item.fingerprint == fingerprint:
                continue
            db.execute(
                _UPSERT,
                (
                    ident,
                    item.score,
                    item.published,
                    item.title,
                    _json(item.vendors),
                    _json(item.products),
                    item.withdrawn,
                    item.latest_event,
                    max(item.published, item.kev_date),
                    item.fingerprint,
                ),
            )
            lifecycle.project(
                db,
                item,
                at,
                added=bool(
                    db.execute(
                        "SELECT 1 FROM changes WHERE id=? AND action='added'", (ident,)
                    ).fetchone()
                ),
            )
            _LOG.log(
                logging.INFO if initialized and source != "epss" else logging.DEBUG,
                "cve.assessed %s",
                _json(
                    {
                        "id": ident,
                        "source": source,
                        "level": item.level,
                        "urgent": item.urgent,
                        "reason": item.urgent_reason,
                        "change": item.change_kind,
                        "policy": item.policy,
                        "fingerprint": item.fingerprint,
                    }
                ),
            )
            crossed = any((previous >= t) != (item.score >= t) for t in thresholds)
            if initialized and (
                not fingerprint or crossed or (material and source != "epss")
            ):
                db.execute(
                    "INSERT INTO events(id,score,previous,created) VALUES(?,?,?,?)",
                    (ident, item.score, previous, at),
                )


def _audit_diff(prior: str | None, current: str | None) -> dict[str, list[Any]]:
    before = json.loads(prior) if prior else {}
    after = json.loads(current) if current else {}
    return {
        key: [before.get(key), after.get(key)]
        for key in _AUDIT_FIELDS
        if before.get(key) != after.get(key)
    }


def _advisory_history(db: sqlite3.Connection, source: str, at: str) -> None:
    rows = db.execute("SELECT id,k,action,prior,current FROM changes WHERE material")
    for ident, key, action, prior, current in rows:
        diff = _audit_diff(prior, current)
        if diff or action != "updated":
            db.execute(
                "INSERT INTO history(id,source,record_key,at,action,changes) "
                "VALUES(?,?,?,?,?,?)",
                (ident, source, key, at, action, _json(diff)),
            )


def _prediction_history(db: sqlite3.Connection, observed: datetime, days: int) -> None:
    # A daily row records the actual first and last observed values. Replays and
    # metadata-only refreshes generate no samples. Store threshold transitions
    # separately so changes of alert level remain available after retention.
    at = observed.isoformat(timespec="microseconds")
    day = observed.date().toordinal()
    db.execute(
        """
        CREATE TEMP VIEW predictions AS
        SELECT c.id, json_extract(c.prior,'$.epss') AS old_epss,
            json_extract(c.current,'$.epss') AS new_epss,
            c.previous AS old_score, coalesce(b.score,0) AS new_score
        FROM changes c LEFT JOIN bulletins b ON b.id=c.id
        """
    )
    db.execute(
        """
        INSERT INTO epss_history(id,day,at,old_epss,new_epss,old_score,new_score)
        SELECT id,?,?,old_epss,new_epss,old_score,new_score FROM predictions
        WHERE old_epss IS NOT new_epss
        ON CONFLICT(id,day) DO UPDATE SET at=excluded.at,
            new_epss=excluded.new_epss,new_score=excluded.new_score
        """,
        (day, at),
    )
    db.execute(
        """
        INSERT INTO history(id,source,record_key,at,action,changes)
        SELECT id,'epss',id,?,'risk_threshold',json_object(
            'epss',json_array(old_epss,new_epss),'score',json_array(old_score,new_score))
        FROM predictions WHERE (old_score>=?)<>(new_score>=?)
        """,
        (at, URGENT_SCORE, URGENT_SCORE),
    )
    db.execute("DELETE FROM epss_history WHERE day<=?", (day - days,))


def _display(value: Any) -> str:
    if value is None:
        return "无"
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, list):
        return "、".join(map(str, value))[:44] or "无"
    return str(value)[:44]


def _history_record(row: sqlite3.Row) -> dict[str, Any]:
    result = dict(row)
    diff = result["changes"] = json.loads(row["changes"])
    parts = [
        f"{label} {_display(diff[key][0])} → {_display(diff[key][1])}"
        for key, label in _AUDIT_FIELDS.items()
        if key in diff
    ]
    result["detail"] = "，".join(parts[:3])
    return result


def _ingest(db: sqlite3.Connection, source: str, page: Page, days: int) -> None:
    if source not in EVIDENCE_SOURCES:
        msg = f"Unknown advisory source {source!r}"
        raise ValueError(msg)
    observed = datetime.now(UTC)
    at = observed.isoformat(timespec="microseconds")
    initialized = db.execute("SELECT 1 FROM meta WHERE key='initialized_at'").fetchone()
    rebuilding = db.execute(
        "SELECT value FROM meta WHERE key='policy_rebuild'"
    ).fetchone()
    _stage(db, source, page)
    count = _apply_evidence(db, source)
    backfill = rebuilding and source in json.loads(rebuilding[0])
    _project(db, source, at, initialized=bool(initialized) and not backfill)
    if source == "epss":
        _prediction_history(db, observed, days)
    else:
        _advisory_history(db, source, at)
    db.execute(
        "UPDATE sources SET cursor=?, ready=max(ready,?), updated=?, count=count+? "
        "WHERE source=?",
        (_json(page.cursor), page.complete, at, count, source),
    )
    if rebuilding and page.complete:
        pending = [name for name in json.loads(rebuilding[0]) if name != source]
        if pending:
            db.execute(
                "UPDATE meta SET value=? WHERE key='policy_rebuild'", (_json(pending),)
            )
        else:
            db.execute("DELETE FROM meta WHERE key='policy_rebuild'")
    if page.complete and not initialized:
        db.execute(
            "INSERT INTO meta(key,value) SELECT 'initialized_at',? "
            "WHERE NOT EXISTS(SELECT 1 FROM sources WHERE ready=0)",
            (at,),
        )


class Store:
    def __init__(self, path: Path, *, epss_history_days: int = 30) -> None:
        if epss_history_days < 1:
            msg = "EPSS history retention must be at least one day"
            raise ValueError(msg)
        self.path = path
        self.epss_history_days = epss_history_days
        self._writer = asyncio.Lock()
        self._trigram: bool | None = None

    def _supports_trigram(self, db: sqlite3.Connection) -> bool:
        if self._trigram is None:
            self._trigram = search_index.supported(db)
        return self._trigram

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=_BUSY_SECONDS, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def _initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            # SQLite can reject simultaneous journal-mode transitions immediately
            # even with busy_timeout set. Retry only that specific lock conflict.
            deadline = time.monotonic() + _BUSY_SECONDS
            while True:
                try:
                    db.execute("PRAGMA journal_mode=WAL").fetchone()
                    break
                except sqlite3.OperationalError as exc:
                    if (
                        exc.sqlite_errorcode != sqlite3.SQLITE_BUSY
                        or time.monotonic() >= deadline
                    ):
                        raise
                    time.sleep(0.05)
            with db:
                db.executescript(
                    "BEGIN IMMEDIATE;\n" + _SCHEMA + identity.SCHEMA + lifecycle.SCHEMA
                )
                db.executemany(
                    "INSERT OR IGNORE INTO sources(source) VALUES (?)",
                    ((source,) for source in SOURCES),
                )
                if not db.execute(
                    "SELECT 1 FROM meta WHERE key='event_policy'"
                ).fetchone():
                    if db.execute("SELECT 1 FROM bulletins LIMIT 1").fetchone():
                        db.execute(
                            "INSERT INTO meta VALUES('policy_rebuild',?)",
                            (_json(["cve", "nvd", "osv"]),),
                        )
                        db.execute(
                            "UPDATE sources SET cursor='{}',ready=0 WHERE sou"
                            "rce IN ('cve','nvd','osv')"
                        )
                    db.execute(
                        "INSERT INTO meta VALUES('event_policy',?)", (risk.POLICY,)
                    )
                if db.execute(_COUNT_TOTAL).fetchone() is None:
                    if db.execute("SELECT 1 FROM bulletins LIMIT 1").fetchone():
                        db.execute(
                            "INSERT INTO meta VALUES('bulletin_count_pending','1')"
                        )
                    db.execute("INSERT INTO meta VALUES('bulletin_total','0')")
                self._supports_trigram(db)
                for statement in _COUNT_TRIGGERS:
                    db.execute(statement)

    async def init(self) -> None:
        async with self._writer:
            await asyncio.to_thread(self._initialize)

    def _transaction[T](
        self, fn: Callable[[sqlite3.Connection], T], *, write: bool
    ) -> T:
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            return fn(db)

    async def run[T](
        self, fn: Callable[[sqlite3.Connection], T], *, write: bool = False
    ) -> T:
        """Run a synchronous callback in its own thread and SQLite transaction."""
        if write:
            async with self._writer:
                return await asyncio.to_thread(self._transaction, fn, write=True)
        return await asyncio.to_thread(self._transaction, fn, write=False)

    async def _seed_count(self) -> None:
        # Coordinate the one long read across workers without locking the database.
        async with AsyncFileLock(self.path.with_name(f"{self.path.name}.count.lock")):
            baseline = await self.run(_count_baseline)
            if baseline is not None:
                await self.run(partial(_publish_count, baseline=baseline), write=True)

    async def optimize(self, *, batch_size: int = _BATCH) -> None:
        """Yield the writer between batches while building optional CVE indexes."""
        if batch_size <= 0:
            msg = "Search index batch size must be positive"
            raise ValueError(msg)
        if await self.run(lambda db: bool(db.execute(_COUNT_PENDING).fetchone())):
            await self._seed_count()
        if not await self.run(
            lambda db: search_index.prepare(db, trigram=self._supports_trigram(db)),
            write=True,
        ):
            return
        step = partial(search_index.advance, batch_size=batch_size)
        # Store.run releases the writer and awaits a worker thread each time.
        while not await self.run(step, write=True):
            continue

    async def cursor(self, source: str) -> dict[str, Any]:
        def read(db: sqlite3.Connection) -> dict[str, Any]:
            row = db.execute(
                "SELECT cursor FROM sources WHERE source=?", (source,)
            ).fetchone()
            return json.loads(row[0]) if row else {}

        return await self.run(read)

    async def ready(self) -> bool:
        return await self.run(
            lambda db: (
                db.execute(
                    "SELECT 1 FROM meta WHERE key='initialized_at' AN"
                    "D NOT EXISTS(SELECT 1 FROM meta WHERE key='polic"
                    "y_rebuild')"
                ).fetchone()
                is not None
            )
        )

    async def ingest(self, source: str, page: Page) -> None:
        def write(db: sqlite3.Connection) -> None:
            if not self._supports_trigram(db):
                # A new collector may inherit triggers created by another runtime.
                search_index.suspend(db)
            _ingest(db, source, page, self.epss_history_days)

        await self.run(write, write=True)

    async def lookup(self, ident: str) -> Bulletin | None:
        def read(db: sqlite3.Connection) -> Bulletin | None:
            row = db.execute(
                "SELECT id FROM bulletins WHERE id=? COLLATE NOCASE", (ident.strip(),)
            ).fetchone()
            if not row:
                aliases = db.execute(
                    "SELECT event_id FROM identity_map WHERE alias=? COLLATE NOCASE",
                    (ident.strip(),),
                ).fetchall()
                if len(aliases) != 1:
                    return None
                row = aliases[0]
            items = _load(db, [row[0]])
            return items[0] if items else None

        return await self.run(read)

    async def set_assets(self, assets: list[dict[str, Any]]) -> None:
        """Persist asset assertions and re-evaluate them when evidence expires."""

        def update(db: sqlite3.Connection) -> None:
            old = db.execute(
                "SELECT value FROM meta WHERE key='asset_context'"
            ).fetchone()
            encoded = _json(assets)
            now = datetime.now(UTC)
            deadline = db.execute(
                "SELECT value FROM meta WHERE key='asset_context_deadline'"
            ).fetchone()
            if (
                old
                and old[0] == encoded
                and (not deadline or not deadline[0] or deadline[0] > now.isoformat())
            ):
                return
            previous = json.loads(old[0]) if old else []
            ids = {
                ident
                for asset in [*assets, *previous]
                for ident in asset.get("vulnerabilities", {})
            }
            db.execute(
                "INSERT OR REPLACE INTO meta VALUES('asset_context',?)", (encoded,)
            )
            deadlines = []
            for asset in assets:
                for verdict in asset.get("vulnerabilities", {}).values():
                    try:
                        expires = (
                            datetime.fromisoformat(verdict.get("checked_at", ""))
                            + risk.ASSET_MAX_AGE
                        )
                        if expires > now:
                            deadlines.append(expires.isoformat())
                    except (ValueError, TypeError):
                        continue
            db.execute(
                "INSERT OR REPLACE INTO meta VALUES('asset_context_deadline',?)",
                (min(deadlines, default=""),),
            )
            for item in _load(db, sorted(ids)):
                at = datetime.now(UTC).isoformat(timespec="microseconds")
                lifecycle.project(db, item, at, added=False)
                db.execute(
                    "INSERT INTO events(id,score,previous,created) VALUES(?,?,?,?)",
                    (item.ident, item.score, item.score, at),
                )

        await self.run(update, write=True)

    async def advisory_evidence(self, ident: str) -> list[dict[str, Any]]:
        """Return complete shared product matrices for an incident on demand."""

        def read(db: sqlite3.Connection) -> list[dict[str, Any]]:
            return [
                {
                    "source": row["source"],
                    "key": row["record_key"],
                    "data": json.loads(row["payload"]),
                }
                for row in db.execute(
                    "SELECT DISTINCT a.source,a.record_key,a.payload FROM facts f "
                    "JOIN advisory_records a ON a.source=f.source "
                    "AND a.record_key=f.record_key "
                    "WHERE f.id=? ORDER BY a.source,a.record_key",
                    (ident,),
                )
            ]

        return await self.run(read)

    async def transition(
        self, ident: str, state: str, reason: str, *, suppress_hours: int = 0
    ) -> None:
        from datetime import timedelta

        if (
            state not in lifecycle.STATES
            or not reason.strip()
            or not 0 <= suppress_hours <= MAX_SUPPRESSION_HOURS
        ):
            raise ValueError("无效状态、原因或抑制时间")
        item = await self.lookup(ident)
        if item is None:
            raise ValueError("本地未收录或编号关联多个事件")
        now = datetime.now(UTC)

        def update(db: sqlite3.Connection) -> None:
            until = (
                (now + timedelta(hours=suppress_hours)).isoformat()
                if suppress_hours
                else ""
            )
            db.execute(
                "UPDATE incidents SET state=?,reason=?,suppressed_until=? WHERE id=?",
                (state, reason[:500], until, item.ident),
            )
            db.execute(
                "INSERT INTO history(id,source,record_key,at,acti"
                "on,changes) VALUES(?,'local',?,?,'lifecycle',?)",
                (
                    item.ident,
                    item.ident,
                    now.isoformat(),
                    _json(
                        {
                            "state": [item.lifecycle, state],
                            "reason": [None, reason[:500]],
                            "suppressed_until": [None, until],
                        }
                    ),
                ),
            )
            _asset_risk(db, item)
            lifecycle.project(db, item, now.isoformat(), added=False)

        await self.run(update, write=True)

    async def search(self, term: str, limit: int = 10) -> list[Listing]:
        def read(db: sqlite3.Connection) -> list[Listing]:
            word = term.strip()
            if not word:
                return []
            phrase = (
                search_index.candidate(db, word) if self._supports_trigram(db) else None
            )
            join = (
                "JOIN bulletin_search ON b.rowid=bulletin_search.rowid "
                "AND bulletin_search MATCH ? "
                if phrase is not None
                else ""
            )
            params = (phrase,) if phrase is not None else ()
            rows = db.execute(
                f"SELECT b.id,b.title,b.score FROM bulletins b {join}WHERE "
                "b.withdrawn=0 AND (instr(lower(b.id),lower(?)) OR "
                "instr(lower(b.title),lower(?)) OR instr(lower(b.vendors),lower(?)) "
                "OR instr(lower(b.products),lower(?))) "
                "ORDER BY b.score DESC,b.published DESC,b.id LIMIT ?",
                (*params, word, word, word, word, max(0, limit)),
            )
            return [Listing(*row) for row in rows]

        return await self.run(read)

    async def today(self, start_iso: str, limit: int = 10) -> list[Listing]:
        start = datetime.fromisoformat(start_iso)
        utc = (start if start.tzinfo else start.replace(tzinfo=UTC)).astimezone(UTC)

        def read(db: sqlite3.Connection) -> list[Listing]:
            rows = db.execute(
                "SELECT id,title,score FROM bulletins WHERE withdrawn=0 AND "
                "published BETWEEN ? AND ? "
                "ORDER BY published DESC,id LIMIT ?",
                (
                    utc.isoformat(timespec="microseconds"),
                    datetime.now(UTC).isoformat(timespec="microseconds"),
                    max(0, limit),
                ),
            )
            return [Listing(*row) for row in rows]

        return await self.run(read)

    async def history(self, ident: str, limit: int = 5) -> list[dict[str, Any]]:
        """Return normalized field changes as [previous, current] and a short detail."""

        def read(db: sqlite3.Connection) -> list[dict[str, Any]]:
            args = (ident.strip(), max(0, limit))
            revisions = db.execute(
                "SELECT source,record_key,at,action,changes FROM history "
                "WHERE id=? COLLATE NOCASE ORDER BY at DESC,seq DESC LIMIT ?",
                args,
            ).fetchall()
            predictions = db.execute(
                """
                SELECT 'epss' AS source,id AS record_key,at,
                    CASE WHEN new_epss IS NULL THEN 'removed'
                         WHEN old_epss IS NULL THEN 'added'
                         ELSE 'updated' END AS action,
                    json_object('epss',json_array(old_epss,new_epss),
                                'score',json_array(old_score,new_score)) AS changes
                FROM epss_history WHERE id=? ORDER BY day DESC LIMIT ?
                """,
                args,
            ).fetchall()
            rows = sorted(
                revisions + predictions, key=lambda row: row["at"], reverse=True
            )
            return [_history_record(row) for row in rows[: max(0, limit)]]

        return await self.run(read)

    async def stats(self) -> dict[str, Any]:
        def read(db: sqlite3.Connection) -> dict[str, Any] | None:
            total = db.execute(
                f"{_COUNT_TOTAL} AND NOT EXISTS ({_COUNT_PENDING})"
            ).fetchone()
            if total is None:
                return None
            cutoff = db.execute(
                "SELECT value FROM meta WHERE key='initialized_at'"
            ).fetchone()
            sources = {
                row["source"]: {
                    "ready": bool(row["ready"]),
                    "count": row["count"],
                    "updated": row["updated"],
                    "cursor": json.loads(row["cursor"]),
                }
                for row in db.execute("SELECT * FROM sources")
            }
            return {
                "total": total[0],
                "ready": bool(cutoff)
                and not db.execute(
                    "SELECT 1 FROM meta WHERE key='policy_rebuild'"
                ).fetchone(),
                "initialized_at": cutoff[0] if cutoff else None,
                "sources": sources,
            }

        while (result := await self.run(read)) is None:
            await self._seed_count()
        return result
