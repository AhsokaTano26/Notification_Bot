"""Transactional per-target, per-page outbox with fenced delivery claims."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import astuple, dataclass
from typing import TYPE_CHECKING, Literal
from uuid import uuid4

from .render import ContentLimitError, render

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from .config import Config
    from .models import Notification, RenderedPart

BUSY_SECONDS = 3
MAX_NOTES = 64
MAX_GROUPS = 128
MAX_REQUEST_BYTES = 1 << 20
MAX_KEY = 256
MAINTENANCE_BATCH = 128
ACTIVE = "('pending','waiting','preparing','sending','unknown')"
IN_PROGRESS = frozenset({"pending", "preparing", "sending"})
Outcome = Literal["sent", "failed", "unknown", "fallback", "retry"]


@dataclass(frozen=True, slots=True)
class RateLimit:
    delay: float


class QueueFullError(Exception):
    """The queue cannot atomically accept the requested fanout."""


class IdempotencyConflictError(Exception):
    """An idempotency key identifies different normalized input or destinations."""


@dataclass(frozen=True, slots=True)
class Admission:
    notes: tuple[Notification, ...]
    route: str
    bot: str
    groups: tuple[str, ...]
    key: str = ""
    occurrence: str = ""


@dataclass(frozen=True, slots=True)
class Job:
    id: int
    stream: int
    owner: str
    grp: str
    bot: str
    route: str
    format: str
    content: str
    attempts: int


@dataclass(frozen=True, slots=True)
class Receipt:
    id: str
    targets: dict[str, dict[str, int]]
    status: str


SCHEMA = """
CREATE TABLE IF NOT EXISTS receipts(
 id TEXT PRIMARY KEY, identity TEXT UNIQUE, fingerprint TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS streams(
 id INTEGER PRIMARY KEY, identity TEXT UNIQUE, source TEXT NOT NULL,
 route TEXT NOT NULL,
 bot TEXT NOT NULL, grp TEXT NOT NULL, expiry REAL NOT NULL, priority INTEGER NOT NULL,
 created REAL NOT NULL, finished REAL);
CREATE TABLE IF NOT EXISTS membership(
 receipt TEXT REFERENCES receipts ON DELETE CASCADE,
 stream INTEGER REFERENCES streams ON DELETE CASCADE, route TEXT, revoked_from INTEGER,
 revoked_attempts INTEGER, revoked_format TEXT, PRIMARY KEY(receipt,stream));
CREATE INDEX IF NOT EXISTS member_stream ON membership(stream);
CREATE TABLE IF NOT EXISTS jobs(
 id INTEGER PRIMARY KEY, stream INTEGER REFERENCES streams ON DELETE CASCADE,
 state TEXT NOT NULL, due REAL NOT NULL, lease REAL NOT NULL DEFAULT 0, owner TEXT,
 attempts INTEGER NOT NULL DEFAULT 0, format TEXT NOT NULL DEFAULT 'markdown',
 page INTEGER NOT NULL, markdown TEXT NOT NULL, plain TEXT NOT NULL,
 bytes INTEGER NOT NULL, cancel_reason TEXT);
CREATE INDEX IF NOT EXISTS ready ON jobs(state,due,id);
CREATE INDEX IF NOT EXISTS stream_jobs ON jobs(stream,id);
CREATE INDEX IF NOT EXISTS stream_state ON jobs(stream,state);
CREATE INDEX IF NOT EXISTS expiry ON streams(expiry) WHERE finished IS NULL;
CREATE INDEX IF NOT EXISTS finished_streams ON streams(finished);
CREATE INDEX IF NOT EXISTS destinations ON streams(bot,grp);
CREATE TABLE IF NOT EXISTS fair(source TEXT PRIMARY KEY, turn INTEGER DEFAULT 0);
"""


def busy(exc: sqlite3.OperationalError) -> bool:
    """Match SQLite lock contention, including extended busy/locked codes."""
    return (exc.sqlite_errorcode & 0xFF) in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def _status(states: set[str]) -> str:
    if states & IN_PROGRESS:
        return "pending"
    for state in ("unknown", "failed", "expired", "cancelled"):
        if state in states:
            return state
    return "sent"


def _prepare(req: Admission) -> list[list[RenderedPart]]:
    if (
        not 0 < len(req.notes) <= MAX_NOTES
        or not 0 < len(req.groups) <= MAX_GROUPS
        or not req.bot
        or len(req.key) > MAX_KEY
    ):
        raise ContentLimitError
    parts = []
    size = 0
    for note in req.notes:
        pages = render(note)
        size += sum(len(p.markdown.encode()) + len(p.plain.encode()) for p in pages)
        if size > MAX_REQUEST_BYTES:
            raise ContentLimitError
        parts.append(pages)
    return parts


class Store:
    """Short-lived SQLite connections, invoked off the event loop by the service."""

    def __init__(
        self, config: Config, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._clock = clock
        self.config = config
        self.path = config.notification_db

    @contextmanager
    def _db(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=BUSY_SECONDS)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            deadline = time.monotonic() + BUSY_SECONDS
            while True:
                try:
                    db.execute("PRAGMA journal_mode=WAL").fetchone()
                    break
                except sqlite3.OperationalError as exc:
                    if not busy(exc) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)
            db.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
            columns = {r[1] for r in db.execute("PRAGMA table_info(membership)")}
            if "route" not in columns:
                db.execute("ALTER TABLE membership ADD COLUMN route TEXT")
                db.execute("ALTER TABLE membership ADD COLUMN revoked_from INTEGER")
                db.execute("""UPDATE membership SET route=(
                            SELECT route FROM streams WHERE streams.id=stream)""")
            if "revoked_attempts" not in columns:
                db.execute("ALTER TABLE membership ADD COLUMN revoked_attempts INTEGER")
                db.execute("ALTER TABLE membership ADD COLUMN revoked_format TEXT")
            job_columns = {r[1] for r in db.execute("PRAGMA table_info(jobs)")}
            if "cancel_reason" not in job_columns:
                db.execute("ALTER TABLE jobs ADD COLUMN cancel_reason TEXT")
                # The old grant cutoff proves the prepared page was revoked.
                # A later cancelled page could already have been cancelled by an admin.
                db.execute("""UPDATE jobs SET cancel_reason='revoked'
                              WHERE state='cancelled' AND page=(
                                  SELECT max(m.revoked_from) FROM membership m
                                  JOIN streams s ON s.id=m.stream AND s.route=m.route
                                  WHERE m.stream=jobs.stream)
                                AND NOT EXISTS(SELECT 1 FROM membership
                                  WHERE stream=jobs.stream AND revoked_from IS NULL)""")
            db.execute("""CREATE INDEX IF NOT EXISTS member_grant
                          ON membership(stream,revoked_from,route)""")

    def admit(self, req: Admission, now: float | None = None) -> str:
        pages = _prepare(req)
        source = req.notes[0].source
        groups = sorted(set(req.groups))
        fingerprint = _digest(([astuple(n) for n in req.notes], groups, req.bot))
        identity = None
        if req.key:
            identity = _digest(("key", source, req.route, req.key))
        elif req.occurrence:
            identity = _digest(
                ("occurrence", source, req.route, req.bot, groups, req.occurrence)
            )
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            existing = db.execute(
                "SELECT * FROM receipts WHERE identity=?", (identity,)
            ).fetchone()
            if existing:
                if req.key and existing["fingerprint"] != fingerprint:
                    raise IdempotencyConflictError
                return existing["id"]
            retained, links = db.execute(
                """SELECT (SELECT count(*) FROM receipts),
                          (SELECT count(*) FROM membership)"""
            ).fetchone()
            if (
                retained >= self.config.notification_max_receipts
                or links + len(groups) * len(req.notes)
                > self.config.notification_max_memberships
            ):
                raise QueueFullError
            receipt = uuid4().hex
            db.execute(
                "INSERT INTO receipts VALUES(?,?,?)", (receipt, identity, fingerprint)
            )
            self._admit_streams(db, req, receipt, pages, now)
            return receipt

    def _restore_revoked(
        self, db: sqlite3.Connection, stream: int, route: str, now: float
    ) -> tuple[int, int]:
        # Only an entirely revoked authorization can release this suffix.
        # Sent / ambiguous / failed / administratively cancelled work stays intact.
        live = db.execute(
            """SELECT 1 FROM membership WHERE stream=?
                             AND revoked_from IS NULL LIMIT 1""",
            (stream,),
        ).fetchone()
        if live:
            return 0, 0
        count, size = db.execute(
            """SELECT count(*),coalesce(sum(bytes),0)
                                   FROM jobs WHERE stream=? AND state='cancelled'
                                     AND cancel_reason='revoked'""",
            (stream,),
        ).fetchone()
        restored = db.execute(
            """UPDATE jobs SET state='waiting',cancel_reason=NULL WHERE stream=?
                                 AND state='cancelled' AND cancel_reason='revoked'""",
            (stream,),
        ).rowcount
        if restored:
            db.execute(
                """UPDATE jobs SET state='pending',due=? WHERE id=(
                   SELECT min(id) FROM jobs WHERE stream=? AND state='waiting')""",
                (now, stream),
            )
            db.execute(
                "UPDATE streams SET route=?,expiry=?,finished=NULL WHERE id=?",
                (route, now + self.config.notification_ttl, stream),
            )
        return count, size

    def _admit_streams(
        self,
        db: sqlite3.Connection,
        req: Admission,
        receipt: str,
        pages: list[list[RenderedPart]],
        now: float,
    ) -> None:
        # Check the final charged state in the same transaction as every row.
        used, size = db.execute(
            f"""SELECT count(*),coalesce(sum(bytes),0) FROM jobs j
                JOIN streams s ON s.id=j.stream
                WHERE s.finished IS NULL AND j.state IN {ACTIVE}"""
        ).fetchone()
        for idx, (note, parts) in enumerate(zip(req.notes, pages, strict=True)):
            lengths = [len(p.markdown.encode()) + len(p.plain.encode()) for p in parts]
            for grp in dict.fromkeys(req.groups):
                key = (
                    _digest((note.source, req.bot, req.occurrence, idx, grp))
                    if req.occurrence
                    else None
                )
                existing = db.execute(
                    "SELECT id FROM streams WHERE identity=?", (key,)
                ).fetchone()
                if existing:
                    stream = existing[0]
                    added, volume = self._restore_revoked(db, stream, req.route, now)
                else:
                    added, volume = len(parts), sum(lengths)
                    stream = db.execute(
                        """INSERT INTO streams
                           (identity,source,route,bot,grp,expiry,priority,created)
                           VALUES(?,?,?,?,?,?,?,?)""",
                        (
                            key,
                            note.source,
                            req.route,
                            req.bot,
                            grp,
                            now + self.config.notification_ttl,
                            note.priority,
                            now,
                        ),
                    ).lastrowid
                    db.executemany(
                        """INSERT INTO jobs(stream,state,due,page,markdown,plain,bytes)
                           VALUES(?,?,?,?,?,?,?)""",
                        (
                            (
                                stream,
                                "waiting" if i else "pending",
                                now,
                                i + 1,
                                p.markdown,
                                p.plain,
                                lengths[i],
                            )
                            for i, p in enumerate(parts)
                        ),
                    )
                used += added
                size += volume
                if (
                    used > self.config.notification_max_jobs
                    or size > self.config.notification_max_bytes
                ):
                    raise QueueFullError
                db.execute(
                    "INSERT INTO membership(receipt,stream,route) VALUES(?,?,?)",
                    (receipt, stream, req.route),
                )
            db.execute("INSERT OR IGNORE INTO fair(source) VALUES(?)", (note.source,))

    def receipt(self, ident: str) -> Receipt:
        with self._db() as db:
            rows = db.execute(
                """SELECT grp,CASE WHEN j.page>=m.revoked_from THEN 'cancelled'
                                   ELSE j.state END AS receipt_state,count(*) n
                   FROM membership m
                   JOIN streams s ON s.id=m.stream JOIN jobs j ON j.stream=s.id
                   WHERE m.receipt=? GROUP BY grp,receipt_state""",
                (ident,),
            ).fetchall()
        if not rows:
            raise KeyError(ident)
        targets: dict[str, dict[str, int]] = {}
        states: set[str] = set()
        for grp, state, count in rows:
            targets.setdefault(grp, {})[state] = count
            states.add(state)
        return Receipt(ident, targets, _status(states))

    def stats(self) -> dict[str, int]:
        with self._db() as db:
            return dict(db.execute("SELECT state,count(*) FROM jobs GROUP BY state"))

    def summary(self, now: float) -> dict[str, object]:
        with self._db() as db:
            oldest, size = db.execute(
                f"""SELECT min(s.created),coalesce(sum(j.bytes),0) FROM jobs j
                    JOIN streams s ON s.id=j.stream WHERE s.finished IS NULL
                    AND j.state IN {ACTIVE}"""
            ).fetchone()
            counts = dict(db.execute("SELECT state,count(*) FROM jobs GROUP BY state"))
            return {
                "parts": counts,
                "outstanding_bytes": size,
                "oldest_seconds": max(0, int(now - oldest))
                if oldest is not None
                else 0,
            }

    def details(self, ident: str, page: int) -> list[dict[str, str | int]]:
        """Return ten rows of administrator-visible delivery metadata."""
        limit = 10
        with self._db() as db:
            return [
                dict(row)
                for row in db.execute(
                    """SELECT s.id stream,s.grp,s.bot,s.source,j.page,
                          CASE WHEN j.page>=m.revoked_from THEN 'cancelled'
                               ELSE j.state END AS state,
                          CASE WHEN j.page=m.revoked_from THEN m.revoked_attempts
                               WHEN j.page>m.revoked_from THEN 0
                               ELSE j.attempts END attempts,
                          CASE WHEN j.page=m.revoked_from THEN m.revoked_format
                               WHEN j.page>m.revoked_from THEN 'markdown'
                               ELSE j.format END format
                          FROM membership m
                   JOIN streams s ON s.id=m.stream JOIN jobs j ON j.stream=s.id
                   WHERE m.receipt=? ORDER BY s.id,j.id LIMIT ? OFFSET ?""",
                    (ident, limit, (page - 1) * limit),
                )
            ]

    def _candidate(
        self, db: sqlite3.Connection, source: str, now: float
    ) -> sqlite3.Row | None:
        return db.execute(
            """SELECT j.*,s.bot,s.grp,s.route FROM jobs j
               JOIN streams s ON s.id=j.stream
               WHERE j.state='pending' AND j.due<=? AND s.expiry>? AND s.source=?
                 AND (s.bot,s.grp) NOT IN (SELECT t.bot,t.grp FROM jobs active
                      JOIN streams t ON t.id=active.stream
                      WHERE active.state IN ('preparing','sending'))
               ORDER BY j.due,s.priority DESC,j.id LIMIT 1""",
            (now, now, source),
        ).fetchone()

    def claim(self, limit: int, now: float | None, lease: float) -> list[Job]:
        result = []
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            sources = [
                r[0] for r in db.execute("SELECT source FROM fair ORDER BY turn,source")
            ]
            while sources and len(result) < limit:
                source = sources.pop(0)
                row = self._candidate(db, source, now)
                if row is None:
                    continue
                owner = uuid4().hex
                db.execute(
                    "UPDATE jobs SET state='preparing',owner=?,lease=? WHERE id=?",
                    (owner, now + lease, row["id"]),
                )
                db.execute(
                    "UPDATE fair SET turn=(SELECT max(turn)+1 FROM fair) "
                    "WHERE source=?",
                    (source,),
                )
                result.append(
                    Job(
                        row["id"],
                        row["stream"],
                        owner,
                        row["grp"],
                        row["bot"],
                        row["route"],
                        row["format"],
                        row[row["format"]],
                        row["attempts"],
                    )
                )
                sources.append(source)
        return result

    def begin(self, job: Job, now: float | None = None) -> bool:
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            return bool(
                db.execute(
                    """UPDATE jobs SET state='sending',attempts=attempts+1
                   WHERE id=? AND owner=? AND state='preparing' AND lease>?
                     AND EXISTS(SELECT 1 FROM streams
                                WHERE id=jobs.stream AND expiry>?)""",
                    (job.id, job.owner, now, now),
                ).rowcount
            )

    def defer(
        self,
        job: Job,
        now: float | None = None,
        *,
        delay: float = 0,
        revoked: bool = False,
    ) -> None:
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            changed = db.execute(
                """UPDATE jobs SET state=?,due=?,cancel_reason=?,owner=NULL,lease=0
                   WHERE id=? AND owner=? AND state='preparing' AND lease>?""",
                (
                    "cancelled" if revoked else "pending",
                    now + delay,
                    "revoked" if revoked else None,
                    job.id,
                    job.owner,
                    now,
                ),
            ).rowcount
            if revoked and changed:
                db.execute(
                    """UPDATE membership SET
                       (revoked_from,revoked_attempts,revoked_format)=
                              (SELECT page,attempts,format FROM jobs WHERE id=?)
                       WHERE stream=? AND route=?
                                AND revoked_from IS NULL""",
                    (job.id, job.stream, job.route),
                )
                other = db.execute(
                    """SELECT route FROM membership WHERE stream=?
                                   AND revoked_from IS NULL LIMIT 1""",
                    (job.stream,),
                ).fetchone()
                if other:
                    db.execute(
                        "UPDATE streams SET route=? WHERE id=?", (other[0], job.stream)
                    )
                    db.execute(
                        "UPDATE jobs SET state='pending',cancel_reason=NULL WHERE id=?",
                        (job.id,),
                    )
                else:
                    self._close(db, job.stream, "revoked", now)

    @staticmethod
    def _close(
        db: sqlite3.Connection, stream: int, reason: str | None, now: float
    ) -> None:
        if reason is not None:
            db.execute(
                """UPDATE jobs SET state='cancelled',cancel_reason=?
                          WHERE stream=? AND state='waiting'""",
                (reason, stream),
            )
        db.execute("UPDATE streams SET finished=? WHERE id=?", (now, stream))

    def finish(
        self, job: Job, outcome: Outcome | RateLimit, now: float | None = None
    ) -> bool:
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            delay = outcome.delay if isinstance(outcome, RateLimit) else 0
            state = "retry" if isinstance(outcome, RateLimit) else outcome
            fmt = job.format
            due = now
            if state in {"retry", "fallback"}:
                if state == "fallback":
                    fmt = "plain"
                else:
                    due += max(delay, min(300, 2**job.attempts))
                state = (
                    "pending"
                    if job.attempts + 1 < self.config.notification_attempts
                    else "failed"
                )
            changed = db.execute(
                """UPDATE jobs SET state=?,format=?,due=?,owner=NULL,lease=0
                   WHERE id=? AND owner=? AND state='sending' AND lease>?""",
                (state, fmt, due, job.id, job.owner, now),
            ).rowcount
            if changed and state == "sent":
                promoted = db.execute(
                    """UPDATE jobs SET state='pending' WHERE id=(
                       SELECT min(id) FROM jobs WHERE stream=? AND state='waiting')""",
                    (job.stream,),
                ).rowcount
                if not promoted:
                    self._close(db, job.stream, None, now)
            if changed and state == "failed":
                self._close(db, job.stream, "prior_failure", now)
            return bool(changed)

    def maintain(self, now: float | None = None) -> None:
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            db.execute(
                """UPDATE jobs SET state=CASE state WHEN 'sending' THEN 'unknown'
                        ELSE 'pending' END,owner=NULL,lease=0
                        WHERE state IN ('preparing','sending') AND lease<=?""",
                (now,),
            )
            expired = db.execute(
                """SELECT id FROM streams WHERE finished IS NULL AND expiry<=?
                   AND NOT EXISTS(SELECT 1 FROM jobs WHERE stream=streams.id
                                  AND state='sending')
                   ORDER BY expiry LIMIT ?""",
                (now, MAINTENANCE_BATCH),
            ).fetchall()
            for row in expired:
                db.execute(
                    """UPDATE jobs SET state='expired',owner=NULL WHERE stream=?
                              AND state IN ('pending','preparing','waiting')""",
                    (row[0],),
                )
                db.execute("UPDATE streams SET finished=? WHERE id=?", (now, row[0]))
            # Remove a receipt only once every stream it describes has aged out.
            cutoff = now - self.config.notification_retention
            db.execute(
                """DELETE FROM receipts WHERE id IN (
                     SELECT DISTINCT m.receipt FROM streams s
                     JOIN membership m ON m.stream=s.id
                     WHERE s.finished<=? AND NOT EXISTS(
                       SELECT 1 FROM membership x JOIN streams t ON t.id=x.stream
                       WHERE x.receipt=m.receipt
                         AND (t.finished IS NULL OR t.finished>?))
                     LIMIT ?)""",
                (cutoff, cutoff, MAINTENANCE_BATCH),
            )
            db.execute(
                """DELETE FROM streams WHERE id IN(SELECT id FROM streams
                   WHERE finished<=? AND NOT EXISTS(SELECT 1 FROM membership
                     WHERE stream=streams.id) LIMIT ?)""",
                (cutoff, MAINTENANCE_BATCH),
            )

    def admin(self, receipt: str, action: str, now: float | None = None) -> int:
        """Retry only uncertain parts; cancel only work whose send has not begun."""
        with self._db(write=True) as db:
            now = self._clock() if now is None else now
            streams = db.execute(
                "SELECT s.* FROM membership m JOIN streams s ON s.id=m.stream "
                "WHERE receipt=? AND m.revoked_from IS NULL",
                (receipt,),
            ).fetchall()
            if not streams:
                if db.execute(
                    "SELECT 1 FROM receipts WHERE id=?", (receipt,)
                ).fetchone():
                    return 0
                raise KeyError(receipt)
            changed = 0
            for s in streams:
                if action == "retry" and s["expiry"] > now:
                    changed += db.execute(
                        """UPDATE jobs SET state='pending',due=?,attempts=0 WHERE
                           stream=? AND state='unknown'""",
                        (now, s["id"]),
                    ).rowcount
                elif action == "cancel":
                    changed += db.execute(
                        """UPDATE jobs SET state='cancelled',cancel_reason='admin',
                               owner=NULL
                           WHERE stream=?
                           AND state IN ('preparing','pending','waiting')""",
                        (s["id"],),
                    ).rowcount
                    if not db.execute(
                        "SELECT 1 FROM jobs WHERE stream=? "
                        "AND state IN ('unknown','sending')",
                        (s["id"],),
                    ).fetchone():
                        db.execute(
                            "UPDATE streams SET finished=coalesce(finished,?) "
                            "WHERE id=?",
                            (now, s["id"]),
                        )
            return changed
