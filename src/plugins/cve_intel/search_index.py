"""Build and maintain the optional SQLite indexes on the CVE projection."""

from __future__ import annotations

import sqlite3
from typing import TYPE_CHECKING

from nonebot import logger

from .models import URGENT_SCORE

if TYPE_CHECKING:
    from sqlite3 import Connection

_PROBE = "CREATE VIRTUAL TABLE temp.search_probe USING fts5(x,tokenize='trigram')"
_COLUMNS = "rowid,id,title,vendors,products"
_STATE = "SELECT value FROM meta WHERE key='search_checkpoint'"
_SET_STATE = "INSERT OR REPLACE INTO meta VALUES('search_checkpoint',?)"
_RECENT_URGENT = (
    "CREATE INDEX IF NOT EXISTS urgent_by_bootstrap ON bulletins(bootstrap_date,id) "
    f"WHERE withdrawn=0 AND score>={URGENT_SCORE}"
)


def supported(db: Connection) -> bool:
    # Probe the tokenizer itself: some builds ship FTS5 without trigram.
    try:
        db.execute(_PROBE)
    except sqlite3.OperationalError as error:
        if str(error).startswith(("no such module:", "no such tokenizer:")):
            return False
        raise
    db.execute("DROP TABLE temp.search_probe")
    return True


def suspend(db: Connection) -> None:
    """Invalidate the index before an incapable collector writes to bulletins."""
    if not db.execute(
        "SELECT 1 FROM sqlite_schema WHERE name='bulletin_search_insert'"
    ).fetchone():
        return
    for action in ("insert", "update", "delete"):
        db.execute(f"DROP TRIGGER IF EXISTS bulletin_search_{action}")
    db.execute(_SET_STATE, ("rebuild",))


def _track(row: str) -> str:
    return (
        "EXISTS (SELECT 1 FROM meta WHERE key='search_checkpoint' "
        f"AND (value='ready' OR {row}.rowid<=CAST(value AS INTEGER)))"
    )


def _install_triggers(db: Connection) -> None:
    new = ",".join(f"NEW.{c}" for c in _COLUMNS.split(","))
    old = ",".join(f"OLD.{c}" for c in _COLUMNS.split(","))
    insert = (
        f"INSERT INTO bulletin_search({_COLUMNS}) SELECT {new} WHERE {_track('NEW')};"
    )
    delete = (
        f"INSERT INTO bulletin_search(bulletin_search,{_COLUMNS}) "
        f"SELECT 'delete',{old} WHERE {_track('OLD')};"
    )
    changed = " OR ".join(f"OLD.{c} IS NOT NEW.{c}" for c in _COLUMNS.split(","))
    for action, condition, body in (
        ("insert", "", insert),
        ("delete", "", delete),
        ("update", f"WHEN {changed}", delete + insert),
    ):
        db.execute(
            f"CREATE TRIGGER IF NOT EXISTS bulletin_search_{action} "
            f"AFTER {action} ON bulletins {condition} BEGIN {body} END"
        )


def prepare(db: Connection, *, trigram: bool) -> bool:
    """Install the optional structures in a writer transaction before backfill."""
    db.execute(_RECENT_URGENT)
    if not trigram:
        suspend(db)
        logger.warning("SQLite 缺少 FTS5 trigram，CVE 搜索继续使用原查询")
        return False
    db.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS bulletin_search USING fts5("
        "id,title,vendors,products,content='bulletins',tokenize='trigram',columnsize=0)"
    )
    state = db.execute(_STATE).fetchone()
    if state and state[0] == "rebuild":
        # Rows could have changed while running without this tokenizer.
        db.execute("INSERT INTO bulletin_search(bulletin_search) VALUES('delete-all')")
        db.execute("DELETE FROM meta WHERE key='search_checkpoint'")
    _install_triggers(db)
    return True


def advance(db: Connection, batch_size: int) -> bool:
    """Commit one batch atomically. Stop once ready or suspended by a new writer."""
    state = db.execute(_STATE).fetchone()
    if state and state[0] in ("ready", "rebuild"):
        # A collector without trigram may have taken over between batches.
        return True
    predicate = "WHERE rowid>?" if state else ""
    params = (int(state[0]),) if state else ()
    last, count = db.execute(
        f"SELECT max(rowid),count(*) FROM (SELECT rowid FROM bulletins {predicate} "
        "ORDER BY rowid LIMIT ?)",
        (*params, batch_size),
    ).fetchone()
    if count:
        db.execute(
            f"INSERT INTO bulletin_search({_COLUMNS}) SELECT {_COLUMNS} "
            f"FROM bulletins {predicate} ORDER BY rowid LIMIT ?",
            (*params, batch_size),
        )
    complete = count < batch_size
    db.execute(_SET_STATE, ("ready" if complete else str(last),))
    return complete


def candidate(db: Connection, word: str) -> str | None:
    """Return a quoted FTS phrase, only when it can safely narrow the scan."""
    if len(word) < 3 or "\x00" in word:  # noqa: PLR2004 -- trigram token length
        return None
    state = db.execute(_STATE).fetchone()
    if not state or state[0] != "ready":
        return None
    return '"' + word.replace('"', '""') + '"'
