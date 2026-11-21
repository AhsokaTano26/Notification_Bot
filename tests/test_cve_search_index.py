"""Offline regressions for the independent CVE substring and urgent indexes."""

from __future__ import annotations

import ast
import asyncio
import sqlite3
from contextlib import closing, suppress
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from nonebot import logger

from src.plugins.cve_intel import service as runtime
from src.plugins.cve_intel.config import Config
from src.plugins.cve_intel.delivery import MATCH
from src.plugins.cve_intel.models import URGENT_SCORE
from src.plugins.cve_intel.store import Store

if TYPE_CHECKING:
    import httpx

_INSERT = "INSERT INTO bulletins VALUES (?,?,?,?,?,?,?, '', '', '')"
_ROWS = [
    ("CVE-2025-0001", 80, "2025-01-01", 'Redis "x" 100%_ αβγ', '["ÉCLAIR"]', "[]", 0),
    ("CVE-2025-0002", 90, "2025-01-01", "rEDIs 缓存系统", "[]", '["100%_ *?"]', 0),
    ("CVE-2025-0003", 80, "2025-01-02", 'redIS "x" 100%_ δ', "[]", '["缓存系统"]', 0),
    ("CVE-2025-0004", 80, "2025-01-02", "ReDIS pre\x00suffix", "[]", "[]", 0),
    ("CVE-2025-0005", 95, "2025-01-02", "REDIS withdrawn", "[]", "[]", 1),
]


@pytest.fixture
def trigram() -> None:
    with closing(sqlite3.connect(":memory:")) as db:
        try:
            db.execute("CREATE VIRTUAL TABLE probe USING fts5(x,tokenize='trigram')")
        except sqlite3.OperationalError as error:
            if str(error).startswith(("no such module:", "no such tokenizer:")):
                pytest.skip(str(error))
            raise


async def seeded(tmp_path: Path) -> Store:
    store = Store(tmp_path / "index.sqlite3")
    await store.init()
    await store.run(lambda db: db.executemany(_INSERT, _ROWS).close(), write=True)
    return store


def trace(store: Store, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    statements: list[str] = []
    connect = store._connect

    def traced_connect() -> sqlite3.Connection:
        db = connect()
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(store, "_connect", traced_connect)
    return statements


def searched_index(statements: list[str]) -> bool:
    return any(" MATCH " in sql and "instr(" in sql for sql in statements)


@pytest.mark.usefixtures("trigram")
async def test_exact_ordered_search_and_index_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = await seeded(tmp_path)
    terms = (
        "ReDIS",
        "缓存系",
        "αβγ",
        '"x"',
        "100%_",
        "%_",
        " *? ",
        "ÉCL",
        "écl",
        '["É',
        "CVE-2025",
        " OR ",
        "",
        "  ",
        "fix",
        "e\x00s",
    )
    before = {word: await store.search(word) for word in terms}
    assert [x.ident for x in before["ReDIS"]] == [
        row[0] for row in (_ROWS[1], _ROWS[2], _ROWS[3], _ROWS[0])
    ]
    await store.optimize(batch_size=2)
    sql = trace(store, monkeypatch)
    for word in terms:
        sql.clear()
        assert await store.search(word) == before[word]
        assert searched_index(sql) == (len(word.strip()) >= 3 and "\x00" not in word)  # noqa: PLR2004
    sql.clear()
    assert await store.search("REDIS", limit=2) == before["ReDIS"][:2]
    query = next(statement for statement in sql if " MATCH " in statement)
    plan = await store.run(
        lambda db: [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query)]
    )
    assert not any("LIST SUBQUERY" in operation for operation in plan), plan
    assert await store.search("redis", limit=-1) == []


@pytest.mark.usefixtures("trigram")
async def test_interrupted_backfill_with_two_writers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import search_index

    store = await seeded(tmp_path)
    other = Store(store.path)
    await other.init()
    assert await store.run(
        lambda db: search_index.prepare(db, trigram=True), write=True
    )
    assert not await store.run(lambda db: search_index.advance(db, 2), write=True)
    sql = trace(other, monkeypatch)
    assert len(await other.search("redis")) == 4  # noqa: PLR2004
    assert not searched_index(sql)

    def mutate(db: sqlite3.Connection) -> None:
        db.execute("UPDATE bulletins SET title='changed indexed' WHERE rowid=1")
        db.execute("DELETE FROM bulletins WHERE rowid IN (2,5)")
        db.execute("UPDATE bulletins SET title='changed pending' WHERE rowid=3")
        db.execute(_INSERT, ("CVE-2025-1111", 50, "", "newly inserted", "[]", "[]", 0))

    await other.run(mutate, write=True)
    resumed = Store(store.path)
    await resumed.init()
    await asyncio.gather(
        resumed.optimize(batch_size=1),
        other.optimize(batch_size=1),
        store.run(
            lambda db: db.execute(
                "INSERT INTO bulletins(rowid,id,score,published,title,vendors,products,"
                "withdrawn,latest_event,bootstrap_date,fingerprint) "
                "VALUES(2,'CVE-2025-2222',45,'','reused row','[]','[]',0,'','','')"
            ).close(),
            write=True,
        ),
    )
    await other.run(
        lambda db: db.execute(
            "UPDATE bulletins SET title='final stage' WHERE rowid=4"
        ).close(),
        write=True,
    )
    await store.run(
        lambda db: db.execute("DELETE FROM bulletins WHERE rowid=1").close(), write=True
    )
    reopened = Store(store.path)
    await reopened.init()
    statements = trace(reopened, monkeypatch)
    for term, ids in [
        ("changed", [_ROWS[2][0]]),
        ("final", [_ROWS[3][0]]),
        ("newly", ["CVE-2025-1111"]),
        ("reused", ["CVE-2025-2222"]),
        ("indexed", []),
        ("redis", []),
    ]:
        assert [item.ident for item in await reopened.search(term)] == ids
    assert searched_index(statements)
    # rank=1 checks the actual postings against all four external content columns.
    await reopened.run(
        lambda db: db.execute(
            "INSERT INTO bulletin_search(bulletin_search,rank) "
            "VALUES('integrity-check',1)"
        ).close(),
        write=True,
    )


@pytest.mark.usefixtures("trigram")
async def test_failed_final_batch_resumes_without_duplicate_postings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import search_index

    store = await seeded(tmp_path)
    assert await store.run(
        lambda db: search_index.prepare(db, trigram=True), write=True
    )
    assert not await store.run(lambda db: search_index.advance(db, 2), write=True)
    await store.run(
        lambda db: db.execute(
            "CREATE TRIGGER abort_ready BEFORE INSERT ON meta "
            "WHEN NEW.key='search_checkpoint' AND NEW.value='ready' "
            "BEGIN SELECT RAISE(ABORT,'checkpoint failure'); END"
        ).close(),
        write=True,
    )
    with pytest.raises(sqlite3.IntegrityError, match="checkpoint failure"):
        await store.optimize()
    sql = trace(store, monkeypatch)
    assert len(await store.search("redis")) == 4  # noqa: PLR2004
    assert not searched_index(sql)
    await store.run(
        lambda db: db.execute("DROP TRIGGER abort_ready").close(), write=True
    )
    await store.optimize()
    assert len(await store.search("redis")) == 4  # noqa: PLR2004
    assert searched_index(sql)
    await store.run(
        lambda db: db.execute(
            "INSERT INTO bulletin_search(bulletin_search,rank) "
            "VALUES('integrity-check',1)"
        ).close(),
        write=True,
    )


@pytest.mark.parametrize(
    "module", ["no_such_fts(x)", "fts5(x,tokenize='missing_test_tokenizer')"]
)
async def test_sqlite_without_fts_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: str
) -> None:
    from src.plugins.cve_intel import search_index

    monkeypatch.setattr(
        search_index, "_PROBE", f"CREATE VIRTUAL TABLE temp.search_probe USING {module}"
    )
    store = await seeded(tmp_path)
    await store.optimize()
    sql = trace(store, monkeypatch)
    assert len(await store.search("redis")) == 4  # noqa: PLR2004
    assert not searched_index(sql)


@pytest.mark.usefixtures("trigram")
async def test_missing_tokenizer_allows_search_writes_and_later_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import search_index

    store = await seeded(tmp_path)
    await store.optimize()
    with monkeypatch.context() as absent:
        absent.setattr(
            search_index,
            "_PROBE",
            "CREATE VIRTUAL TABLE temp.search_probe USING fts5(x,tokenize='absent')",
        )
        downgraded = Store(store.path)
        await downgraded.init()
        await downgraded.optimize()
        await downgraded.run(
            lambda db: db.execute(
                "UPDATE bulletins SET title='new value' WHERE rowid=1"
            ).close(),
            write=True,
        )
        sql = trace(downgraded, absent)
        assert [item.ident for item in await downgraded.search("value")] == [
            _ROWS[0][0]
        ]
        assert not searched_index(sql)
    await store.optimize()
    statements = trace(store, monkeypatch)
    assert [item.ident for item in await store.search("value")] == [_ROWS[0][0]]
    assert searched_index(statements)


async def test_welcome_uses_partial_recent_urgent_index(tmp_path: Path) -> None:
    store = await seeded(tmp_path)
    query = (
        f"SELECT b.id FROM bulletins b WHERE {MATCH} AND b.score>=:urgent "
        "AND b.bootstrap_date BETWEEN :since AND :until"
    )
    params = {
        "urgent": URGENT_SCORE,
        "threshold": 0,
        "since": "2000",
        "until": "2100",
        "vendor": "[]",
        "keyword": "[]",
    }

    async def plan() -> str:
        return await store.run(
            lambda db: "\n".join(
                row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query, params)
            )
        )

    assert "urgent_by_bootstrap" not in await plan()
    await store.optimize()
    assert "urgent_by_bootstrap" in await plan()


async def test_background_optimization_failure_keeps_feed_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = runtime.Service(Config(cve_data_dir=tmp_path))
    await svc.initialize()
    failed = asyncio.Event()
    continued = asyncio.Event()
    messages: list[str] = []

    async def optimize() -> None:
        failed.set()
        message = "simulated index write failure"
        raise sqlite3.OperationalError(message)

    async def feed(_source: str, _client: httpx.AsyncClient) -> None:
        await failed.wait()
        await asyncio.sleep(0.02)
        continued.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(svc.store, "optimize", optimize, raising=False)
    monkeypatch.setattr(svc, "_feed", feed)
    sink = logger.add(lambda m: messages.append(str(m)), format="{message}")
    task = asyncio.create_task(svc.run())
    try:
        await asyncio.wait_for(continued.wait(), timeout=1)
        assert not task.done()
        assert "simulated index write failure" in "".join(messages)
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        logger.remove(sink)


def test_independent_cve_modules_do_not_import_ordinary_core() -> None:
    modules = Path(runtime.__file__).parent.glob("*.py")
    for path in modules:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                assert all("notification_core" not in n.name for n in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert "notification_core" not in (node.module or "")
                assert all(n.name != "notification_core" for n in node.names)


@pytest.mark.usefixtures("trigram")
async def test_incapable_reader_does_not_interrupt_capable_collector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.plugins.cve_intel import search_index
    from src.plugins.cve_intel.models import Fact, Page

    leader = await seeded(tmp_path)
    assert await leader.run(
        lambda db: search_index.prepare(db, trigram=True), write=True
    )
    assert not await leader.run(lambda db: search_index.advance(db, 2), write=True)
    follower = Store(leader.path)
    original = follower._connect

    def incapable() -> sqlite3.Connection:
        db = original()

        def authorize(action: int, table: str | None, *_: object) -> int:
            if table == "bulletin_search" and action in {
                sqlite3.SQLITE_READ,
                sqlite3.SQLITE_INSERT,
                sqlite3.SQLITE_DELETE,
            }:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(authorize)
        return db

    monkeypatch.setattr(follower, "_connect", incapable)
    with monkeypatch.context() as absent:
        absent.setattr(
            search_index, "_PROBE", "CREATE VIRTUAL TABLE temp.p USING absent"
        )
        await follower.init()
    assert len(await follower.search("redis")) == 4  # noqa: PLR2004
    assert await leader.run(lambda db: search_index.advance(db, 20), write=True)
    assert len(await follower.search("redis")) == 4  # noqa: PLR2004
    sql = trace(leader, monkeypatch)
    assert len(await leader.search("redis")) == 4  # noqa: PLR2004
    assert searched_index(sql)

    # If this worker then takes over ingestion, its first mutation invalidates
    # postings before SQLite can compile the previous leader's FTS triggers.
    ident = "CVE-2025-8888"
    await follower.ingest(
        "cve", Page([Fact(ident, ident, {"products": ["mixed"]})], {})
    )
    assert [item.ident for item in await leader.search("mixed")] == [ident]
    assert await leader.run(lambda db: search_index.advance(db, 1), write=True)
    await leader.optimize()
    assert [item.ident for item in await follower.search("mixed")] == [ident]
    assert [item.ident for item in await leader.search("mixed")] == [ident]
