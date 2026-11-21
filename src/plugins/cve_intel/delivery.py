"""Schedule each group's messages atomically with its event cursor."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

from .models import _CVE_ID

if TYPE_CHECKING:
    from sqlite3 import Connection, Row

    from .store import Store

BATCH = 500
SUMMARY_LIMIT = 12
SUMMARY_TEXT_LIMIT = 1750
MAX_ATTEMPTS = 6
MAX_SCORE = 100
MAX_TERMS = 12
MAX_TERM_LEN = 64
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS subscriptions(
       bot TEXT, grp TEXT, active INTEGER DEFAULT 1, threshold INTEGER DEFAULT 0,
       vendor TEXT DEFAULT '[]', keyword TEXT DEFAULT '[]', time TEXT DEFAULT '18:00',
       cursor INTEGER NOT NULL, welcomed INTEGER DEFAULT 0, last_day TEXT DEFAULT '',
       PRIMARY KEY(bot,grp))""",
    """CREATE TABLE IF NOT EXISTS digest_items(
       bot TEXT, grp TEXT, id TEXT, PRIMARY KEY(bot,grp,id))""",
    """CREATE TABLE IF NOT EXISTS summary_members(
       bot TEXT, grp TEXT, token TEXT, id TEXT, PRIMARY KEY(bot,grp,token,id))""",
    """CREATE TABLE IF NOT EXISTS deliveries(
       row_id INTEGER PRIMARY KEY, bot TEXT, grp TEXT, token TEXT,
       ident TEXT, body TEXT,
       state TEXT DEFAULT 'pending', tries INTEGER DEFAULT 0, available REAL DEFAULT 0,
       UNIQUE(bot,grp,token))""",
    "CREATE INDEX IF NOT EXISTS deliver_pending "
    "ON deliveries(bot,state,available,row_id)",
)

# Match either term within each filter, and require both filters to match.
MATCH = """
 b.withdrawn=0 AND b.score >= :threshold
 AND (json_array_length(:vendor)=0 OR EXISTS(
   SELECT 1 FROM json_each(:vendor) f JOIN json_each(b.vendors) v
   ON lower(v.value)=lower(f.value)))
 AND (json_array_length(:keyword)=0 OR EXISTS(
   SELECT 1 FROM json_each(:keyword) k WHERE instr(
   lower(b.id || ' ' || b.title || ' ' || b.products || ' ' || b.vendors),
   lower(k.value))>0))
"""
URGENT = """EXISTS (SELECT 1 FROM assessments a JOIN incidents i ON a.id=i.id
 WHERE a.id=b.id AND a.urgent=1 AND i.state NOT IN ('mitigated','resolved','withdrawn')
 AND i.suppressed_until<=:observed)"""


@dataclass(frozen=True)
class Job:
    row_id: int
    group: str
    ident: str
    body: str
    tries: int


def _setting(action: str, value: str) -> str | int:
    if (
        action == "threshold"
        and value.isascii()
        and value.isdecimal()
        and len(value) <= len(str(MAX_SCORE))
    ):
        number = int(value)
        if number <= MAX_SCORE:
            return number
    if action == "time" and re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
        return value
    if action in {"keyword", "vendor"}:
        terms = list(
            dict.fromkeys(
                x.strip() for x in value.replace("，", ",").split(",") if x.strip()
            )
        )
        if value == "-":
            return "[]"
        if (
            terms
            and len(terms) <= MAX_TERMS
            and all(len(x) <= MAX_TERM_LEN for x in terms)
        ):
            return json.dumps(terms, ensure_ascii=False)
    msg = "参数无效。阈值用 0-100，时间用 HH:MM。过滤词用逗号分隔，清空用 -。"
    raise ValueError(msg)


def _enqueue(
    db: Connection, sub: Row, token: str, *, body: str = "", ident: str = ""
) -> None:
    if ident:
        assessment = db.execute(
            "SELECT level,reason FROM assessments WHERE id=?", (ident,)
        ).fetchone()
        level = assessment["level"] if assessment else "P1"
        if (
            level != "P0"
            and db.execute(
                "SELECT 1 FROM alert_receipts WHERE bot=? AND grp"
                "=? AND id=? AND level='P0'",
                (sub["bot"], sub["grp"], ident),
            ).fetchone()
        ):
            return
        # Reserve before sending; an ambiguous transport result must keep this
        # receipt, including across restarts and late identity merges.
        reserved = db.execute(
            "INSERT OR IGNORE INTO alert_receipts VALUES(?,?,?,?,?)",
            (
                sub["bot"],
                sub["grp"],
                ident,
                level,
                assessment["reason"] if assessment else "legacy",
            ),
        )
        if not reserved.rowcount:
            return
    db.execute(
        """INSERT INTO deliveries(bot,grp,token,ident,body)
        SELECT :bot,:grp,:token,:ident,:body WHERE NOT EXISTS (
          SELECT 1 FROM summary_members WHERE bot=:bot AND grp=:grp
          AND token='welcome' AND id=:ident)
        ON CONFLICT(bot,grp,token) DO UPDATE SET state='pending',tries=0,available=0
        WHERE deliveries.state='cancelled'""",
        dict(sub, token=token, ident=ident, body=body),
    )


def _summary(rows: list[Row], heading: str) -> str:
    count = rows[0]["total"] if rows else 0
    lines = [f"{heading}（共 {count} 条）"]
    displayed = 0
    length = len(lines[0])
    for row in rows:
        link = (
            f"https://www.cve.org/CVERecord?id={row['id']}"
            if _CVE_ID.fullmatch(row["id"])
            else f"https://osv.dev/vulnerability/{row['id']}"
        )
        line = f"{row['id']} · {row['title'][:48]}\n{link}"
        if length + len(line) > SUMMARY_TEXT_LIMIT:
            break
        lines.append(line)
        length += len(line) + 1
        displayed += 1
    if count > displayed:
        lines.append(f"列出优先级最高的 {displayed} 条。")
    if rows:
        lines.append("发送 /cve 编号 查看证据、修复建议及来源。")
    return "\n".join(lines)


def _bootstrap(db: Connection, sub: Row, now: datetime) -> None:
    params = dict(sub)
    params.update(
        since=(now - timedelta(days=7))
        .astimezone(UTC)
        .isoformat(timespec="microseconds"),
        until=now.astimezone(UTC).isoformat(timespec="microseconds"),
        observed=now.astimezone(UTC).isoformat(timespec="microseconds"),
    )
    db.execute(
        f"""INSERT OR IGNORE INTO summary_members
        SELECT :bot,:grp,'welcome',b.id FROM bulletins b WHERE {MATCH}
        AND {URGENT} AND b.bootstrap_date BETWEEN :since AND :until""",
        params,
    )
    db.execute(
        "INSERT OR IGNORE INTO alert_receipts SELECT m.bo"
        "t,m.grp,m.id,a.level,'bootstrap summary' FROM su"
        "mmary_members m JOIN assessments a ON a.id=m.id "
        "WHERE m.bot=:bot AND m.grp=:grp AND m.token='wel"
        "come'",
        params,
    )
    _enqueue(db, sub, "welcome", body="近 7 天重大漏洞摘要")
    db.execute(
        "UPDATE subscriptions SET welcomed=1 WHERE bot=? AND grp=?",
        (sub["bot"], sub["grp"]),
    )


def _consume(db: Connection, sub: Row, now: datetime) -> bool:
    key = (sub["bot"], sub["grp"])
    rows = db.execute(
        f"""SELECT e.seq,e.id,e.previous,e.score AS event_score,
        CASE WHEN {MATCH} THEN b.score END score, {URGENT} urgent
        FROM events e LEFT JOIN bulletins b ON e.id=b.id
        WHERE e.seq>:cursor ORDER BY e.seq LIMIT :n""",
        dict(
            sub,
            n=BATCH,
            observed=now.astimezone(UTC).isoformat(timespec="microseconds"),
        ),
    ).fetchall()
    for row in rows:
        ident, score = row["id"], row["score"]
        if score is None or row["urgent"]:
            db.execute(
                "DELETE FROM digest_items WHERE bot=? AND grp=? AND id=?", (*key, ident)
            )
            if score is not None:
                level = db.execute(
                    "SELECT level FROM assessments WHERE id=?", (ident,)
                ).fetchone()[0]
                _enqueue(db, sub, f"urgent/{ident}/{level}", ident=ident)
        else:
            db.execute(
                "INSERT OR IGNORE INTO digest_items VALUES(?,?,?)", (*key, ident)
            )
    if rows:
        db.execute(
            "UPDATE subscriptions SET cursor=? WHERE bot=? AND grp=?",
            (rows[-1]["seq"], *key),
        )
    return len(rows) < BATCH


def _emergencies(db: Connection, sub: Row, now: datetime) -> None:
    """Recheck live controls so suppression expiry needs no feed revision."""
    rows = db.execute(
        f"""SELECT b.id,a.level FROM assessments a JOIN bulletins b ON a.id=b.id
        WHERE a.urgent=1 AND {URGENT} AND {MATCH}
        AND EXISTS(SELECT 1 FROM events e WHERE e.id=b.id AND e.seq>:since_seq)
        AND NOT EXISTS(SELECT 1 FROM alert_receipts r WHERE r.bot=:bot AND r.grp=:grp
          AND r.id=b.id AND (r.level=a.level OR r.level='P0')) LIMIT :n""",
        dict(
            sub,
            observed=now.astimezone(UTC).isoformat(timespec="microseconds"),
            n=BATCH,
        ),
    ).fetchall()
    for row in rows:
        _enqueue(db, sub, f"urgent/{row['id']}/{row['level']}", ident=row["id"])
        db.execute(
            "DELETE FROM digest_items WHERE bot=? AND grp=? AND id=?",
            (sub["bot"], sub["grp"], row["id"]),
        )


def _daily(db: Connection, sub: Row, local: datetime) -> None:
    day = local.date().isoformat()
    if local.strftime("%H:%M") < sub["time"] or day <= sub["last_day"]:
        return
    token = f"daily/{day}"
    added = db.execute(
        f"""INSERT OR IGNORE INTO summary_members
        SELECT :bot,:grp,:token,b.id FROM digest_items d JOIN bulletins b ON d.id=b.id
        WHERE d.bot=:bot AND d.grp=:grp AND {MATCH} AND NOT {URGENT}""",
        dict(
            sub,
            token=token,
            observed=local.astimezone(UTC).isoformat(timespec="microseconds"),
        ),
    ).rowcount
    if added:
        _enqueue(db, sub, token, body=f"{day} 漏洞日报")
    key = (sub["bot"], sub["grp"])
    db.execute("DELETE FROM digest_items WHERE bot=? AND grp=?", key)
    db.execute("UPDATE subscriptions SET last_day=? WHERE bot=? AND grp=?", (day, *key))


def _queued_summary(db: Connection, row: Row) -> str:
    sub = db.execute(
        "SELECT * FROM subscriptions WHERE bot=? AND grp=? AND active=1",
        (row["bot"], row["grp"]),
    ).fetchone()
    if sub is None:
        return ""
    welcome = row["token"] == "welcome"
    threshold = URGENT if welcome else f"NOT {URGENT}"
    rows = db.execute(
        f"""SELECT b.id,b.score,b.title,count(*) OVER() total
        FROM summary_members m JOIN bulletins b ON b.id=m.id
        WHERE m.bot=:bot AND m.grp=:grp AND m.token=:token AND {threshold} AND {MATCH}
        ORDER BY b.score DESC,b.bootstrap_date DESC,b.id LIMIT :n""",
        dict(
            sub,
            token=row["token"],
            observed=datetime.now(UTC).isoformat(timespec="microseconds"),
            n=SUMMARY_LIMIT,
        ),
    ).fetchall()
    return _summary(rows, row["body"]) if rows or welcome else ""


class Notifications:
    def __init__(self, store: Store, timezone: str) -> None:
        self.store = store
        self.zone = ZoneInfo(timezone)

    async def initialize(self) -> None:
        def create(db: Connection) -> None:
            for sql in SCHEMA:
                db.execute(sql)
            if "since_seq" not in {
                row[1] for row in db.execute("PRAGMA table_info(subscriptions)")
            }:
                db.execute(
                    "ALTER TABLE subscriptions ADD COLUMN since_seq I"
                    "NTEGER NOT NULL DEFAULT 0"
                )
                db.execute("UPDATE subscriptions SET since_seq=cursor")
            db.execute("CREATE INDEX IF NOT EXISTS event_identity ON events(id,seq)")
            db.execute(
                "CREATE INDEX IF NOT EXISTS urgent_assessments ON"
                " assessments(urgent,id)"
            )
            # Existing pending/sent/unknown urgent jobs already consumed their
            # ordinary alert entitlement before this policy migration.
            db.execute(
                "INSERT OR IGNORE INTO alert_receipts SELECT bot,"
                "grp,ident,'P1','legacy delivery' FROM deliveries"
                " WHERE ident!='' AND state!='cancelled'"
            )

        await self.store.run(create, write=True)

    async def configure(self, bot: str, group: str, action: str, value: str) -> str:
        key = (bot, group)

        def edit(db: Connection) -> str:
            if action == "on":
                db.execute(
                    """INSERT INTO subscriptions(bot,grp,cursor,since_seq)
                    SELECT ?,?,COALESCE(MAX(seq),0),COALESCE(MAX(seq),0)
                    FROM events WHERE true
                    ON CONFLICT(bot,grp) DO UPDATE SET active=1,cursor=
                    CASE WHEN active=1 THEN cursor ELSE excluded.cursor END,
                    since_seq=CASE WHEN active=1 THEN since_seq
                                   ELSE excluded.since_seq END""",
                    key,
                )
                return "本群已订阅 CVE 情报。"
            if action == "off":
                db.execute(
                    "UPDATE subscriptions SET active=0 WHERE bot=? AND grp=?", key
                )
                db.execute("DELETE FROM digest_items WHERE bot=? AND grp=?", key)
                db.execute("DELETE FROM summary_members WHERE bot=? AND grp=?", key)
                db.execute(
                    "DELETE FROM deliveries WHERE bot=? AND grp=? AND state='pending'",
                    key,
                )
                return "已关闭本群订阅。"
            sub = db.execute(
                "SELECT * FROM subscriptions WHERE bot=? AND grp=?", key
            ).fetchone()
            if not sub or not sub["active"]:
                return "本群尚未订阅。使用 /cve sub on 开启。"
            if action == "show":
                states = dict(
                    db.execute(
                        "SELECT state,count(*) FROM deliveries "
                        "WHERE bot=? AND grp=? GROUP BY state",
                        key,
                    )
                )
                return (
                    f"阈值 {sub['threshold']} 分，日报 {sub['time']}"
                    f"（{self.zone.key}）\n"
                    f"厂商 {', '.join(json.loads(sub['vendor'])) or '全部'}\n"
                    f"关键词 {', '.join(json.loads(sub['keyword'])) or '全部'}\n"
                    f"待投递 {states.get('pending', 0)}，"
                    f"结果待核对 {states.get('unknown', 0)}，"
                    f"已拒收 {states.get('failed', 0)}"
                )
            normalized = _setting(action, value)
            # _setting only accepts these four column names.
            db.execute(
                f"UPDATE subscriptions SET {action}=? WHERE bot=? AND grp=?",
                (normalized, *key),
            )
            return "已更新本群订阅。"

        return await self.store.run(edit, write=action != "show")

    async def schedule(self, now: datetime) -> None:
        def plan(db: Connection) -> None:
            if not db.execute(
                "SELECT value FROM meta WHERE key='initialized_at'"
            ).fetchone():
                return
            rebuilding = db.execute(
                "SELECT 1 FROM meta WHERE key='policy_rebuild'"
            ).fetchone()
            for sub in db.execute(
                "SELECT * FROM subscriptions WHERE active=1"
            ).fetchall():
                if not sub["welcomed"]:
                    if rebuilding:
                        continue
                    _bootstrap(db, sub, now)
                if _consume(db, sub, now):
                    _emergencies(db, sub, now)
                    _daily(db, sub, now.astimezone(self.zone))

        await self.store.run(plan, write=True)

    async def recover(self) -> None:
        """Only the elected sender calls this after obtaining the process lock."""

        def reset(db: Connection) -> None:
            db.execute("UPDATE deliveries SET state='unknown' WHERE state='sending'")
            db.execute("UPDATE deliveries SET state='pending' WHERE state='preparing'")

        await self.store.run(reset, write=True)

    async def next_job(self, bot: str, now: datetime) -> Job | None:
        def claim(db: Connection) -> Job | None:
            row = db.execute(
                """SELECT * FROM deliveries WHERE bot=? AND state='pending'
                AND available<=? ORDER BY (ident!='') DESC,row_id LIMIT 1""",
                (bot, now.timestamp()),
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE deliveries SET state='preparing',tries=tries+1 WHERE row_id=?",
                (row["row_id"],),
            )
            body = row["body"] if row["ident"] else _queued_summary(db, row)
            return Job(row["row_id"], row["grp"], row["ident"], body, row["tries"] + 1)

        return await self.store.run(claim, write=True)

    async def sending(self, job: Job) -> None:
        await self.store.run(
            lambda db: (
                db.execute(
                    "UPDATE deliveries SET state='sending' "
                    "WHERE row_id=? AND state='preparing'",
                    (job.row_id,),
                ).rowcount
            ),
            write=True,
        )

    async def finish(
        self, job: Job, state: str, now: datetime, *, delay: float = 0
    ) -> None:
        if state == "retry":
            state = "pending" if job.tries < MAX_ATTEMPTS else "failed"

        def settle(db: Connection) -> None:
            prior = db.execute(
                "SELECT bot,grp,ident,token,state FROM deliveries WHERE row_id=?",
                (job.row_id,),
            ).fetchone()
            db.execute(
                "UPDATE deliveries SET state=?,available=? "
                "WHERE row_id=? AND state IN ('preparing','sending')",
                (state, now.timestamp() + delay, job.row_id),
            )
            if (
                prior
                and prior["ident"]
                and state == "cancelled"
                and prior["state"] == "preparing"
            ):
                level = "P0" if prior["token"].endswith("/P0") else "P1"
                db.execute(
                    "DELETE FROM alert_receipts WHERE bot=? AND grp=? "
                    "AND id=? AND level=?",
                    (prior["bot"], prior["grp"], prior["ident"], level),
                )
            if state != "pending" and not job.ident:
                db.execute(
                    "DELETE FROM summary_members WHERE (bot,grp,token) IN "
                    "(SELECT bot,grp,token FROM deliveries WHERE row_id=?)",
                    (job.row_id,),
                )

        await self.store.run(settle, write=True)

    async def eligible(self, bot: str, job: Job) -> bool:
        if job.ident:
            item = await self.store.lookup(job.ident)
            if item is None or not item.urgent:
                return False

        def matches(db: Connection) -> bool:
            sub = db.execute(
                "SELECT * FROM subscriptions WHERE active=1 AND bot=? AND grp=?",
                (bot, job.group),
            ).fetchone()
            if not sub or not job.ident:
                return bool(sub)
            return bool(
                db.execute(
                    f"SELECT 1 FROM bulletins b WHERE b.id=:id AND {URGENT} "
                    f"AND {MATCH}",
                    dict(
                        sub,
                        id=job.ident,
                        observed=datetime.now(UTC).isoformat(timespec="microseconds"),
                    ),
                ).fetchone()
            )

        return await self.store.run(matches)
