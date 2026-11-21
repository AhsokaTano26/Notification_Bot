"""Rate-limited cross-validation against a fixed vendor security database."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import TYPE_CHECKING

import httpx

from .feed_http import get_json
from .feed_records import cve_id, redhat_fact
from .models import Page

if TYPE_CHECKING:
    from .store import Store

_LOG = logging.getLogger(__name__)
ENDPOINT = "https://access.redhat.com/hydra/rest/securitydata/cve"
SCHEMA = """CREATE TABLE IF NOT EXISTS enrichment_checks(
 id TEXT, source TEXT, checked TEXT, status TEXT, error TEXT, next_check TEXT,
 PRIMARY KEY(id,source)) WITHOUT ROWID"""


def _fact(payload: dict, ident: str):
    fact = redhat_fact(payload)
    if fact.ident != ident:
        message = "Vendor returned a different CVE"
        raise ValueError(message)
    return fact


class Enricher:
    def __init__(self, store: Store) -> None:
        self.store = store

    async def initialize(self) -> None:
        await self.store.run(lambda db: db.execute(SCHEMA).close(), write=True)

    async def check(self, ident: str, client: httpx.AsyncClient) -> None:
        ident = cve_id(ident)
        status, error = "ok", ""
        try:
            payload = await get_json(client, f"{ENDPOINT}/{ident}.json")
            fact = _fact(payload, ident)
            await self.store.ingest("redhat", Page([fact], {}))
        except httpx.HTTPStatusError as exc:
            status = (
                "not_found"
                if exc.response.status_code == HTTPStatus.NOT_FOUND
                else "unavailable"
            )
            error = f"HTTP {exc.response.status_code}"
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            status, error = "unavailable", type(exc).__name__
        now = datetime.now(UTC)
        # Failed checks do not erase good evidence, or turn unknown into safe.
        values = (
            ident,
            "redhat",
            now.isoformat(),
            status,
            error,
            (now + timedelta(hours=24 if status == "ok" else 6)).isoformat(),
        )
        await self.store.run(
            lambda db: db.execute(
                "INSERT OR REPLACE INTO enrichment_checks VALUES(?,?,?,?,?,?)", values
            ).close(),
            write=True,
        )
        _LOG.info(
            "cve.source_check %s",
            json.dumps(
                {"id": ident, "source": "redhat", "status": status, "error": error},
                ensure_ascii=False,
            ),
        )

    async def run(self, client: httpx.AsyncClient) -> None:
        while True:
            now = datetime.now(UTC).isoformat()
            ids = await self.store.run(
                lambda db, now=now: [
                    r[0]
                    for r in db.execute(
                        "SELECT b.id FROM bulletins b LEFT JOIN enrichment_checks e "
                        "ON e.id=b.id AND e.source='redhat' WHERE b.id GLOB 'CVE-*' "
                        "AND (e.next_check IS NULL OR e.next_check<=?) "
                        "ORDER BY b.latest_event DESC,b.score DESC LIMIT 10",
                        (now,),
                    )
                ]
            )
            for ident in ids:
                await self.check(ident, client)
                await asyncio.sleep(1)
            await asyncio.sleep(60)
