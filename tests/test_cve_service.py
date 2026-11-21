"""Collector failures retain a useful diagnostic and the committed checkpoint."""

from __future__ import annotations

import asyncio
import io
import json
import zipfile
from contextlib import suppress
from typing import TYPE_CHECKING

import httpx
from nonebot import logger

from src.plugins.cve_intel.config import Config
from src.plugins.cve_intel.service import Service

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

COMMITTED_RECORDS = 200


async def test_feed_failure_logs_traceback_and_last_committed_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as files:
        for index in range(COMMITTED_RECORDS):
            ident = f"TEST-{index}"
            files.writestr(f"{ident}.json", json.dumps({"id": ident}))
        files.writestr("broken.json", "{")

    def serve(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=archive.getvalue())

    service = Service(Config(cve_data_dir=tmp_path))
    await service.initialize()
    saved = asyncio.Event()
    save_status = service._save_status

    async def save_and_signal(
        source: str, delay: float, failures: int, error: str
    ) -> None:
        await save_status(source, delay, failures, error)
        saved.set()

    monkeypatch.setattr(service, "_save_status", save_and_signal)
    messages: list[str] = []
    handler = logger.add(
        lambda message: messages.append(str(message)),
        format="{message}",
        filter="src.plugins.cve_intel.service",
        diagnose=False,
        backtrace=False,
    )
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
            task = asyncio.create_task(service._feed("osv", client))
            try:
                await asyncio.wait_for(saved.wait(), timeout=5)
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
    finally:
        logger.remove(handler)

    output = "\n".join(messages)
    assert "Expecting property name" in output
    assert "Traceback" in output and "_osv_archive" in output
    assert "'offset': 200" in output
    assert (await service.store.cursor("osv"))["offset"] == COMMITTED_RECORDS
    assert await service.feed_errors() == {"osv": "JSONDecodeError"}
