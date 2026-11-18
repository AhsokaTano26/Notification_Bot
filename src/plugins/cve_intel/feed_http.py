"""HTTP transport and atomic on-disk snapshots for public providers."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from pathlib import Path

CHUNK = 256 * 1024
JSON_LIMIT = 96 * 1024 * 1024
TRIES = 4


def _retry_delay(response: httpx.Response, attempt: int) -> float:
    value = response.headers.get("retry-after", "")
    if value.isdecimal():
        return float(value)
    if value:
        try:
            return max(
                (parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds(),
                0,
            )
        except (ValueError, TypeError, OverflowError):
            pass
    if response.status_code == HTTPStatus.FORBIDDEN:
        until = response.headers.get("x-ratelimit-reset", "")
        if until.isdecimal():
            return max(float(until) - datetime.now(UTC).timestamp(), 0)
    return float(2**attempt)


async def fetch[T](
    client: httpx.AsyncClient,
    url: str,
    consume: Callable[[httpx.Response], Awaitable[T]],
    *,
    headers: dict | None = None,
    params: dict | None = None,
) -> T:
    for attempt in range(TRIES):
        try:
            async with client.stream(
                "GET",
                url,
                params=params,
                headers=headers,
                follow_redirects=not (headers and "apiKey" in headers),
            ) as response:
                status = response.status_code
                limited = status == HTTPStatus.FORBIDDEN and (
                    response.headers.get("x-ratelimit-remaining") == "0"
                    or "retry-after" in response.headers
                )
                retry = (
                    status == HTTPStatus.TOO_MANY_REQUESTS
                    or status >= HTTPStatus.INTERNAL_SERVER_ERROR
                    or limited
                )
                if not retry or attempt + 1 == TRIES:
                    response.raise_for_status()
                    return await consume(response)
                delay = _retry_delay(response, attempt)
        except httpx.TransportError:
            if attempt + 1 == TRIES:
                raise
            delay = float(2**attempt)
        await asyncio.sleep(delay)
    raise RuntimeError("Retry budget exhausted")  # noqa: TRY003


async def get_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict | None = None,
    params: dict | None = None,
) -> dict:
    async def read_response(response: httpx.Response) -> dict:
        buf = bytearray()
        async for block in response.aiter_bytes(CHUNK):
            buf.extend(block)
            if len(buf) > JSON_LIMIT:
                raise ValueError("Official JSON response exceeds size limit")  # noqa: TRY003
        obj = json.loads(buf)
        if not isinstance(obj, dict):
            raise TypeError("Expected JSON object")  # noqa: TRY003
        return obj

    return await fetch(client, url, read_response, headers=headers, params=params)


def _partial_state(temp: Path, metadata: Path) -> tuple[dict, dict]:
    headers = {"Accept-Encoding": "identity"}
    if not (temp.is_file() and metadata.is_file()):
        return {}, headers
    saved = json.loads(metadata.read_text(encoding="utf-8"))
    size = temp.stat().st_size
    if saved.get("etag") and 0 < size < saved.get("total", 0):
        headers.update({"Range": f"bytes={size}-", "If-Range": saved["etag"]})
    return saved, headers


def _new_state(response: httpx.Response) -> dict:
    length = response.headers.get("content-length", "")
    tag = response.headers.get("etag", "")
    plain = response.headers.get("content-encoding", "identity") == "identity"
    total = int(length) if length.isdecimal() and plain else 0
    return {
        "etag": tag if tag.startswith('"') and plain else "",
        "total": total,
        "modified": response.headers.get("last-modified", ""),
    }


def _validate_range(response: httpx.Response, saved: dict, temp: Path) -> None:
    extent = re.fullmatch(
        r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("content-range", "")
    )
    if (
        not extent
        or not temp.exists()
        or temp.stat().st_size != int(extent[1])
        or int(extent[3]) != saved.get("total")
        or int(extent[2]) + 1 != int(extent[3])
        or response.headers.get("etag") != saved.get("etag")
    ):
        raise ValueError("Invalid archive range or changed validator")  # noqa: TRY003


def _seal(temp: Path, metadata: Path, directory: Path) -> str:
    with temp.open("rb") as fp:
        digest = hashlib.sha256()
        for chunk in iter(lambda: fp.read(CHUNK), b""):
            digest.update(chunk)
        key = digest.hexdigest()
    temp.replace(directory / key)
    metadata.unlink(missing_ok=True)
    return key


async def download(
    client: httpx.AsyncClient, url: str, directory: Path
) -> tuple[str, str]:
    """Cache only complete downloads. Resume interrupted validated byte ranges."""
    await asyncio.to_thread(directory.mkdir, parents=True, exist_ok=True)
    basename = hashlib.sha256(url.encode()).hexdigest()
    temp, meta = directory / f"{basename}.part", directory / f"{basename}.meta"
    state, headers = _partial_state(temp, meta)
    if state.get("total") and temp.stat().st_size == state["total"]:
        return await asyncio.to_thread(_seal, temp, meta, directory), state["modified"]

    async def consume(response: httpx.Response) -> tuple[str, str]:
        nonlocal state
        partial = response.status_code == HTTPStatus.PARTIAL_CONTENT
        if partial:
            _validate_range(response, state, temp)
        else:
            meta.unlink(missing_ok=True)
            state = _new_state(response)
        with temp.open("ab" if partial else "wb") as output:
            if not partial:
                sidecar = meta.with_suffix(".new")
                sidecar.write_text(json.dumps(state), encoding="utf-8")
                sidecar.replace(meta)
            try:
                async for block in response.aiter_bytes(CHUNK):
                    await asyncio.to_thread(output.write, block)
            finally:
                output.flush()
                _, updated = _partial_state(temp, meta)
                headers.clear()
                headers.update(updated)
        if state["total"] and temp.stat().st_size != state["total"]:
            raise httpx.ReadError("Incomplete archive response")  # noqa: TRY003
        return await asyncio.to_thread(_seal, temp, meta, directory), state["modified"]

    try:
        return await fetch(client, url, consume, headers=headers)
    except (httpx.HTTPStatusError, ValueError) as error:
        if (
            isinstance(error, httpx.HTTPStatusError)
            and error.response.status_code != HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE
        ):
            raise
        # Discard an unusable validator. A fresh GET can then start at byte zero.
        meta.unlink(missing_ok=True)
        headers.clear()
        headers["Accept-Encoding"] = "identity"
        return await fetch(client, url, consume, headers=headers)


def cached(directory: Path, key: str) -> bool:
    return len(key) == 64 and key.isalnum() and (directory / key).is_file()  # noqa: PLR2004


def prune(directory: Path, keep: set[str]) -> None:
    """Called after the consumer has durably acknowledged the preceding page."""
    for path in directory.glob("*"):
        if path.name not in keep and cached(directory, path.name):
            path.unlink(missing_ok=True)
