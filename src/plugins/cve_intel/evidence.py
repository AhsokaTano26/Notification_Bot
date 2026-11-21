"""Bounded, attributable source material. External prose is always data."""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

TEXT_LIMIT = 16000


def text(value: object, limit: int = TEXT_LIMIT) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", value).strip()[:limit]


def url(value: object) -> str:
    value = text(value, 2048)
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or any(c.isspace() for c in value)
    ):
        return ""
    return value


def material(data: dict, descriptions: list[str], references: list[dict]) -> dict:
    """Keep primary evidence plus an audit digest without unbounded raw JSON."""
    return {
        "descriptions": [v for raw in descriptions[:8] if (v := text(raw))],
        "links": [
            {"url": link, "tags": ref.get("tags", [])[:12]}
            for ref in references[:64]
            if (link := url(ref.get("url")))
        ],
        "record_hash": hashlib.sha256(
            json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest(),
    }
