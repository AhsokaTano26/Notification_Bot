"""Render complete, size-bounded QQ pages from source-owned business fields."""

from __future__ import annotations

import json
import re
import string
from io import StringIO
from typing import TYPE_CHECKING
from urllib.parse import quote, urlsplit

from .models import RenderedPart

if TYPE_CHECKING:
    from .models import Notification

PAGE = 1900
MAX_PAGES = 64
INPUT_LIMIT = PAGE * MAX_PAGES
HEADER_LIMIT = 400
LINK_LIMIT = 420
MARKUP = re.compile(f"[{re.escape(string.punctuation)}]")
FENCE = "```"


class ContentLimitError(ValueError):
    """The normalized event exceeds the supported content budget."""


def display_json(value: object) -> str:
    """Bound pretty-print expansion, including indentation in nested JSON."""
    output = StringIO()
    try:
        for chunk in json.JSONEncoder(
            ensure_ascii=False, indent=2, default=str
        ).iterencode(value):
            if output.tell() + len(chunk) > INPUT_LIMIT:
                raise ContentLimitError
            output.write(chunk)
    except RecursionError:
        raise ContentLimitError from None
    return output.getvalue()


def _escape(text: str) -> str:
    return MARKUP.sub(lambda match: "\\" + match[0], text)


def _clickable(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and not any(c.isspace() or not c.isprintable() for c in url)
        )
    except ValueError:
        return False


def _headers(note: Notification, fields: list[str]) -> tuple[str, str]:
    heading = f"{note.icon} {note.title} · {note.status}"
    if len(_escape(heading)) > HEADER_LIMIT or not heading.isprintable():
        fields.insert(0, heading)
        heading = "📨 通知"
    markdown, plain = f"**{_escape(heading)}**", heading
    for label, url in note.links:
        link = f"[{_escape(label)}]({quote(url, safe=':/?#@!$&*+,;=%')})"
        if (
            _clickable(url)
            and label.isprintable()
            and len(link) + len(markdown) <= HEADER_LIMIT + LINK_LIMIT
        ):
            markdown += "\n\n" + link
            plain += f"\n{label}：{url}"
        else:
            fields.append(f"{label}：{url}")
    return markdown, plain


def render(note: Notification) -> list[RenderedPart]:
    """Escape headings and isolate untrusted body text inside every page's fence."""
    size = sum(map(len, (note.title, note.body, note.status, note.icon)))
    size += sum(len(k) + len(v) + 2 for k, v in (*note.fields, *note.links))
    if size > INPUT_LIMIT:
        raise ContentLimitError
    fields = [f"{label}：{value}" for label, value in note.fields]
    markdown, plain = _headers(note, fields)
    body = "\n\n".join(filter(None, ("\n".join(fields), note.body)))
    # A zero-width separator after each backtick prevents injected closing fences.
    # Slice by the escaped length, retaining the exact original plain text.
    prefix = f"{markdown}\n\n{FENCE}text\n"
    suffix = f"\n{FENCE}"
    budget = min(PAGE - len(prefix) - len(suffix), PAGE - len(plain) - 2)
    chunks: list[str] = []
    page_label = len(" [64/64]")
    if len(body) + body.count("`") <= budget:
        chunks.append(body)
    else:
        start = used = 0
        for index, character in enumerate(body):
            cost = 2 if character == "`" else 1
            if used + cost > budget - page_label:
                chunks.append(body[start:index])
                start, used = index, 0
            used += cost
        chunks.append(body[start:])
    if len(chunks) > MAX_PAGES:
        raise ContentLimitError
    parts: list[RenderedPart] = []
    for index, content in enumerate(chunks, 1):
        label = f" [{index}/{len(chunks)}]" if len(chunks) > 1 else ""
        safe = content.replace("`", "`\u200b")
        parts.append(
            RenderedPart(
                f"{markdown}{label}\n\n{FENCE}text\n{safe}{suffix}",
                f"{plain}{label}\n\n{content}",
            )
        )
    return parts
