"""Immutable source data and paired QQ representations."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Notification:
    source: str
    title: str
    status: str
    icon: str
    fields: tuple[tuple[str, str], ...] = ()
    body: str = ""
    links: tuple[tuple[str, str], ...] = ()
    priority: int = 0


@dataclass(frozen=True, slots=True)
class RenderedPart:
    markdown: str
    plain: str
