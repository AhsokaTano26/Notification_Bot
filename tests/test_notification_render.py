"""Frozen Kuma-style pages preserve Unicode bodies and bound both formats."""

# ruff: noqa: PLR2004

import pytest

from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.render import ContentLimitError, render


def test_layout_links_and_plain_parity() -> None:
    note = Notification(
        "kuma",
        "Service",
        "故障",
        "🔴",
        (("延迟", "12 ms"),),
        "超时",
        (("查看监控", "https://status.test/1"),),
    )
    [part] = render(note)
    assert (
        part.markdown
        == "**🔴 Service · 故障**\n\n[查看监控](https://status.test/1)\n\n"
        "```text\n延迟：12 ms\n\n超时\n```"
    )
    assert "查看监控：https://status.test/1" in part.plain
    assert "延迟：12 ms\n\n超时" in part.plain


def test_pagination_accounts_for_fences_titles_and_unicode() -> None:
    url = "https://host/" + "路" * 2500
    note = Notification(
        "kuma",
        "Danger*[]",
        "ok",
        "🟢",
        (("详情", "测" * 2100),),
        "🐝```" * 1500,
        (("长地址", url),),
    )
    pages = render(note)
    assert len(pages) > 1
    assert all(max(len(p.markdown), len(p.plain)) <= 1900 for p in pages)
    assert all(p.markdown.count("```") == 2 for p in pages)
    assert sum(p.plain.count("🐝") for p in pages) == 1500
    assert sum(p.plain.count("路") for p in pages) == 2500
    assert sum(p.plain.count("测") for p in pages) == 2100
    assert "\\*\\[\\]" in pages[0].markdown


def test_unsafe_links_long_headings_and_page_limit() -> None:
    pages = render(
        Notification(
            "generic",
            "T" * 2500,
            "通知",
            "🔵",
            links=(("unsafe", "javascript:alert(1)"),),
        )
    )
    assert sum(p.plain.count("T") for p in pages) == 2500
    assert all("](javascript" not in p.markdown for p in pages)
    with pytest.raises(ContentLimitError):
        render(Notification("generic", "x", "通知", "🔵", body="x" * 200000))


def test_nested_json_rendering_stops_at_normalized_budget() -> None:
    from src.plugins.notification_core.render import display_json

    value: object = ["x"] * 900
    for _ in range(120):
        value = [value]
    with pytest.raises(ContentLimitError):
        display_json(value)
    assert display_json({"a": 1}) == '{\n  "a": 1\n}'
