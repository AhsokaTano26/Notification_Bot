"""Forward a small, generic JSON notification to one QQ group."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from nonebot import get_driver, require
from nonebot.drivers import HTTPServerSetup, Request, Response
from yarl import URL

if TYPE_CHECKING:
    from nonebot.drivers import ASGIMixin

require("src.plugins.notification_core")
from src.plugins import notification_core, runtime_config
from src.plugins.notification_core.models import Notification

MAX_MESSAGE_LENGTH = 1900
DISPLAY_TIMEZONE = timezone(timedelta(hours=8))
ALLOWED_FIELDS = frozenset(
    {"title", "message", "source", "level", "timestamp", "fields", "url"}
)
LEVELS = {
    "info": ("🔵", "通知"),
    "success": ("🟢", "成功"),
    "warning": ("🟡", "警告"),
    "error": ("🔴", "错误"),
}


def _optional_text(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError
    return value.strip()


def _timestamp(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError
    return timestamp.astimezone(DISPLAY_TIMEZONE).isoformat(sep=" ", timespec="seconds")


def _fields(value: Any) -> list[tuple[str, str]]:
    if value is None:
        return []
    if not isinstance(value, dict):
        raise TypeError
    fields: list[tuple[str, str]] = []
    for key, field_value in value.items():
        if not isinstance(key, str) or not key.strip():
            raise ValueError
        if not isinstance(field_value, (str, int, float, bool)):
            raise TypeError
        display = (
            str(field_value).lower()
            if isinstance(field_value, bool)
            else str(field_value)
        )
        fields.append((key.strip(), display))
    return fields


def _validated_url(payload: dict[str, Any]) -> str:
    url = _optional_text(payload, "url")
    if payload.get("url") is not None:
        parsed_url = urlsplit(url)
        if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
            raise ValueError
    return url


def _header_line(title: str, level: Any) -> str:
    if level is not None and (not isinstance(level, str) or level not in LEVELS):
        raise ValueError
    if level:
        icon, level_name = LEVELS[level]
        return f"{icon} {title or level_name}"
    return title


def _build_message(payload: Any) -> Notification:
    if not isinstance(payload, dict):
        raise TypeError
    if payload.keys() - ALLOWED_FIELDS:
        raise ValueError
    message = payload.get("message")
    if not isinstance(message, str) or not message.strip():
        raise ValueError

    title = _optional_text(payload, "title")
    source = _optional_text(payload, "source")
    url = _validated_url(payload)
    header = _header_line(title, payload.get("level"))
    lines = [header] if header else []

    metadata = [("来源", source)] if source else []
    if timestamp := _timestamp(payload.get("timestamp")):
        metadata.append(("时间", timestamp))
    metadata.extend(_fields(payload.get("fields")))
    lines.extend(f"{key}：{value}" for key, value in metadata)
    if metadata:
        lines.append("")
    lines.append(message.strip())
    if url:
        lines.append(f"链接：{url}")

    text = "\n".join(lines)
    if len(text) > MAX_MESSAGE_LENGTH:
        raise ValueError
    icon, status = LEVELS[payload.get("level") or "info"]
    links = (("查看详情", url),) if url else ()
    return Notification(
        "generic",
        title or "通用通知",
        status,
        icon,
        tuple(metadata),
        message.strip(),
        links,
        priority=int(payload.get("level") == "error"),
    )


def _format_message(payload: Any) -> Notification | None:
    try:
        return _build_message(payload)
    except (TypeError, ValueError, OverflowError):
        return None


async def handle_generic_webhook(request: Request) -> Response:
    """Validate a generic notification and send it to the configured group."""
    if notification_core.oversized(request):
        return notification_core.response(
            400, {"detail": "notification request too large"}
        )
    message = _format_message(request.json)
    if message is None:
        return notification_core.response(
            400,
            {"detail": "invalid notification JSON or QQ message too long"},
        )

    group_openid = await runtime_config.store.get_setting(
        "GENERAL_WEBHOOK_GROUP_OPENID"
    )
    if not group_openid:
        return notification_core.response(
            503, {"detail": "general webhook target group is not configured"}
        )

    return await notification_core.forward(
        request, (message,), "GENERAL_WEBHOOK_GROUP_OPENID", [group_openid]
    )


cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/webhook/general"),
        method="POST",
        name="generic-webhook",
        handle_func=handle_generic_webhook,
    )
)
