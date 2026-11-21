"""Forward Uptime Kuma webhooks to a configured QQ group."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

from nonebot import get_driver, require
from nonebot.drivers import HTTPServerSetup, Request, Response
from yarl import URL

if TYPE_CHECKING:
    from nonebot.drivers import ASGIMixin

require("src.plugins.notification_core")
from src.plugins import notification_core, runtime_config
from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.render import ContentLimitError, display_json

UTC_PLUS_8 = timezone(timedelta(hours=8))
URGENT_CERTIFICATE_EXPIRY_DAYS = 7
WARNING_CERTIFICATE_EXPIRY_DAYS = 30
CERTIFICATE_EXPIRY_PATTERN = re.compile(
    r"^\[(?P<monitor_name>[^\]]+)]\[(?P<url>https?://[^\]]+)]\s+"
    r"server certificate\s+(?P<domain>\S+)\s+will expire in\s+"
    r"(?P<days>\d+)\s+days?\.?$",
    re.IGNORECASE,
)


def _format_webhook_message(payload: Any, raw_body: Any) -> str:
    if isinstance(payload, dict):
        for key in ("msg", "message"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return display_json(payload)

    if isinstance(raw_body, bytes):
        return raw_body.decode("utf-8", errors="replace").strip()
    if isinstance(raw_body, str):
        return raw_body.strip()
    return ""


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _first_value(data: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = data.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def _utc_plus_8(value: str) -> str:
    """Convert an ISO 8601 UTC timestamp to UTC+8 for display."""
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(UTC_PLUS_8).isoformat(
            sep=" ", timespec="milliseconds"
        )
    except (ValueError, OverflowError):
        return value


def _status(status: Any) -> tuple[str, str]:
    labels = {
        "0": ("🔴", "故障"),
        "1": ("🟢", "正常"),
        "2": ("🟡", "等待中"),
        "3": ("🔵", "维护中"),
    }
    return labels.get(str(status), ("⚪", "未知状态"))


def _certificate_expiry(message: str) -> dict[str, str] | None:
    """Extract certificate-expiry details from Uptime Kuma's default message."""
    match = CERTIFICATE_EXPIRY_PATTERN.match(message.strip())
    return match.groupdict() if match else None


def _certificate_expiry_status(days: int) -> tuple[str, str]:
    if days <= URGENT_CERTIFICATE_EXPIRY_DAYS:
        return "🔴", "证书即将到期"
    if days <= WARNING_CERTIFICATE_EXPIRY_DAYS:
        return "🟡", "证书即将到期"
    return "🔵", "证书到期提醒"


def _notification_fields(
    monitor: dict[str, Any],
    heartbeat: dict[str, Any],
    monitor_name: str | None,
    certificate_expiry: dict[str, str] | None,
) -> list[tuple[str, str]]:
    """Build structured fields for a notification."""
    fields: list[tuple[str, str]] = []
    if monitor_name:
        fields.append(("监控", monitor_name))
    if monitor_type := _first_value(monitor, "type"):
        fields.append(("类型", monitor_type))
    if url := _first_value(monitor, "url", "hostname"):
        fields.append(("地址", url))
    elif certificate_expiry:
        fields.append(("地址", certificate_expiry["url"]))
    if certificate_expiry:
        fields.extend(
            [
                ("证书域名", certificate_expiry["domain"]),
                ("剩余时间", f"{certificate_expiry['days']} 天"),
            ]
        )
    if monitor_id := _first_value(monitor, "id"):
        fields.append(("监控 ID", monitor_id))
    if ping := _first_value(heartbeat, "ping"):
        fields.append(("延迟", f"{ping} ms"))
    if time := _first_value(heartbeat, "time"):
        fields.append(("时间", _utc_plus_8(time)))
    return fields


def _uptime_kuma_notification(payload: Any, raw_body: Any) -> Notification:
    """Normalize fields of an Uptime Kuma alert."""
    message = _format_webhook_message(payload, raw_body)
    monitor = _object(payload.get("monitor")) if isinstance(payload, dict) else {}
    heartbeat = _object(payload.get("heartbeat")) if isinstance(payload, dict) else {}
    icon, status = _status(heartbeat.get("status"))
    monitor_name = _first_value(monitor, "name")
    certificate_expiry = _certificate_expiry(message)
    if certificate_expiry:
        # Only the 7/30-day thresholds need a numeric value.
        digits = certificate_expiry["days"].lstrip("0") or "0"
        days = (
            int(digits)
            if len(digits) <= len(str(WARNING_CERTIFICATE_EXPIRY_DAYS))
            else WARNING_CERTIFICATE_EXPIRY_DAYS + 1
        )
        icon, status = _certificate_expiry_status(days)
        monitor_name = monitor_name or certificate_expiry["monitor_name"]

    fields = _notification_fields(monitor, heartbeat, monitor_name, certificate_expiry)
    monitor_id = _first_value(monitor, "id")

    links = (
        (
            (
                "查看监控",
                f"https://status.tano.asia/dashboard/{quote(monitor_id, safe='')}",
            ),
        )
        if monitor_id
        else ()
    )
    return Notification(
        "kuma",
        monitor_name or "Uptime Kuma",
        status,
        icon,
        tuple(fields),
        message,
        links,
        priority=int(icon == "🔴"),
    )


async def _forward_uptime_kuma_webhook(request: Request, route: str) -> Response:
    group = await runtime_config.store.get_setting(route)
    if not group:
        return notification_core.response(
            503, {"detail": "Uptime Kuma target group is not configured"}
        )
    if notification_core.oversized(request):
        return notification_core.response(
            400, {"detail": "notification request too large"}
        )
    try:
        note = _uptime_kuma_notification(request.json, request.content)
    except (ContentLimitError, UnicodeError):
        return notification_core.response(
            400, {"detail": "invalid notification content"}
        )

    return await notification_core.forward(request, (note,), route, [group])


async def handle_uptime_kuma_webhook(request: Request) -> Response:
    """Forward an Uptime Kuma webhook to the configured group."""
    return await _forward_uptime_kuma_webhook(request, "TARGET_GROUP_OPENID")


async def handle_lanunion_uptime_kuma_webhook(request: Request) -> Response:
    """Forward a Lanunion Uptime Kuma webhook to its configured group."""
    return await _forward_uptime_kuma_webhook(request, "TARGET_GROUP_LANUNION_OPENID")


cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/uptime-kuma"),
        method="POST",
        name="uptime-kuma-webhook",
        handle_func=handle_uptime_kuma_webhook,
    )
)
cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/uptime-kuma/lanunion"),
        method="POST",
        name="uptime-kuma-lanunion-webhook",
        handle_func=handle_lanunion_uptime_kuma_webhook,
    )
)
