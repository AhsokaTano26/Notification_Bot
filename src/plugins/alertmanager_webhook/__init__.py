"""Forward Alertmanager webhook alerts to a dedicated QQ group."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, cast

from nonebot import get_driver, require
from nonebot.drivers import HTTPServerSetup, Request, Response
from yarl import URL

if TYPE_CHECKING:
    from nonebot.drivers import ASGIMixin

require("src.plugins.notification_core")
from src.plugins import notification_core, runtime_config
from src.plugins.notification_core.models import Notification
from src.plugins.notification_core.store import MAX_NOTES

UTC_PLUS_8 = timezone(timedelta(hours=8))


def _object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _value(data: dict[str, Any], key: str) -> str | None:
    value = data.get(key)
    return str(value).strip() if value is not None and str(value).strip() else None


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


def _group_openids(value: str) -> list[str]:
    """Parse a database group setting into unique group OpenIDs."""
    openids = (openid.strip() for openid in value.split(","))
    return list(dict.fromkeys(openid for openid in openids if openid))


def _alert_status(status: str | None) -> tuple[str, str]:
    labels = {
        "firing": ("🔴", "告警中"),
        "resolved": ("🟢", "已恢复"),
    }
    return labels.get((status or "").lower(), ("⚪", status or "未知状态"))


def _format_alert(
    alert: dict[str, Any],
    common_labels: dict[str, Any],
    common_annotations: dict[str, Any],
    group_status: str | None,
) -> Notification:
    """Normalize ordered fields for one Alertmanager alert."""
    labels = common_labels | _object(alert.get("labels"))
    annotations = common_annotations | _object(alert.get("annotations"))
    icon, status = _alert_status(_value(alert, "status") or group_status)
    alert_name = _value(labels, "alertname") or "未命名告警"
    fields: list[tuple[str, str]] = []
    for label, key in (
        ("等级", "severity"),
        ("实例", "instance"),
        ("任务", "job"),
        ("服务", "service"),
    ):
        if value := _value(labels, key):
            fields.append((label, value))
    if summary := _value(annotations, "summary"):
        fields.append(("摘要", summary))
    if description := _value(annotations, "description"):
        fields.append(("描述", description))
    if starts_at := _value(alert, "startsAt"):
        fields.append(("开始", _utc_plus_8(starts_at)))
    if (ends_at := _value(alert, "endsAt")) and not ends_at.startswith("0001-01-01"):
        fields.append(("结束", _utc_plus_8(ends_at)))

    return Notification(
        "alertmanager",
        alert_name,
        status,
        icon,
        tuple(fields),
        priority=int(icon == "🔴"),
    )


async def _forward_alertmanager_webhook(
    request: Request,
    route_name: str,
    route: str,
) -> Response:
    """Parse every Alertmanager alert and forward it to all route targets."""
    target_group_openids = _group_openids(await runtime_config.store.get_setting(route))
    if not target_group_openids:
        return notification_core.response(
            503,
            {"detail": f"Alertmanager {route_name} target groups are not configured"},
        )

    if notification_core.oversized(request):
        return notification_core.response(
            400, {"detail": "notification request too large"}
        )
    payload = _object(request.json)
    alert_values = payload.get("alerts")
    if not isinstance(alert_values, list):
        return notification_core.response(
            400, {"detail": "Alertmanager alerts array is missing"}
        )
    alerts = [alert for alert in alert_values if isinstance(alert, dict)]
    if not alerts:
        return notification_core.response(
            400, {"detail": "Alertmanager alerts array is empty"}
        )

    common_labels = _object(payload.get("commonLabels"))
    common_annotations = _object(payload.get("commonAnnotations"))
    group_status = _value(payload, "status")
    if len(alerts) > MAX_NOTES:
        return notification_core.response(400, {"detail": "too many alerts"})
    notes = tuple(
        _format_alert(alert, common_labels, common_annotations, group_status)
        for alert in alerts
    )
    return await notification_core.forward(request, notes, route, target_group_openids)


async def handle_lanunion_alertmanager_webhook(request: Request) -> Response:
    """Forward the Lanunion Alertmanager route to its configured QQ groups."""
    return await _forward_alertmanager_webhook(
        request,
        "lanunion",
        "ALERTMANAGER_LANUNION_GROUP_OPENIDS",
    )


async def handle_tano_alertmanager_webhook(request: Request) -> Response:
    """Forward the Tano Alertmanager route to its configured QQ groups."""
    return await _forward_alertmanager_webhook(
        request,
        "tano",
        "ALERTMANAGER_TANO_GROUP_OPENIDS",
    )


cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/alert/lanunion"),
        method="POST",
        name="alertmanager-lanunion-webhook",
        handle_func=handle_lanunion_alertmanager_webhook,
    )
)
cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/alert/tano"),
        method="POST",
        name="alertmanager-tano-webhook",
        handle_func=handle_tano_alertmanager_webhook,
    )
)
