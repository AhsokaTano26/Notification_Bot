"""Offline webhook receipts and administrator operations use the durable database."""

# ruff: noqa: PLR2004, ASYNC110 -- observe durable state across worker lifecycles

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

import pytest
from nonebot.adapters.qq.models import PostGroupMessagesReturn
from nonebot.drivers import Request

from src.plugins import cloudflare_webhook, generic_webhook
from src.plugins.notification_core import transport

if TYPE_CHECKING:
    from src.plugins.notification_core.service import Service
    from src.plugins.runtime_config.database import SettingsStore


def decoded(response: Any) -> dict[str, Any]:
    return json.loads(response.content)


async def test_key_conflict_and_private_receipt(
    notification_service: Service,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.plugins.notification_core.commands import inspect_queue

    notification_service.config.notification_wait = 0
    monkeypatch.setattr(transport, "get_bot", lambda _: None)
    request = Request(
        "POST",
        "https://test/webhook/general",
        json={"message": "body"},
        headers={"Idempotency-Key": "delivery-1"},
    )
    first = await generic_webhook.handle_generic_webhook(request)
    assert first.status_code == 202
    receipt = decoded(first)["receipt"]
    assert decoded(first)["status"] == "pending"
    repeated = await generic_webhook.handle_generic_webhook(request)
    assert decoded(repeated)["receipt"] == receipt
    changed = Request(
        "POST",
        "https://test/webhook/general",
        json={"message": "different"},
        headers={"Idempotency-Key": "delivery-1"},
    )
    assert (await generic_webhook.handle_generic_webhook(changed)).status_code == 409
    assert await inspect_queue("user", "stats") is None
    assert await inspect_queue("user", "cancel " + receipt) is None
    assert "pending" in str(await inspect_queue("test-admin", "show " + receipt))
    await inspect_queue("test-admin", "cancel " + receipt)
    assert notification_service.store.receipt(receipt).status == "cancelled"


async def test_revoking_and_recreating_key_cancels_unsent_delivery(
    notification_service: Service,
    settings_store: SettingsStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notification_service.config.notification_wait = 0
    await settings_store.add_cloudflare_key("route", "old-secret-0123456789", "g")
    observed = asyncio.Event()

    def offline(_: str) -> None:
        observed.set()

    monkeypatch.setattr(transport, "get_bot", offline)
    response = await cloudflare_webhook.handle_cloudflare_webhook(
        Request(
            "POST",
            "https://test/webhook/cloudflare",
            json={"text": "test"},
            headers={"cf-webhook-auth": "old-secret-0123456789"},
        )
    )
    assert response.status_code == 202
    ident = decoded(response)["receipt"]
    await asyncio.wait_for(observed.wait(), 2)
    await settings_store.remove_cloudflare_key("route")
    await settings_store.add_cloudflare_key("route", "new-secret-0123456789", "g")
    # A key rotation must also become visible while this bot stays offline.
    notification_service.wake()
    async with asyncio.timeout(3):
        while notification_service.store.receipt(ident).status == "pending":
            await asyncio.sleep(0.02)
    assert notification_service.store.receipt(ident).status == "cancelled"


async def test_alertmanager_reminders_and_resolved_status(
    notification_service: Service,
    settings_store: SettingsStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.plugins import alertmanager_webhook

    seen: list[str] = []

    class Capture:
        async def send_to_group(
            self, group_openid: str, message: Any
        ) -> PostGroupMessagesReturn:
            assert group_openid == "group"
            seen.append(message.data["markdown"].content)
            return PostGroupMessagesReturn.model_validate({"id": "qq-confirmed"})

    monkeypatch.setattr(transport, "get_bot", lambda _: Capture())
    await settings_store.set_setting("ALERTMANAGER_TANO_GROUP_OPENIDS", "group")
    payload = {
        "status": "resolved",
        "alerts": [
            {
                "fingerprint": "stable-incident",
                "labels": {"alertname": "Disk", "instance": "example"},
                "annotations": {"summary": "available"},
            }
        ],
    }
    for _ in range(2):
        response = await alertmanager_webhook.handle_tano_alertmanager_webhook(
            Request("POST", "https://test/alert/tano", json=payload)
        )
        assert decoded(response) == {"status": "forwarded", "messages": "1"}
    assert len(seen) == 2
    assert seen[0].startswith("**🟢 Disk · 已恢复**")
    assert "实例：example\n摘要：available" in seen[0]
    assert notification_service.store.stats() == {"sent": 2}


async def test_large_request_is_rejected_after_cloudflare_authentication(
    settings_store: SettingsStore,
) -> None:
    await settings_store.add_cloudflare_key("route", "old-secret-0123456789", "g")
    body = b"x" * (1048576 + 1)
    request = Request(
        "POST", "https://test/webhook/cloudflare", json={"text": "valid"}, content=body
    )
    assert (
        await cloudflare_webhook.handle_cloudflare_webhook(request)
    ).status_code == 401
    request.headers["cf-webhook-auth"] = "old-secret-0123456789"
    assert (
        await cloudflare_webhook.handle_cloudflare_webhook(request)
    ).status_code == 400


async def test_idempotency_preserves_distinct_structured_field_names(
    notification_service: Service,
) -> None:
    notification_service.config.notification_wait = 0

    def request(fields: dict[str, str]) -> Request:
        return Request(
            "POST",
            "https://test/webhook/general",
            json={"message": "unchanged", "fields": fields},
            headers={"Idempotency-Key": "fields"},
        )

    assert (
        await generic_webhook.handle_generic_webhook(request({"a：b": "c"}))
    ).status_code == 202
    assert (
        await generic_webhook.handle_generic_webhook(request({"a": "b：c"}))
    ).status_code == 409


async def test_kuma_long_certificate_day_count_and_invalid_unicode(
    notification_service: Service,
) -> None:
    from src.plugins import uptime_kuma

    notification_service.config.notification_wait = 0
    days = "9" * 4450
    note = Request(
        "POST",
        "https://test/uptime-kuma",
        json={
            "msg": (
                "[service][https://host] server certificate host "
                f"will expire in {days} days"
            )
        },
    )
    assert (await uptime_kuma.handle_uptime_kuma_webhook(note)).status_code == 202
    invalid = Request(
        "POST", "https://test/uptime-kuma", json={"monitor": {"id": chr(0xD800)}}
    )
    assert (await uptime_kuma.handle_uptime_kuma_webhook(invalid)).status_code == 400


@pytest.mark.parametrize("ack", [None, {}, {"unexpected": "shape"}, {"id": " "}])
async def test_malformed_qq_success_has_no_http_confirmation(
    notification_service: Service,
    monkeypatch: pytest.MonkeyPatch,
    ack: dict | None,
) -> None:

    calls = []

    class Incomplete:
        async def send_to_group(
            self, group_openid: str, message: Any
        ) -> PostGroupMessagesReturn | None:
            calls.append((group_openid, message))
            return None if ack is None else PostGroupMessagesReturn.model_validate(ack)

    monkeypatch.setattr(transport, "get_bot", lambda _: Incomplete())
    response = await generic_webhook.handle_generic_webhook(
        Request("POST", "https://test/webhook/general", json={"message": "body"})
    )
    assert response.status_code == 502
    assert decoded(response)["status"] == "unknown"
    assert len(calls) == 1
    assert notification_service.store.stats() == {"unknown": 1}
