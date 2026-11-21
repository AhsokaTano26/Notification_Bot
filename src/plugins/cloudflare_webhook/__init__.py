"""Authenticate Cloudflare notifications and forward to each key's QQ groups."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, cast

from nonebot import get_driver, require
from nonebot.drivers import HTTPServerSetup, Request, Response
from yarl import URL

if TYPE_CHECKING:
    from nonebot.drivers import ASGIMixin

require("src.plugins.notification_core")
from src.plugins import notification_core, runtime_config

from .payload import normalize


async def handle_cloudflare_webhook(request: Request) -> Response:
    """Verify cf-webhook-auth before validating or forwarding the JSON body."""
    secret = request.headers.get("cf-webhook-auth", "")
    grant = await runtime_config.store.cloudflare_route(secret)
    if not grant:
        return notification_core.response(
            401, {"detail": "invalid Cloudflare webhook credentials"}
        )

    if notification_core.oversized(request):
        return notification_core.response(
            400, {"detail": "notification request too large"}
        )
    note = normalize(request.json)
    if note is None:
        return notification_core.response(
            400, {"detail": "invalid Cloudflare notification JSON"}
        )
    payload = request.json
    identity = [
        payload.get(k)
        for k in ("account_id", "policy_id", "ts", "alert_type", "alert_event")
    ]
    occurrence = ""
    if (
        all(
            isinstance(v, str) and v
            for v in (identity[0], identity[1], identity[3], identity[4])
        )
        and identity[2] is not None
    ):
        # Timestamps have second resolution; distinguish different affected resources.
        occurrence = hashlib.sha256(
            json.dumps(
                [
                    identity,
                    note.title,
                    payload["text"].strip(),
                    payload.get("data", {}),
                    note.fields,
                ],
                sort_keys=True,
                ensure_ascii=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    route, groups = grant
    return await notification_core.forward(
        request, (note,), "cf/" + route, groups, occurrence=occurrence
    )


cast("ASGIMixin", get_driver()).setup_http_server(
    HTTPServerSetup(
        path=URL("/webhook/cloudflare"),
        method="POST",
        name="cloudflare-webhook",
        handle_func=handle_cloudflare_webhook,
    )
)
