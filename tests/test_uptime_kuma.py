"""Tests for Uptime Kuma notification formatting and routing."""

from typing import Any

import pytest
from nonebot.adapters.qq.models import PostGroupMessagesReturn
from nonebot.drivers import Request

from src.plugins import uptime_kuma
from src.plugins.notification_core import transport
from src.plugins.notification_core.render import render
from src.plugins.uptime_kuma import _uptime_kuma_notification

HTTP_OK = 200
WEBHOOK_URL = "http://localhost/uptime-kuma/lanunion"


pytestmark = pytest.mark.usefixtures("notification_service")


class FakeBot:
    """Records group messages instead of sending them to QQ."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, Any]] = []

    async def send_to_group(
        self, group_openid: str, message: Any
    ) -> PostGroupMessagesReturn:
        self.sent.append((group_openid, message))
        return PostGroupMessagesReturn.model_validate({"id": "qq-confirmed"})


def _request() -> Request:
    """Build the same Request shape the FastAPI driver produces."""
    return Request(
        "POST",
        WEBHOOK_URL,
        json={"msg": "Disk usage alert"},
        content=b"",
    )


def test_formats_certificate_expiry_message() -> None:
    [part] = render(
        _uptime_kuma_notification(
            {
                "msg": (
                    "[Tano博客（国内）][https://tano.asia] server certificate "
                    "tano.asia will expire in 21 days"
                ),
            },
            b"",
        )
    )

    assert "**🟡 Tano博客（国内） · 证书即将到期**" in part.markdown
    assert "地址：https://tano.asia" in part.markdown
    assert "证书域名：tano.asia" in part.markdown
    assert "剩余时间：21 天" in part.markdown
    assert "🟡 Tano博客（国内） · 证书即将到期" in part.plain


def test_formats_urgent_certificate_expiry_message() -> None:
    [part] = render(
        _uptime_kuma_notification(
            {
                "msg": (
                    "[Tano博客（国内）][https://tano.asia] server certificate "
                    "tano.asia will expire in 7 days"
                ),
            },
            b"",
        )
    )

    assert "**🔴 Tano博客（国内） · 证书即将到期**" in part.markdown


async def test_default_route_sends_to_default_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bot = FakeBot()
    monkeypatch.setattr(transport, "get_bot", lambda _: bot)

    response = await uptime_kuma.handle_uptime_kuma_webhook(_request())

    assert response.status_code == HTTP_OK
    assert [openid for openid, _ in bot.sent] == ["test-openid"]


async def test_lanunion_route_sends_to_lanunion_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bot = FakeBot()
    monkeypatch.setattr(transport, "get_bot", lambda _: bot)

    response = await uptime_kuma.handle_lanunion_uptime_kuma_webhook(_request())

    assert response.status_code == HTTP_OK
    assert [openid for openid, _ in bot.sent] == ["test-lanunion-openid"]
