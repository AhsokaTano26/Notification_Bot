"""Command behavior against a temporary inventory and the actual matching policy."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from src.plugins.cve_intel.commands import command
from src.plugins.cve_intel.config import Config
from src.plugins.cve_intel.models import Fact, Page
from src.plugins.cve_intel.service import Service


@pytest.fixture
async def service(tmp_path: Path) -> Service:
    svc = Service(Config(cve_data_dir=tmp_path, cve_enabled=True))
    await svc.initialize()
    return svc


async def test_only_superusers_manage_their_current_group(service: Service) -> None:
    async def ask(args: str, *, admin: bool = False, group: str = "group") -> str:
        return await command(service, args, "bot", group, admin=admin)

    for args in (
        "sub",
        "sub show",
        "sub on",
        "sub off",
        "sub time 09:25",
        "sub threshold 70",
        "sub keyword nginx",
        "sub vendor Microsoft",
    ):
        assert await ask(args) == "仅机器人超级管理员可管理本群订阅。"
    assert "尚未订阅" in await ask("sub show", admin=True)
    assert "群聊" in await ask("sub on", group="", admin=True)
    assert "已订阅" in await ask("sub on", admin=True)
    assert "已更新" in await ask("sub time 09:25", admin=True)
    assert "09:25" in await ask("sub show", admin=True)
    assert "尚未订阅" in await ask("sub show", group="another", admin=True)


async def test_public_commands_share_the_ingested_evidence(service: Service) -> None:
    ident = "CVE-2026-12345"
    await service.store.ingest(
        "cve",
        Page(
            [
                Fact(
                    ident,
                    ident,
                    {
                        "products": ["Widget"],
                        "vendors": ["Example"],
                        "weaknesses": ["CWE-79"],
                        "published": datetime.now(UTC).isoformat(),
                    },
                )
            ],
            {},
        ),
    )
    for args in [ident.lower(), "today", "search Widget"]:
        assert ident in await command(service, args, "bot", "", admin=False)
    assert "NVD" in await command(service, "stats", "bot", "", admin=False)
    assert "未收录" in await command(service, "CVE-2026-99999", "bot", "", admin=False)


async def test_today_ignores_future_dated_source_records(service: Service) -> None:
    ident = "CVE-2099-98765"
    await service.store.ingest(
        "cve",
        Page(
            [
                Fact(
                    ident,
                    ident,
                    {"products": ["Future"], "published": "2099-12-31T00:00:00Z"},
                )
            ],
            {},
        ),
    )
    assert ident not in await command(service, "today", "bot", "", admin=False)
