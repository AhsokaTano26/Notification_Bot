"""Grounded advisory reports and durable model budgets using mock transport."""

# ruff: noqa: PLR2004 -- independent expected scores and call counts in tests
from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock

import httpx2
import pytest

from src.plugins.cve_intel import reports
from src.plugins.cve_intel.models import Bulletin, aggregate
from src.plugins.cve_intel.store import Store

if TYPE_CHECKING:
    from pathlib import Path
    from typing import Any


IDENT = "CVE-2026-12000"
CHOICES = {
    "scope": "scope1",
    "versions": "versions1",
    "fixes": "fixes1",
    "conditions": "conditions1",
    "mechanism": "mechanism1",
    "risk": "risk1",
    "uncertainty": "uncertainty1",
    "priorities": ["patch"],
}


def test_kev_enrichment_preserves_publication_and_cites_date() -> None:
    evidence: list[tuple[str, str, dict[str, Any]]] = [
        ("cve", IDENT, {"published": "2026-01-01", "products": ["Demo"]}),
        ("kev", IDENT, {"kev": True, "kev_date": "2026-11-16"}),
        ("epss", IDENT, {"epss": 0.2, "modified": "2026-11-17"}),
    ]
    bulletin = aggregate(IDENT, evidence)
    assert bulletin.published.startswith("2026-01-01")
    assert bulletin.kev_date.startswith("2026-11-16")
    assert bulletin.latest_event.startswith("2026-11-16")
    assert bulletin.score >= 85
    assert bulletin.fingerprint == aggregate(IDENT, evidence[::-1]).fingerprint


def test_removed_advisory_or_prediction_cannot_overrule_registry() -> None:
    bulletin = aggregate(
        IDENT,
        [
            ("cve", IDENT, {"products": ["Demo"]}),
            ("osv", "GHSA-1", {"withdrawn": True, "products": ["Old name"]}),
            ("nvd", IDENT, {"cvss": 8.1, "weaknesses": ["CWE-79"]}),
            ("epss", IDENT, {"epss": 0.98, "kev": True, "exploited": True}),
        ],
    )
    assert not bulletin.withdrawn
    assert not bulletin.exploited
    assert not bulletin.kev
    assert bulletin.products == ["Demo"]
    rejected = aggregate(
        IDENT,
        [("cve", IDENT, {"withdrawn": True}), ("kev", IDENT, {"kev": True})],
    )
    assert rejected.withdrawn and rejected.score == 0


def test_prediction_alone_has_no_confirmed_impact() -> None:
    bulletin = aggregate(
        IDENT,
        [("epss", IDENT, {"epss": 1, "cvss": 10, "products": ["Fake"]})],
    )
    assert bulletin.cvss is None
    assert not bulletin.products
    assert not bulletin.exploited
    assert 0 < bulletin.score < 85


def test_standalone_osv_withdrawal_and_kev_confirmation() -> None:
    ident = "PYSEC-2026-7"
    withdrawn = aggregate(ident, [("osv", ident, {"withdrawn": True})])
    assert withdrawn.withdrawn
    assert (
        withdrawn.references["OSV/PYSEC-2026-7"]
        == f"https://osv.dev/vulnerability/{ident}"
    )
    active = aggregate(
        IDENT,
        [("kev", IDENT, {"kev": True, "weaknesses": ["CWE-79"]})],
    )
    assert active.exploited
    assert active.weaknesses == ["CWE-79"]


def test_osv_vector_without_numeric_score_keeps_conditions() -> None:
    bulletin = aggregate(
        IDENT,
        [("osv", "PYSEC-2026-7", {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R"})],
    )
    assert bulletin.cvss is None
    assert bulletin.vector.endswith("PR:L/UI:R")


def test_critical_score_without_epss_is_not_urgent_and_chinese_keyword_searchable() -> (
    None
):
    bulletin = aggregate(
        IDENT,
        [("nvd", IDENT, {"products": ["Demo"], "weaknesses": ["CWE-89"], "cvss": 9.0})],
    )
    assert bulletin.score == 63
    assert not bulletin.urgent
    assert bulletin.local_score is None
    assert "Demo" in bulletin.title and "注入" in bulletin.title


def _example(ident: str = IDENT, cvss: float = 9.1) -> Bulletin:
    return aggregate(
        ident,
        [
            (
                "nvd",
                ident,
                {
                    "products": ["Demo"],
                    "weaknesses": ["CWE-89"],
                    "cvss": cvss,
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R",
                    "descriptions": [
                        "Exploitation requires a low-privilege account an"
                        "d user interaction."
                    ],
                },
            ),
            (
                "osv",
                "GHSA-example",
                {
                    "products": ["Demo"],
                    "versions": ["Demo >=1.0, <2.0"],
                    "fixes": ["Demo 2.0"],
                    "url": "https://forged.invalid",
                },
            ),
        ],
    )


def _reporter(
    path: Path, daily: int = 3, monthly: int = 5, key: str = "mock"
) -> reports.Reporter:
    return reports.Reporter(
        Store(path),
        api_key=key,
        model="normal",
        advanced_model="advanced",
        daily_limit=daily,
        monthly_limit=monthly,
    )


async def test_local_report_contains_cited_fixes_conditions_and_known_unknowns(
    tmp_path: Path,
) -> None:
    reporter = _reporter(tmp_path / "ai.db", key="")
    await reporter.initialize()
    text = await reporter.report(_example())
    assert "SQL 注入" in text and "low-privilege account" in text
    assert "user interaction" in text
    assert "Demo >=1.0, <2.0" in text and "Demo 2.0" in text
    assert "https://osv.dev/vulnerability/GHSA-example" in text
    assert "forged.invalid" not in text
    assert "EPSS 暂缺" in text and "在野利用" in text


async def test_cache_is_model_and_evidence_specific_across_restarts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ai.db"
    predict = AsyncMock(return_value=reports.Selection.model_validate(CHOICES))
    monkeypatch.setattr(reports, "_select", predict)
    first = _reporter(path)
    await first.initialize()
    report = await first.report(_example())
    assert "研判重点" in report
    assert await _reporter(path).report(_example()) == report
    assert predict.await_count == 1
    await first.report(_example(cvss=5))
    assert [call.args[1] for call in predict.await_args_list] == ["normal", "normal"]
    changed = _reporter(path)
    changed.model = "new-model"
    await changed.report(_example())
    assert predict.await_count == 3


@pytest.mark.parametrize(("day", "month"), [(1, 10), (10, 1)])
async def test_reservations_limit_simultaneous_workers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    day: int,
    month: int,
) -> None:
    path = tmp_path / "ai.db"
    first = _reporter(path, daily=day, monthly=month)
    await first.initialize()
    second = _reporter(path, daily=day, monthly=month)
    predict = AsyncMock(return_value=reports.Selection.model_validate(CHOICES))
    monkeypatch.setattr(reports, "_select", predict)
    texts = await asyncio.gather(
        first.report(_example()), second.report(_example("CVE-2026-12001"))
    )
    assert sum("研判重点" in text for text in texts) == 1
    assert predict.await_count == 1


async def test_invalid_response_and_failed_requests_cannot_exceed_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reporter = _reporter(tmp_path / "ai.db", daily=2)
    await reporter.initialize()
    predict = AsyncMock(side_effect=[["invented fact"], RuntimeError("offline")])
    monkeypatch.setattr(reports, "_select", predict)
    texts = [
        await reporter.report(_example(ident))
        for ident in [IDENT, "CVE-2026-12001", "CVE-2026-12002"]
    ]
    assert predict.await_count == 2
    assert all("invented fact" not in text and "研判重点" not in text for text in texts)


async def test_epss_alone_and_withdrawals_skip_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reporter = _reporter(tmp_path / "ai.db")
    await reporter.initialize()
    predict = AsyncMock()
    monkeypatch.setattr(reports, "_select", predict)
    for source, data in [("epss", {"epss": 0.5}), ("cve", {"withdrawn": True})]:
        text = await reporter.report(aggregate(IDENT, [(source, IDENT, data)]))
        assert IDENT in text and "研判重点" not in text
    predict.assert_not_awaited()


@pytest.mark.parametrize("status", [200, 429])
async def test_sdk_structured_transport_sends_one_bounded_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    status: int,
) -> None:
    reporter = _reporter(tmp_path / "sdk.db")
    await reporter.initialize()
    requests = []

    async def respond(
        _transport: httpx2.AsyncHTTPTransport,
        request: httpx2.Request,
    ) -> httpx2.Response:
        requests.append(json.loads(request.content))
        response = {
            "id": "resp_example",
            "object": "response",
            "created_at": 1,
            "model": "advanced",
            "status": "completed",
            "tools": [],
            "tool_choice": "auto",
            "parallel_tool_calls": False,
            "output": [
                {
                    "id": "msg_demo",
                    "type": "message",
                    "status": "completed",
                    "role": "assistant",
                    "content": [
                        {
                            "type": "output_text",
                            "text": json.dumps(CHOICES),
                            "annotations": [],
                        },
                    ],
                }
            ],
        }
        return httpx2.Response(
            status, json=response if status == 200 else {"error": {"message": "busy"}}
        )

    monkeypatch.setattr(httpx2.AsyncHTTPTransport, "handle_async_request", respond)
    text = await reporter.report(_example())
    assert len(requests) == 1
    sent = requests[0]
    assert "Demo >=1.0" in json.dumps(sent["input"]) and "GHSA-example" in json.dumps(
        sent["input"]
    )
    assert sent["store"] is False and not sent.get("tools")
    assert 0 < sent["max_output_tokens"] <= 400
    assert sent["text"]["format"]["type"] == "json_schema"
    assert ("研判重点" in text) == (status == 200)


@pytest.mark.parametrize(
    "case",
    [
        ("scope1", "fixes1", "versions1", True),
        ("scope2", "fixes2", "versions2", True),
        ("scope1", "fixes2", "versions1", False),
        ("scope1", "versions1", "versions1", False),
    ],
)
async def test_agent_selects_cited_scope_and_rejects_wrong_relationship(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[str, str, str, bool],
) -> None:
    scope, fix, version, supported = case
    item = aggregate(
        IDENT,
        [
            (
                "osv",
                "ADV-A",
                {
                    "products": ["Alpha"],
                    "versions": ["Alpha 1"],
                    "fixes": ["Alpha 2"],
                    "cvss": 7.5,
                    "weaknesses": ["CWE-89"],
                },
            ),
            (
                "osv",
                "ADV-B",
                {
                    "products": ["Beta"],
                    "versions": ["Beta 3"],
                    "fixes": ["Beta 4"],
                    "cvss": 7.1,
                    "weaknesses": ["CWE-79"],
                },
            ),
        ],
    )
    selection = reports.Selection.model_validate(
        {
            **CHOICES,
            "scope": scope,
            "fixes": fix,
            "versions": version,
            "conditions": None,
            "uncertainty": "uncertainty1",
            "mechanism": "mechanism2" if scope == "scope2" else "mechanism1",
        }
    )
    monkeypatch.setattr(reports, "_select", AsyncMock(return_value=selection))
    reporter = _reporter(tmp_path / "decision.db")
    await reporter.initialize()
    text = await reporter.report(item)
    assert ("研判重点" in text) == supported
    if supported:
        product = "Alpha" if scope == "scope1" else "Beta"
        assert f"研判重点　{product}[" in text
        assert f"修复版本　{product} " in text
        assert "不同来源" in text and "评分" in text
