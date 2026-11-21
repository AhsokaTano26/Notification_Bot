"""Real upstream records exercise content-based analysis, never CVE special cases."""

# ruff: noqa: PLR2004 -- independent policy score assertions

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.plugins.cve_intel.feed_records import cve_fact, osv_facts
from src.plugins.cve_intel.models import aggregate

FIXTURES = Path(__file__).parent / "fixtures" / "cve_intel"


def record(ident: str) -> dict:
    return json.loads((FIXTURES / f"{ident}.json").read_text())


@pytest.mark.parametrize(
    ("ident", "component", "fixed"),
    [
        ("CVE-2026-99310", "NFSv4", "6.18.61"),
        ("CVE-2026-99304", "CephFS", "6.18.63"),
    ],
)
def test_real_kernel_evidence_keeps_conditions_and_branch_fixes(
    ident: str, component: str, fixed: str
) -> None:
    # Renaming the CVE must produce the same technical assessment.
    row = record(ident)
    row["cveMetadata"]["cveId"] = "CVE-2099-7654321"
    fact = cve_fact(row)
    item = aggregate(fact.ident, [("cve", fact.key, fact.data)])
    assert component in str(item.technical)
    assert component in item.title
    assert fixed in str(item.remediations)
    assert any(r["kind"] == "upstream_commit" for r in item.remediations)
    assert not any(r["kind"] == "distribution_package" for r in item.remediations)
    assert item.local_score is None and item.local_level == "待研判"
    assert not item.urgent
    assert item.score < 85
    if component == "NFSv4":
        assert "EXCHANGE_ID" in str(item.technical)
        assert "客户端" in str(item.technical)
    else:
        assert "MDS" in str(item.technical)
        assert "控制" in str(item.technical)


def test_historical_cve_keeps_original_disclosure_and_dispute() -> None:
    fact = cve_fact(record("CVE-2019-1010022"))
    osv = osv_facts(
        {"id": "PRODUCT-2026-1", "related": [fact.ident], "published": "2026-11-20"}
    )[0]
    item = aggregate(
        fact.ident, [("cve", fact.key, fact.data), ("osv", osv.key, osv.data)]
    )
    assert item.published.startswith("2019-07-15")
    assert item.disputed
    assert "stack" in str(item.technical).lower()
    assert "2026-11-20" in str(item.timeline)
    assert not item.urgent


def test_missing_data_is_unknown_and_vector_does_not_invent_conditions() -> None:
    item = aggregate(
        "CVE-2099-11111",
        [("nvd", "CVE-2099-11111", {"cvss": 9.8, "vector": "CVSS:3.1/AV:N/PR:N/UI:N"})],
    )
    assert item.score < 85
    assert item.score_range[1] > item.score_range[0]
    assert not item.technical.get("privileges")
    assert not item.urgent
    assert item.local_score is None


def test_unknown_metrics_do_not_mean_zero_risk() -> None:
    item = aggregate("CVE-2099-11111", [])
    assert item.generic_score is None
    assert item.score_range == (0, 100)
    assert item.local_score is None
    assert item.level == "待研判"


def test_database_intake_date_is_not_asserted_as_first_disclosure() -> None:
    item = aggregate(
        "CVE-2010-12345",
        [("nvd", "CVE-2010-12345", {"published": "2026-11-21", "cvss": 9.8})],
    )
    assert item.published == ""
    assert item.timeline[0]["kind"] == "database"
    assert item.timeline[0]["published"].startswith("2026-11-21")
