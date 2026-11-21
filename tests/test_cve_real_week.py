"""Real weekly records pin gaps discovered by the live validation run."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.plugins.cve_intel.feed_records import cve_fact
from src.plugins.cve_intel.models import aggregate


def test_explicit_authentication_and_owned_resource_preconditions_are_retained() -> (
    None
):
    path = Path(__file__).parent / "fixtures/cve_live_week/cozy-stack.json"
    row = json.loads(path.read_text())
    row["cveMetadata"]["cveId"] = "CVE-2099-7654321"
    fact = cve_fact(row)
    item = aggregate(fact.ident, [("cve", fact.key, fact.data)])
    assert "authenticated users" in str(item.technical.get("privileges"))
    assert "owning a shared drive" in str(item.technical.get("trigger"))
    assert "shared-drive move handler" in str(item.technical.get("entry"))
    assert "copy and delete" in str(item.technical.get("impact"))


@pytest.mark.parametrize(
    ("filename", "field", "expected"),
    [
        ("vendor-workaround.json", "mitigation", "Strict mode"),
        ("vendor-solution.json", "solution", "8.0.2"),
        ("vendor-configuration.json", "trigger", "partial_chain"),
    ],
)
def test_structured_vendor_guidance_is_not_discarded(
    filename: str, field: str, expected: str
) -> None:
    row = json.loads(
        (Path(__file__).parent / "fixtures/cve_live_week" / filename).read_text()
    )
    row["cveMetadata"]["cveId"] = "CVE-2099-7654321"
    fact = cve_fact(row)
    item = aggregate(fact.ident, [("cve", fact.key, fact.data)])
    assert expected in str(item.technical.get(field))
