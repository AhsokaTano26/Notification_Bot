"""Automatic messages are short; complete evidence remains available on demand."""

# ruff: noqa: PLR2004 -- independent output size limits

from __future__ import annotations

import json
from pathlib import Path

from src.plugins.cve_intel.feed_records import cve_fact
from src.plugins.cve_intel.models import aggregate
from src.plugins.cve_intel.reports import notification


def test_kernel_notification_only_names_affected_component_and_links() -> None:
    row = json.loads(
        (Path(__file__).parent / "fixtures/cve_intel/CVE-2026-99310.json").read_text()
    )
    fact = cve_fact(row)
    item = aggregate(fact.ident, [("cve", fact.key, fact.data)])
    body = notification(item)
    assert fact.ident in body and "NFSv4" in body
    assert "https://www.cve.org/" in body
    assert "CVSS" not in body and "危险度" not in body
    assert len(body) < 600
    assert len(body.splitlines()) <= 5
