"""Versioned risk policy: generic hazard is independent from asset exposure."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Bulletin

POLICY = "2026-11-event-v1"
LOW_CVSS = 4
HIGH_HAZARD = 70
ASSET_MAX_AGE = timedelta(days=30)
LEVEL_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "待研判": 4}


def assess(item: Bulletin, assets: list[dict] | None = None) -> None:
    item.policy = POLICY
    missing = []
    if item.cvss is None:
        missing.append("CVSS")
    if item.epss is None:
        missing.append("EPSS")
    low = round(7 * (item.cvss or 0) + 30 * (item.epss or 0))
    high = min(
        100, low + (70 if item.cvss is None else 0) + (30 if item.epss is None else 0)
    )
    if item.kev:
        low, high = max(low, 90), max(high, 90)
    elif item.exploited:
        low, high = max(low, 85), max(high, 85)
    item.score_range = (low, high)
    item.generic_score = low if not missing else None
    # Legacy SQL/search projection uses the lower bound, never a declaration of safety.
    item.score = low
    item.risk_missing = missing
    item.level = "待研判" if item.cvss is None and not item.exploited else "P2"
    if item.cvss is not None and item.cvss < LOW_CVSS and not item.exploited:
        item.level = "P3"
    item.urgent = item.exploited and not item.disputed
    item.urgent_reason = "权威来源确认在野利用" if item.urgent else ""
    if item.urgent:
        item.level = "P1"
    _assets(item, assets, low)
    if item.withdrawn:
        item.score = 0
        item.generic_score = 0
        item.score_range = (0, 0)
        item.level = "P3"
        item.urgent, item.urgent_reason = False, "记录已撤回"


def _current(verdict: dict) -> bool:
    try:
        checked = datetime.fromisoformat(verdict.get("checked_at", ""))
        age = datetime.now(UTC) - checked
    except (ValueError, TypeError):
        return False
    return timedelta(0) <= age <= ASSET_MAX_AGE


def _assets(item: Bulletin, assets: list[dict] | None, low: int) -> None:
    item.local_level, item.local_score = "待研判", None
    item.asset_findings = []
    for asset in assets or []:
        # An inventory assertion must include the analyst's version/applicability
        # decision. Product-name matches alone never prove an affected version.
        verdicts = asset.get("vulnerabilities", {})
        verdict = verdicts.get(item.ident)
        if not isinstance(verdict, dict):
            continue
        row = {"asset": asset["id"], **verdict}
        item.asset_findings.append(row)
        required = verdict.get("required_components")
        affected, reachable = verdict.get("affected"), verdict.get("reachable")
        if affected is False or required is False:
            row["level"] = "P3"
            continue
        if not (
            affected is True
            and reachable is True
            and required is True
            and verdict.get("evidence")
            and _current(verdict)
        ):
            row["level"] = "待研判"
            continue
        level = (
            "P0"
            if verdict.get("compromised") is True
            or (item.exploited and asset.get("critical") is True)
            else "P1"
            if item.exploited or low >= HIGH_HAZARD
            else "P2"
        )
        row["level"] = level
        if LEVEL_ORDER[level] < LEVEL_ORDER[item.local_level]:
            item.local_level = level
            item.local_score = min(100, low + (10 if asset.get("critical") else 0))
        if level in {"P0", "P1"} and LEVEL_ORDER[level] <= LEVEL_ORDER[item.level]:
            item.level, item.urgent = level, True
            item.urgent_reason = "经证据核实的受影响且可达资产，必需组件已启用"
