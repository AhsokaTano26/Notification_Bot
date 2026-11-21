"""Optional local asset assertions, kept outside source-controlled configuration."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field, StrictBool

if TYPE_CHECKING:
    from pathlib import Path

MAX_INVENTORY_BYTES = 2_000_000


class Applicability(BaseModel):
    model_config = ConfigDict(extra="forbid")
    affected: StrictBool | None = None
    reachable: StrictBool | None = None
    required_components: StrictBool | None = None
    compromised: StrictBool | None = None
    evidence: str = ""
    checked_at: str = ""


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=120)
    critical: StrictBool = False
    product: str = ""
    version: str = ""
    distribution: str = ""
    image: str = ""
    vulnerabilities: dict[str, Applicability] = Field(default_factory=dict)


def load_assets(path: Path) -> list[dict[str, Any]]:
    if path.stat().st_size > MAX_INVENTORY_BYTES:
        message = "Asset inventory is too large"
        raise ValueError(message)
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        message = "Asset inventory must be a list"
        raise TypeError(message)
    return [Asset.model_validate(asset).model_dump() for asset in raw]
