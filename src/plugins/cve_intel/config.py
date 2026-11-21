"""Settings read through NoneBot's standard environment and TOML support."""

from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, SecretStr, field_validator


class Config(BaseModel):
    cve_enabled: bool = False
    cve_data_dir: Path = Path("data/cve_intel")
    cve_timezone: str = "Asia/Shanghai"
    cve_nvd_api_key: SecretStr = SecretStr("")
    cve_openai_api_key: SecretStr = SecretStr("")
    cve_ai_model: str = "gpt-4.1-mini"
    cve_ai_advanced_model: str = "gpt-4.1"
    cve_ai_daily_limit: int = Field(default=10, ge=0, le=10000)
    cve_ai_monthly_limit: int = Field(default=100, ge=0, le=100000)
    cve_epss_history_days: int = Field(default=30, ge=1, le=3650)
    cve_poll_minutes: int = Field(default=15, ge=5, le=1440)
    cve_asset_file: Path | None = None

    @field_validator("cve_timezone")
    @classmethod
    def valid_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            msg = "Unknown CVE time zone"
            raise ValueError(msg) from exc
        return value
