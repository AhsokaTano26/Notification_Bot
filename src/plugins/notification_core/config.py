"""Limits for ordinary notifications only."""

from pathlib import Path

from pydantic import BaseModel, Field

MAX_TTL = 604800


class Config(BaseModel):
    notification_db: Path = Path("data/notifications/queue.sqlite3")
    notification_concurrency: int = Field(default=2, ge=1, le=16)
    notification_wait: float = Field(default=2, ge=0, le=10)
    notification_timeout: float = Field(default=15, ge=0.05, le=120)
    notification_attempts: int = Field(default=6, ge=1, le=12)
    notification_ttl: int = Field(default=86400, ge=1, le=MAX_TTL)
    notification_max_jobs: int = Field(default=10000, ge=1, le=100000)
    notification_max_bytes: int = Field(default=64 << 20, ge=1, le=512 << 20)
    notification_max_receipts: int = Field(default=100000, ge=1, le=1000000)
    notification_max_memberships: int = Field(default=250000, ge=1, le=2000000)
    notification_retention: int = Field(default=604800, ge=1, le=2592000)
