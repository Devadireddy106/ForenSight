"""Application configuration loaded from environment variables."""

from __future__ import annotations

import base64
import binascii
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ZERO_KEY_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
_PLACEHOLDER_SESSION_TOKEN = "dev-only-change-this-session-secret-in-production"  # nosec B105  # noqa: S105


class Settings(BaseSettings):
    """Typed settings for ForenSight."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    FORENSIGHT_ENV: str = "development"
    FORENSIGHT_APP_NAME: str = "ForenSight"
    FORENSIGHT_BASE_URL: str = "http://localhost:8000"

    DATABASE_URL: str = "sqlite:///./data/forensight.db"
    EVIDENCE_STORAGE_DIR: Path = Path("./data/evidence_store")

    FORENSIGHT_MASTER_KEY: str = _ZERO_KEY_B64
    FORENSIGHT_SESSION_SECRET: str = _PLACEHOLDER_SESSION_TOKEN

    COOKIE_SECURE: bool = False
    SESSION_TTL_HOURS: int = 12
    LOCKOUT_MAX_ATTEMPTS: int = 5
    LOCKOUT_MINUTES: int = 15

    MAX_UPLOAD_MB_DEFAULT: int = 20
    MAX_PARSE_LINES: int = 200_000
    BUSINESS_HOURS_START: int = 8
    BUSINESS_HOURS_END: int = 20
    BUSINESS_TIMEZONE: str = "Asia/Kolkata"
    DEFAULT_RETENTION_DAYS: int = 90

    AUTH_RATE_LIMIT: str = "10/minute"
    API_RATE_LIMIT: str = "120/minute"
    DISABLE_RATE_LIMIT: bool = False

    @field_validator("FORENSIGHT_MASTER_KEY")
    @classmethod
    def _validate_master_key(cls, value: str) -> str:
        raw = value.strip()
        try:
            decoded = base64.b64decode(raw, validate=True)
        except Exception:
            try:
                decoded = bytes.fromhex(raw)
            except Exception as exc:
                raise ValueError(
                    "FORENSIGHT_MASTER_KEY must be 32-byte base64 or 64-char hex"
                ) from exc
        if len(decoded) != 32:
            raise ValueError("FORENSIGHT_MASTER_KEY must decode to exactly 32 bytes")
        return raw

    @model_validator(mode="after")
    def _enforce_production_secrets(self) -> Settings:
        if self.FORENSIGHT_ENV.lower() == "production":
            if self.FORENSIGHT_MASTER_KEY == _ZERO_KEY_B64:
                raise ValueError(
                    "Refusing to start in production with placeholder FORENSIGHT_MASTER_KEY"
                )
            if (
                self.FORENSIGHT_SESSION_SECRET == _PLACEHOLDER_SESSION_TOKEN
                or len(self.FORENSIGHT_SESSION_SECRET) < 32
            ):
                raise ValueError(
                    "Refusing to start in production without a strong FORENSIGHT_SESSION_SECRET"
                )
        return self

    @property
    def master_key_bytes(self) -> bytes:
        """Return the decoded 32-byte AES-256 master key."""
        raw = self.FORENSIGHT_MASTER_KEY.strip()
        try:
            decoded = base64.b64decode(raw, validate=True)
            if len(decoded) == 32:
                return decoded
        except (ValueError, binascii.Error):
            return bytes.fromhex(raw)
        return bytes.fromhex(raw)

    @property
    def is_production(self) -> bool:
        """Whether the app is running in production mode."""
        return self.FORENSIGHT_ENV.lower() == "production"

    @property
    def is_using_placeholder_key(self) -> bool:
        """True if the demo all-zero master key is configured."""
        return self.FORENSIGHT_MASTER_KEY == _ZERO_KEY_B64


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
