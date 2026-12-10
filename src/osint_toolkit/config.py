"""Application configuration loaded from environment variables and .env."""

from pathlib import Path

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from osint_toolkit import __version__

DEFAULT_USER_AGENT = (
    f"osint-toolkit/{__version__} (+https://github.com/HarshitPal25/OSINT-Investigation-Toolkit)"
)


def default_db_path() -> Path:
    """Return the default SQLite investigation database path."""
    return Path.home() / ".osint-toolkit" / "osint.db"


class Settings(BaseSettings):
    """Runtime settings for the OSINT toolkit."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    abuseipdb_api_key: str | None = Field(
        default=None,
        description="Optional AbuseIPDB API key for IP reputation checks.",
    )
    user_agent: str = Field(
        default=DEFAULT_USER_AGENT,
        min_length=1,
        description="User-Agent header sent on outbound HTTP requests.",
    )
    http_timeout: float = Field(
        default=10.0,
        gt=0,
        description="Default timeout in seconds for outbound HTTP requests.",
    )
    db_path: Path = Field(
        default_factory=default_db_path,
        validation_alias=AliasChoices("OSINT_DB_PATH", "DATABASE_PATH", "DB_PATH"),
        description="Path to the SQLite investigation history database.",
    )

    @field_validator("abuseipdb_api_key", mode="before")
    @classmethod
    def _empty_key_to_none(cls, value: str | None) -> str | None:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("db_path", mode="before")
    @classmethod
    def _empty_db_path_to_default(cls, value: str | Path | None) -> Path:
        if value is None or (isinstance(value, str) and not value.strip()):
            return default_db_path()
        return Path(value).expanduser()


def get_settings() -> Settings:
    """Return a freshly loaded Settings instance."""
    return Settings()
